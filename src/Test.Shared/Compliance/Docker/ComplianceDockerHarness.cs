namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Text.Json;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Runs the PowerShell conformance harnesses (eng/run-smbtorture.ps1 -Dialect, eng/run-samba-interop.ps1
    /// -Conformance, eng/run-linux-cifs-interop.ps1 -Conformance) for one lane and checks the lane's result. Runs are
    /// serialized: the harnesses share container names under one prefix. Images are built by the first lane of each
    /// tool in a process and kept (named <c>ocifs-comp-dock-*</c>) for the later lanes.
    /// </summary>
    internal static class ComplianceDockerHarness
    {
        private const string ArtifactRoot = "artifacts/compliance-docker";
        private const int OutputTailLength = 4000;

        private static readonly SemaphoreSlim _Gate = new SemaphoreSlim(1, 1);
        private static readonly HashSet<string> _BuiltTools = new HashSet<string>(StringComparer.Ordinal);

        /// <summary>
        /// Run one smbclient or mount.cifs lane and fail unless it passed.
        /// </summary>
        internal static async Task RunLaneAsync(string tool, string sambaDialect, string variant, CancellationToken token)
        {
            string script = tool == "smbclient" ? "eng/run-samba-interop.ps1" : "eng/run-linux-cifs-interop.ps1";
            string prefix = ComplianceDockerEnvironment.NamePrefix + (tool == "smbclient" ? "-smbc" : "-mnt");
            string outputDirectory = RepositoryPaths.FromRoot(ArtifactRoot + "/" + tool + "-" + sambaDialect + "-" + variant);

            await _Gate.WaitAsync(token).ConfigureAwait(false);

            try
            {
                List<string> arguments = new List<string>
                {
                    "-Conformance", "-Dialects", sambaDialect, "-Variants", variant, "-NamePrefix", prefix,
                    "-OutputDirectory", outputDirectory, "-KeepImages"
                };

                if (_BuiltTools.Contains(tool))
                {
                    arguments.Add("-NoBuild");
                }

                ComplianceDockerHarnessResult result = await RunPwshAsync(script, arguments, TimeSpan.FromMinutes(20), token).ConfigureAwait(false);
                string lanesPath = Path.Combine(outputDirectory, tool + "-lanes.json");
                TestAssertions.True(File.Exists(lanesPath), script + " wrote no " + lanesPath + " (exit " + result.ExitCode + "):" + Environment.NewLine + result.Tail);
                _BuiltTools.Add(tool);

                using JsonDocument document = JsonDocument.Parse(File.ReadAllText(lanesPath));
                JsonElement lane = FindLane(document.RootElement, sambaDialect, variant);
                string outcome = lane.GetProperty("outcome").GetString() ?? string.Empty;
                string reason = lane.TryGetProperty("reason", out JsonElement reasonElement) ? reasonElement.GetString() ?? string.Empty : string.Empty;

                // Touchstone decides skips before a case runs (the kernel probe); a lane the harness had to skip at run
                // time is reported as a failure with its reason, never as a pass.
                TestAssertions.True(outcome == "passed", tool + " " + sambaDialect + " " + variant + " lane " + outcome + ": " + reason + Environment.NewLine + "Evidence: " + outputDirectory);
                TestAssertions.Equal(0, result.ExitCode, script + " exited with " + result.ExitCode + ":" + Environment.NewLine + result.Tail);
            }
            finally
            {
                _Gate.Release();
            }
        }

        /// <summary>
        /// Run smbtorture for one dialect and fail on any difference from the dialect's expected-failures file.
        /// </summary>
        internal static async Task RunSmbtortureAsync(string sambaDialect, CancellationToken token)
        {
            string outputDirectory = RepositoryPaths.FromRoot(ArtifactRoot + "/smbtorture");

            await _Gate.WaitAsync(token).ConfigureAwait(false);

            try
            {
                List<string> arguments = new List<string>
                {
                    "-Dialect", sambaDialect, "-NamePrefix", ComplianceDockerEnvironment.NamePrefix + "-torture",
                    "-OutputDirectory", outputDirectory, "-KeepImages"
                };
                ComplianceDockerHarnessResult result = await RunPwshAsync("eng/run-smbtorture.ps1", arguments, TimeSpan.FromHours(2), token).ConfigureAwait(false);
                TestAssertions.Equal(0, result.ExitCode, "eng/run-smbtorture.ps1 -Dialect " + sambaDialect + " reported unexpected results (evidence in " + outputDirectory + "):" + Environment.NewLine + result.Tail);
            }
            finally
            {
                _Gate.Release();
            }
        }

        private static JsonElement FindLane(JsonElement root, string sambaDialect, string variant)
        {
            if (root.ValueKind == JsonValueKind.Object)
            {
                return root;
            }

            foreach (JsonElement element in root.EnumerateArray())
            {
                if (element.GetProperty("dialect").GetString() == sambaDialect && element.GetProperty("variant").GetString() == variant)
                {
                    return element;
                }
            }

            throw new InvalidOperationException("The lane results have no entry for " + sambaDialect + " " + variant + ".");
        }

        private static async Task<ComplianceDockerHarnessResult> RunPwshAsync(string script, List<string> arguments, TimeSpan timeout, CancellationToken token)
        {
            string repositoryRoot = RepositoryPaths.GetRepositoryRoot();
            ProcessStartInfo startInfo = new ProcessStartInfo("pwsh")
            {
                WorkingDirectory = repositoryRoot,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-File");
            startInfo.ArgumentList.Add(Path.Combine(repositoryRoot, script));

            foreach (string argument in arguments)
            {
                startInfo.ArgumentList.Add(argument);
            }

            using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("pwsh could not be started.");
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutSource.CancelAfter(timeout);
            Task<string> output = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
            Task<string> error = process.StandardError.ReadToEndAsync(CancellationToken.None);

            try
            {
                await process.WaitForExitAsync(timeoutSource.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);

                if (token.IsCancellationRequested)
                {
                    throw;
                }

                throw new TimeoutException(script + " did not finish within " + timeout.TotalMinutes + " minutes.");
            }

            string text = await output.ConfigureAwait(false) + Environment.NewLine + await error.ConfigureAwait(false);
            return new ComplianceDockerHarnessResult(process.ExitCode, text.Length <= OutputTailLength ? text : text.Substring(text.Length - OutputTailLength));
        }
    }
}
