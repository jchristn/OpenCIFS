namespace OpenCIFS.Interop.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Samba's smbtorture against the sample server with an in-memory share, run in Docker by eng/run-smbtorture.ps1.
    /// </summary>
    internal static class SmbtortureSuite
    {
        internal const string SuiteId = "Interop-Smbtorture";

        internal const string EnableVariable = "OPENCIFS_SMBTORTURE_DOCKER";

        internal const string NamePrefixVariable = "OPENCIFS_SMBTORTURE_PREFIX";

        private const string ExpectedFailuresPath = "eng/smbtorture/expected-failures.txt";

        private const string HarnessPath = "eng/run-smbtorture.ps1";

        internal static TestSuiteDescriptor Create()
        {
            string? dockerSkipReason = string.Equals(Environment.GetEnvironmentVariable(EnableVariable), "1", StringComparison.Ordinal)
                ? null
                : "Set " + EnableVariable + "=1 to run smbtorture in Docker (needs Docker and pwsh; builds two images and takes several minutes).";

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "smbtorture against the in-memory sample server",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ExpectedFailuresGiveEveryEntryAReason",
                        displayName: "Every entry in eng/smbtorture/expected-failures.txt names one smb2 subtest once and says why it fails",
                        executeAsync: token =>
                        {
                            string[] lines = File.ReadAllLines(RepositoryPaths.FromRoot(ExpectedFailuresPath));
                            HashSet<string> names = new HashSet<string>(StringComparer.Ordinal);

                            for (int index = 0; index < lines.Length; index++)
                            {
                                string line = lines[index].Trim();

                                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal))
                                {
                                    continue;
                                }

                                int reasonIndex = line.IndexOf('#');
                                TestAssertions.True(reasonIndex > 0, "Line " + (index + 1) + " has a '# reason'.");
                                string name = line.Substring(0, reasonIndex).Trim();
                                string reason = line.Substring(reasonIndex + 1).Trim();
                                TestAssertions.True(name.StartsWith("smb2.", StringComparison.Ordinal), "Line " + (index + 1) + " names an smb2 subtest.");
                                TestAssertions.True(reason.Length != 0, "Line " + (index + 1) + " gives a reason.");
                                TestAssertions.True(names.Add(name), "'" + name + "' is listed once.");
                            }

                            TestAssertions.True(names.Count != 0, "The file lists the known failures.");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "SmbtortureMatchesExpectedFailures",
                        displayName: "smbtorture smb2.create, read, rename, dir, getinfo, setinfo, delete-on-close-perms, lock, oplock and lease fail exactly as eng/smbtorture/expected-failures.txt says",
                        executeAsync: RunHarnessAsync,
                        skipReason: dockerSkipReason)
                });
        }

        private static async Task RunHarnessAsync(CancellationToken token)
        {
            string repositoryRoot = RepositoryPaths.GetRepositoryRoot();
            string namePrefix = Environment.GetEnvironmentVariable(NamePrefixVariable) ?? "opencifs-smbtorture";
            ProcessStartInfo startInfo = new ProcessStartInfo("pwsh")
            {
                WorkingDirectory = repositoryRoot,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-File");
            startInfo.ArgumentList.Add(Path.Combine(repositoryRoot, HarnessPath));
            startInfo.ArgumentList.Add("-NamePrefix");
            startInfo.ArgumentList.Add(namePrefix);

            using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("pwsh could not be started.");
            Task<string> output = process.StandardOutput.ReadToEndAsync(token);
            Task<string> error = process.StandardError.ReadToEndAsync(token);

            try
            {
                await process.WaitForExitAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw;
            }

            string outputText = await output.ConfigureAwait(false);
            string errorText = await error.ConfigureAwait(false);
            TestAssertions.Equal(0, process.ExitCode, "eng/run-smbtorture.ps1 reported unexpected results:" + Environment.NewLine + Tail(outputText) + Environment.NewLine + Tail(errorText));
        }

        private static string Tail(string text)
        {
            const int MaximumLength = 4000;
            return text.Length <= MaximumLength ? text : text.Substring(text.Length - MaximumLength);
        }
    }
}
