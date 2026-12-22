namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Net;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Docker access for the Security-DockerInterop suite. Every container carries the <c>ocifs-sec-</c> name prefix and
    /// the <see cref="RunLabel" /> label, and every host port comes from 22100 to 22199.
    /// </summary>
    internal static class SecurityDocker
    {
        /// <summary>
        /// Peer image tag built from eng/docker/security-interop.
        /// </summary>
        internal const string ImageName = "ocifs-sec-peer:1";

        /// <summary>
        /// Label put on every container the suite creates, used to remove them all afterwards.
        /// </summary>
        internal const string RunLabel = "ocifs-sec-interop=1";

        /// <summary>
        /// Environment variable that, when set to 1, skips the Docker suite.
        /// </summary>
        internal const string SkipEnvironmentVariable = "OPENCIFS_SKIP_DOCKER";

        private const int FirstPort = 22100;
        private const int LastPort = 22199;
        private const int ProbeTimeoutSeconds = 20;

        private static readonly Lazy<string?> _DockerSkipReason = new Lazy<string?>(ProbeDocker, LazyThreadSafetyMode.ExecutionAndPublication);
        private static readonly Lazy<string?> _PrivilegedSkipReason = new Lazy<string?>(ProbePrivileged, LazyThreadSafetyMode.ExecutionAndPublication);
        private static readonly object _PortLock = new object();
        private static int _NextPort = FirstPort;

        /// <summary>
        /// Reason Docker cases skip, or <c>null</c> when Docker is usable.
        /// </summary>
        internal static string? DockerSkipReason => _DockerSkipReason.Value;

        /// <summary>
        /// Reason privileged cases skip, or <c>null</c> when privileged containers can mount CIFS.
        /// </summary>
        internal static string? PrivilegedSkipReason => _DockerSkipReason.Value ?? _PrivilegedSkipReason.Value;

        /// <summary>
        /// Whether containers reach host loopback through the host network (Linux) rather than host.docker.internal.
        /// </summary>
        internal static bool UseHostNetwork => RuntimeInformation.IsOSPlatform(OSPlatform.Linux);

        /// <summary>
        /// Address a container uses to reach a server listening on host loopback.
        /// </summary>
        internal static string HostAddressForContainers => UseHostNetwork ? "127.0.0.1" : "host.docker.internal";

        /// <summary>
        /// Allocate an unused host port from the suite's range.
        /// </summary>
        /// <returns>Port.</returns>
        internal static int AllocatePort()
        {
            lock (_PortLock)
            {
                for (int attempt = 0; attempt <= LastPort - FirstPort; attempt++)
                {
                    int port = _NextPort;
                    _NextPort = port == LastPort ? FirstPort : port + 1;

                    if (IsPortFree(port))
                    {
                        return port;
                    }
                }
            }

            throw new InvalidOperationException("No free host port in 22100-22199.");
        }

        /// <summary>
        /// Arguments that start a labelled, auto-removed container named with the suite prefix.
        /// </summary>
        /// <param name="nameSuffix">Name suffix after <c>ocifs-sec-</c>.</param>
        /// <param name="detached">Whether to detach.</param>
        /// <returns>Argument list up to, but not including, the image.</returns>
        internal static List<string> RunArguments(string nameSuffix, bool detached)
        {
            List<string> arguments = new List<string> { "run", detached ? "-d" : "--rm", "--name", "ocifs-sec-" + nameSuffix + "-" + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel };

            if (UseHostNetwork)
            {
                arguments.Add("--network");
                arguments.Add("host");
            }

            return arguments;
        }

        /// <summary>
        /// Run docker with the given arguments.
        /// </summary>
        /// <param name="arguments">Arguments.</param>
        /// <param name="timeout">Timeout.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Result.</returns>
        internal static async Task<SecurityProcessResult> RunAsync(IEnumerable<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            ProcessStartInfo startInfo = new ProcessStartInfo("docker")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };

            foreach (string argument in arguments)
            {
                startInfo.ArgumentList.Add(argument);
            }

            using Process process = new Process { StartInfo = startInfo };
            StringBuilder output = new StringBuilder();
            object outputLock = new object();
            process.OutputDataReceived += (sender, e) => Append(output, outputLock, e.Data);
            process.ErrorDataReceived += (sender, e) => Append(output, outputLock, e.Data);
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);

            try
            {
                await process.WaitForExitAsync(timeoutSource.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                throw new TimeoutException("docker " + string.Join(" ", startInfo.ArgumentList) + " did not finish within " + timeout.TotalSeconds + " seconds.");
            }

            process.WaitForExit();

            lock (outputLock)
            {
                return new SecurityProcessResult(process.ExitCode, output.ToString());
            }
        }

        /// <summary>
        /// Remove every container that carries <see cref="RunLabel" />.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        internal static async Task RemoveLabelledContainersAsync(CancellationToken cancellationToken)
        {
            SecurityProcessResult list = await RunAsync(new[] { "ps", "-aq", "--filter", "label=" + RunLabel }, TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);

            foreach (string id in list.Output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                await RunAsync(new[] { "rm", "-f", id.Trim() }, TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
            }
        }

        private static void Append(StringBuilder output, object outputLock, string? line)
        {
            if (line == null)
            {
                return;
            }

            lock (outputLock)
            {
                output.AppendLine(line);
            }
        }

        private static bool IsPortFree(int port)
        {
            try
            {
                TcpListener listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                listener.Stop();
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }

        private static string? ProbeDocker()
        {
            if (string.Equals(Environment.GetEnvironmentVariable(SkipEnvironmentVariable), "1", StringComparison.Ordinal))
            {
                return "Docker interop is disabled because " + SkipEnvironmentVariable + "=1.";
            }

            try
            {
                SecurityProcessResult result = RunAsync(new[] { "info", "--format", "{{.OSType}}" }, TimeSpan.FromSeconds(ProbeTimeoutSeconds), CancellationToken.None).GetAwaiter().GetResult();

                if (result.ExitCode != 0)
                {
                    return "Docker is not available: 'docker info' exited with " + result.ExitCode + ".";
                }

                if (!result.Output.Contains("linux", StringComparison.OrdinalIgnoreCase))
                {
                    return "Docker is not running Linux containers.";
                }

                return null;
            }
            catch (Exception exception) when (exception is System.ComponentModel.Win32Exception || exception is TimeoutException || exception is InvalidOperationException)
            {
                return "Docker is not available: " + exception.Message;
            }
        }

        private static string? ProbePrivileged()
        {
            try
            {
                List<string> arguments = RunArguments("probe", detached: false);
                arguments.Insert(1, "--privileged");
                arguments.AddRange(new[] { "debian:bookworm-slim", "sh", "-c", "grep -qw cifs /proc/filesystems || test -d /sys/module/cifs" });
                SecurityProcessResult result = RunAsync(arguments, TimeSpan.FromSeconds(120), CancellationToken.None).GetAwaiter().GetResult();
                return result.ExitCode == 0
                    ? null
                    : "Privileged containers are unavailable or the Docker kernel has no CIFS client: " + result.Output.Trim();
            }
            catch (Exception exception) when (exception is System.ComponentModel.Win32Exception || exception is TimeoutException || exception is InvalidOperationException)
            {
                return "Privileged containers are unavailable: " + exception.Message;
            }
        }
    }
}
