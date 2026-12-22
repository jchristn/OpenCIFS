namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.Sockets;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Security.Tests.Shared;

    /// <summary>
    /// Docker access for the Interop-ClusterDocker suite. Every container carries the <c>ocifs-conc-</c> name prefix and
    /// the <see cref="RunLabel" /> label, and every host port comes from 22200 to 22299.
    /// </summary>
    internal static class ClusterDocker
    {
        /// <summary>
        /// Peer image tag, built from eng/docker/security-interop (smbclient, mount.cifs, Python 3).
        /// </summary>
        internal const string ImageName = "ocifs-conc-peer:1";

        /// <summary>
        /// Label put on every container the suite creates, used to remove them all afterwards.
        /// </summary>
        internal const string RunLabel = "ocifs-conc-interop=1";

        private const int FirstPort = 22200;
        private const int LastPort = 22299;

        private static readonly Lazy<string?> _PrivilegedSkipReason = new Lazy<string?>(ProbePrivileged, LazyThreadSafetyMode.ExecutionAndPublication);
        private static readonly object _PortLock = new object();
        private static int _NextPort = FirstPort;

        /// <summary>
        /// Reason Docker cases skip, or <c>null</c> when Docker is usable.
        /// </summary>
        internal static string? DockerSkipReason => SecurityDocker.DockerSkipReason;

        /// <summary>
        /// Reason privileged (mount.cifs) cases skip, or <c>null</c> when privileged containers can mount CIFS.
        /// </summary>
        internal static string? PrivilegedSkipReason => DockerSkipReason ?? _PrivilegedSkipReason.Value;

        /// <summary>
        /// Whether containers reach host loopback through the host network (Linux) rather than host.docker.internal.
        /// </summary>
        internal static bool UseHostNetwork => RuntimeInformation.IsOSPlatform(OSPlatform.Linux);

        /// <summary>
        /// Address a container uses to reach a server listening on host loopback.
        /// </summary>
        internal static string HostAddressForContainers => UseHostNetwork ? "127.0.0.1" : "host.docker.internal";

        /// <summary>
        /// Allocate unused host ports from the suite's range.
        /// </summary>
        /// <param name="count">Number of ports.</param>
        /// <returns>Ports.</returns>
        internal static IReadOnlyList<int> AllocatePorts(int count)
        {
            List<int> ports = new List<int>();

            lock (_PortLock)
            {
                for (int attempt = 0; attempt <= LastPort - FirstPort && ports.Count < count; attempt++)
                {
                    int port = _NextPort;
                    _NextPort = port == LastPort ? FirstPort : port + 1;

                    if (IsPortFree(port))
                    {
                        ports.Add(port);
                    }
                }
            }

            if (ports.Count < count)
            {
                throw new InvalidOperationException("Not enough free host ports in 22200-22299.");
            }

            return ports;
        }

        /// <summary>
        /// Arguments that start a labelled, auto-removed container named with the suite prefix.
        /// </summary>
        /// <param name="nameSuffix">Name suffix after <c>ocifs-conc-</c>.</param>
        /// <param name="privileged">Whether the container is privileged (needed by mount.cifs).</param>
        /// <returns>Argument list up to, but not including, the image.</returns>
        internal static List<string> RunArguments(string nameSuffix, bool privileged)
        {
            List<string> arguments = new List<string> { "run", "--rm", "--name", "ocifs-conc-" + nameSuffix + "-" + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel };

            if (privileged)
            {
                arguments.Add("--privileged");
            }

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
        internal static Task<SecurityProcessResult> RunAsync(IEnumerable<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            return SecurityDocker.RunAsync(arguments, timeout, cancellationToken);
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

        private static string? ProbePrivileged()
        {
            try
            {
                List<string> arguments = RunArguments("probe", privileged: true);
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
