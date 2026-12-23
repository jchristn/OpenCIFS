namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;

    /// <summary>
    /// Docker conventions of the Kerberos interop suite: every container is named
    /// <c>&lt;OPENCIFS_DOCKER_NAME_PREFIX&gt;-krb-*</c> (default prefix <c>ocifs-krb</c>) and labelled
    /// <see cref="RunLabel" />, and every host port comes from 23100 to 23199.
    /// </summary>
    internal static class KerberosDocker
    {
        /// <summary>
        /// Peer image tag built from eng/docker/kerberos-interop.
        /// </summary>
        internal const string ImageName = "ocifs-krb-peer:1";

        /// <summary>
        /// Label put on every container the suite creates.
        /// </summary>
        internal const string RunLabel = "ocifs-krb-interop=1";

        private const string NamePrefixVariable = "OPENCIFS_DOCKER_NAME_PREFIX";
        private const string DefaultNamePrefix = "ocifs-krb";
        private const int FirstPort = 23100;
        private const int LastPort = 23199;

        private static readonly object _PortLock = new object();
        private static readonly Lazy<string?> _MountSkipReason = new Lazy<string?>(ProbeKernelUpcall, LazyThreadSafetyMode.ExecutionAndPublication);
        private static int _NextPort = FirstPort;

        /// <summary>
        /// Container name prefix.
        /// </summary>
        internal static string NamePrefix
        {
            get
            {
                string? value = Environment.GetEnvironmentVariable(NamePrefixVariable);
                return string.IsNullOrEmpty(value) ? DefaultNamePrefix : value + "-krb";
            }
        }

        /// <summary>
        /// Why <c>mount.cifs sec=krb5</c> cannot run, or <c>null</c>. The kernel CIFS client asks for its Kerberos
        /// blob through a request-key upcall (cifs.upcall); a kernel built without CONFIG_CIFS_UPCALL, such as the
        /// Docker Desktop LinuxKit kernel, fails every sec=krb5 mount with EOPNOTSUPP.
        /// </summary>
        internal static string? MountSkipReason => SecurityDocker.PrivilegedSkipReason ?? _MountSkipReason.Value;

        /// <summary>
        /// Allocate an unused host port from 23100 to 23199.
        /// </summary>
        /// <returns>Port.</returns>
        /// <exception cref="InvalidOperationException">No port is free.</exception>
        internal static int AllocatePort()
        {
            lock (_PortLock)
            {
                for (int attempt = 0; attempt <= LastPort - FirstPort; attempt++)
                {
                    int port = _NextPort;
                    _NextPort = port == LastPort ? FirstPort : port + 1;

                    try
                    {
                        TcpListener listener = new TcpListener(IPAddress.Loopback, port);
                        listener.Start();
                        listener.Stop();
                        return port;
                    }
                    catch (SocketException)
                    {
                    }
                }
            }

            throw new InvalidOperationException("No free host port in 23100-23199.");
        }

        /// <summary>
        /// Arguments that start a labelled, named container, up to but not including the image.
        /// </summary>
        /// <param name="nameSuffix">Name suffix.</param>
        /// <param name="detached">Detach (<c>-d</c>) or run once (<c>--rm</c>).</param>
        /// <param name="serviceHosts">Host names to point at the machine that runs the OpenCIFS server.</param>
        /// <returns>Argument list.</returns>
        internal static List<string> RunArguments(string nameSuffix, bool detached, IEnumerable<string> serviceHosts)
        {
            List<string> arguments = new List<string> { "run", detached ? "-d" : "--rm", "--name", NamePrefix + "-" + nameSuffix + "-" + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel };
            string target = SecurityDocker.UseHostNetwork ? "127.0.0.1" : "host-gateway";

            if (SecurityDocker.UseHostNetwork)
            {
                arguments.Add("--network");
                arguments.Add("host");
            }

            foreach (string host in serviceHosts)
            {
                arguments.Add("--add-host");
                arguments.Add(host + ":" + target);
            }

            return arguments;
        }

        private static string? ProbeKernelUpcall()
        {
            try
            {
                List<string> arguments = new List<string> { "run", "--rm", "--name", NamePrefix + "-probe-" + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel, "debian:bookworm-slim", "sh", "-c", "if [ -r /proc/config.gz ]; then zcat /proc/config.gz | grep -q '^CONFIG_CIFS_UPCALL=y'; else exit 0; fi" };
                SecurityProcessResult result = SecurityDocker.RunAsync(arguments, TimeSpan.FromSeconds(120), CancellationToken.None).GetAwaiter().GetResult();
                return result.ExitCode == 0
                    ? null
                    : "The Docker kernel is built without CONFIG_CIFS_UPCALL, so mount.cifs sec=krb5 cannot get a Kerberos blob (cifs.upcall); this is the case for Docker Desktop's LinuxKit kernel.";
            }
            catch (Exception exception) when (exception is System.ComponentModel.Win32Exception || exception is TimeoutException || exception is InvalidOperationException)
            {
                return "Could not probe the Docker kernel: " + exception.Message;
            }
        }
    }
}
