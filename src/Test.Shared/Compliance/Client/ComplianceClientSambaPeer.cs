namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;

    /// <summary>
    /// A Samba smbd container pinned to one dialect (<c>server min protocol</c> = <c>server max protocol</c>) with
    /// signing mandatory and, for SMB 3.x, encryption off or required. The image is built from
    /// eng/docker/ocifs-comp-cli-samba once per process; every container, the image and the label carry the
    /// <c>ocifs-comp-cli-</c> prefix and the published port comes from 22370 to 22399 on host loopback.
    /// </summary>
    internal sealed class ComplianceClientSambaPeer : IAsyncDisposable
    {
        internal const string ImageName = "ocifs-comp-cli-samba:1";
        internal const string RunLabel = "ocifs-comp-cli=1";
        internal const string ShareName = SecurityTestSupport.ShareName;

        private const int FirstPort = 22370;
        private const int LastPort = 22399;
        private const int ReadyAttempts = 60;
        private static readonly TimeSpan DockerTimeout = TimeSpan.FromMinutes(2);
        private static readonly TimeSpan BuildTimeout = TimeSpan.FromMinutes(10);
        private static readonly object _Lock = new object();
        private static Task? _ImageBuild;
        private static int _NextPort = FirstPort;

        private ComplianceClientSambaPeer(string containerId, int port)
        {
            ContainerId = containerId;
            Port = port;
        }

        internal string ContainerId { get; }

        internal int Port { get; }

        /// <summary>
        /// Why the Samba lanes skip, or <c>null</c> when Docker is usable (Docker missing or <c>OPENCIFS_SKIP_DOCKER=1</c>).
        /// </summary>
        internal static string? SkipReason => SecurityDocker.DockerSkipReason;

        internal static string ProtocolName(SmbDialect dialect)
        {
            switch (dialect)
            {
                case SmbDialect.Smb2002:
                    return "SMB2_02";
                case SmbDialect.Smb21:
                    return "SMB2_10";
                case SmbDialect.Smb30:
                    return "SMB3_00";
                case SmbDialect.Smb302:
                    return "SMB3_02";
                case SmbDialect.Smb311:
                    return "SMB3_11";
                default:
                    throw new ArgumentOutOfRangeException(nameof(dialect), "Samba has no SMB2 protocol name for " + dialect + ".");
            }
        }

        /// <summary>
        /// Start smbd pinned to <paramref name="dialect" /> and wait until a client pinned to it can negotiate.
        /// </summary>
        internal static async Task<ComplianceClientSambaPeer> StartAsync(SmbDialect dialect, bool encrypt, CancellationToken token)
        {
            string? skip = SkipReason;

            if (skip != null)
            {
                throw new InvalidOperationException(skip);
            }

            await EnsureImageAsync(token).ConfigureAwait(false);
            int port = AllocatePort();
            List<string> arguments = new List<string>
            {
                "run", "-d",
                "--name", "ocifs-comp-cli-samba-" + ProtocolName(dialect).ToLowerInvariant().Replace('_', '-') + "-" + Guid.NewGuid().ToString("N").Substring(0, 8),
                "--label", RunLabel,
                "-p", "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + ":445",
                "-e", "SAMBA_USERNAME=" + SecurityTestSupport.UserName,
                "-e", "SAMBA_PASSWORD=" + SecurityTestSupport.Password,
                "-e", "SAMBA_WORKGROUP=" + SecurityTestSupport.UserDomain,
                "-e", "SAMBA_PROTOCOL=" + ProtocolName(dialect),
                "-e", "SAMBA_ENCRYPT=" + (encrypt ? "required" : "off"),
                ImageName,
                "/usr/local/bin/start-samba.sh"
            };
            SecurityProcessResult started = await SecurityDocker.RunAsync(arguments, DockerTimeout, token).ConfigureAwait(false);

            if (started.ExitCode != 0)
            {
                throw new InvalidOperationException("Starting smbd failed:" + Environment.NewLine + started.Output);
            }

            ComplianceClientSambaPeer peer = new ComplianceClientSambaPeer(started.Output.Trim(), port);

            try
            {
                await peer.WaitReadyAsync(dialect, token).ConfigureAwait(false);
                return peer;
            }
            catch
            {
                await peer.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        internal async Task<string> LogsAsync(CancellationToken token)
        {
            SecurityProcessResult logs = await SecurityDocker.RunAsync(new[] { "logs", ContainerId }, DockerTimeout, token).ConfigureAwait(false);
            return logs.Output;
        }

        public async ValueTask DisposeAsync()
        {
            await SecurityDocker.RunAsync(new[] { "rm", "-f", ContainerId }, DockerTimeout, CancellationToken.None).ConfigureAwait(false);
        }

        private async Task WaitReadyAsync(SmbDialect dialect, CancellationToken token)
        {
            string lastError = string.Empty;

            for (int attempt = 0; attempt < ReadyAttempts; attempt++)
            {
                await using OpenCifsClientConnection client = new OpenCifsClientConnection(ComplianceClientSupport.PinnedOptions(dialect, Port, requireSigning: true, preferEncryption: false));
                OpenCifsClientResult result = await client.TryConnectAsync(token).ConfigureAwait(false);

                if (result.IsSuccess)
                {
                    return;
                }

                lastError = result.Exception?.Message ?? "unknown";
                await Task.Delay(500, token).ConfigureAwait(false);
            }

            string logs = await LogsAsync(token).ConfigureAwait(false);
            throw new TimeoutException("smbd did not accept SMB connections: " + lastError + Environment.NewLine + logs);
        }

        private static Task EnsureImageAsync(CancellationToken token)
        {
            lock (_Lock)
            {
                if (_ImageBuild == null || _ImageBuild.IsFaulted || _ImageBuild.IsCanceled)
                {
                    _ImageBuild = BuildImageAsync(token);
                }

                return _ImageBuild;
            }
        }

        private static async Task BuildImageAsync(CancellationToken token)
        {
            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "ocifs-comp-cli-samba");
            SecurityProcessResult build = await SecurityDocker.RunAsync(new[] { "build", "--label", RunLabel, "-t", ImageName, context }, BuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + ImageName + " failed:" + Environment.NewLine + build.Output);
            }
        }

        private static int AllocatePort()
        {
            lock (_Lock)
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

            throw new InvalidOperationException("No free host port in " + FirstPort + "-" + LastPort + ".");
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
    }
}
