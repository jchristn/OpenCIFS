namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Client construction shared by the client compliance cases: the test account and a client pinned to one dialect
    /// (<see cref="OpenCifsClientOptions.MinimumDialect" /> = <see cref="OpenCifsClientOptions.MaximumDialect" />).
    /// </summary>
    internal static class ComplianceClientSupport
    {
        internal const string DockerTag = "docker";

        internal static OpenCifsClientCredential Credential()
        {
            return new OpenCifsClientCredential
            {
                UserName = ComplianceServer.UserName,
                UserDomain = ComplianceServer.UserDomain,
                Password = ComplianceServer.Password
            };
        }

        internal static OpenCifsClientOptions PinnedOptions(SmbDialect dialect, int port, bool requireSigning, bool preferEncryption)
        {
            return new OpenCifsClientOptions
            {
                ServerName = "127.0.0.1",
                ServerPort = port,
                MinimumDialect = dialect,
                MaximumDialect = dialect,
                RequireSigning = requireSigning,
                PreferEncryption = preferEncryption,
                ConnectTimeoutMs = 15000
            };
        }

        internal static async Task<OpenCifsClientConnection> ConnectAsync(OpenCifsClientOptions options, CancellationToken token)
        {
            OpenCifsClientConnection client = new OpenCifsClientConnection(options);

            try
            {
                await client.ConnectAndAuthenticateAsync(Credential(), token).ConfigureAwait(false);
                return client;
            }
            catch
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
    }
}
