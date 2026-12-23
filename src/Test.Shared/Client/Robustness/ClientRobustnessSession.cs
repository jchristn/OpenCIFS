namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A client connected to a <see cref="HostileServer" /> with its share open, for one targeted misbehavior case.
    /// </summary>
    internal sealed class ClientRobustnessSession : IAsyncDisposable
    {
        internal static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(10);

        private ClientRobustnessSession(OpenCifsClient client)
        {
            Client = client;
        }

        internal OpenCifsClient Client { get; }

        internal OpenCifsShareSession? Share { get; private set; }

        internal static OpenCifsClient Build(SmbDialect dialect, int port, bool preferEncryption, int requestTimeoutMs, int connectTimeoutMs)
        {
            return new OpenCifsClientBuilder()
                .WithServer("127.0.0.1", port)
                .WithDialectRange(dialect, dialect)
                .WithSigningRequired(true)
                .WithPreferredEncryption(preferEncryption)
                .WithConnectTimeoutMs(connectTimeoutMs)
                .WithRequestTimeoutMs(requestTimeoutMs)
                .WithDisconnectTimeoutMs(500)
                .Build();
        }

        /// <summary>
        /// Connect, authenticate and open the share; each step must succeed.
        /// </summary>
        internal static async Task<ClientRobustnessSession> OpenAsync(HostileServer server, bool preferEncryption, int requestTimeoutMs, CancellationToken token)
        {
            ClientRobustnessSession session = new ClientRobustnessSession(Build(server.Dialect, server.Port, preferEncryption, requestTimeoutMs, 10000));

            try
            {
                await Succeeds("ConnectAsync", cancellation => session.Client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                await Succeeds(
                    "OpenShareAsync",
                    async cancellation =>
                    {
                        session.Share = await session.Client.OpenShareAsync(HostileServer.ShareName, cancellation).ConfigureAwait(false);
                    },
                    token).ConfigureAwait(false);
                return session;
            }
            catch
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// Run a step that must succeed within <see cref="StepTimeout" />.
        /// </summary>
        internal static async Task Succeeds(string what, Func<CancellationToken, Task> operation, CancellationToken token)
        {
            Exception? failure = await ClientRobustnessAssert.RunAsync(what, StepTimeout, operation, token).ConfigureAwait(false);

            if (failure != null)
            {
                throw new InvalidOperationException(what + " failed: " + failure.GetType().Name + ": " + failure.Message, failure);
            }
        }

        /// <summary>
        /// Require that the client has closed its connection.
        /// </summary>
        internal void RequireDisconnected(string because)
        {
            if (Client.IsConnected)
            {
                throw new InvalidOperationException("The client is still connected after " + because + "; [MS-SMB2] requires a disconnect.");
            }
        }

        /// <summary>
        /// Require that a later operation on the dead connection fails at once with a documented client exception.
        /// </summary>
        internal async Task RequireLaterOperationsFailAsync(CancellationToken token)
        {
            Exception? failure = await ClientRobustnessAssert.RunAsync("EchoAsync after the failure", TimeSpan.FromSeconds(3), cancellation => Client.EchoAsync(cancellation), token).ConfigureAwait(false);

            if (!(failure is OpenCifsClientException))
            {
                throw new InvalidOperationException("EchoAsync on the closed connection ended with " + (failure == null ? "success" : failure.GetType().Name) + "; an OpenCifsClientException was expected.");
            }
        }

        public async ValueTask DisposeAsync()
        {
            Exception? failure = await ClientRobustnessAssert.RunAsync(
                "DisposeAsync",
                StepTimeout,
                async cancellation =>
                {
                    if (Share != null)
                    {
                        await Share.DisposeAsync().ConfigureAwait(false);
                    }

                    await Client.DisposeAsync().ConfigureAwait(false);
                },
                CancellationToken.None).ConfigureAwait(false);

            if (failure != null && !(failure is OpenCifsClientException))
            {
                throw new InvalidOperationException("DisposeAsync failed with " + failure.GetType().Name + ": " + failure.Message, failure);
            }
        }
    }
}
