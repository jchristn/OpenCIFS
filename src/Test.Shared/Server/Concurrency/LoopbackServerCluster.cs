namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Client.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;

    /// <summary>
    /// One or more direct-TCP server instances serving the same file system through one shared-state store, as the
    /// nodes of a cluster do. Releases every listener on <see cref="DisposeAsync" />.
    /// </summary>
    internal sealed class LoopbackServerCluster : IAsyncDisposable
    {
        private const string PortReservationLockName = "OpenCIFS.DirectTcpTestPortReservation";

        private LoopbackServerCluster(IOpenCifsFileSystem fileSystem, IOpenCifsSharedStateStore store)
        {
            FileSystem = fileSystem;
            Store = store;
        }

        /// <summary>
        /// File system every instance serves.
        /// </summary>
        internal IOpenCifsFileSystem FileSystem { get; }

        /// <summary>
        /// Store the instances share.
        /// </summary>
        internal IOpenCifsSharedStateStore Store { get; }

        /// <summary>
        /// Listener port of each instance.
        /// </summary>
        internal IReadOnlyList<int> Ports
        {
            get
            {
                return _Ports;
            }
        }

        /// <summary>
        /// Each instance.
        /// </summary>
        internal IReadOnlyList<OpenCifsDirectTcpServer> Servers
        {
            get
            {
                return _Servers;
            }
        }

        /// <summary>
        /// Start <paramref name="instanceCount" /> instances on free loopback ports, or on <paramref name="fixedPorts" />.
        /// </summary>
        /// <param name="fileSystem">File system every instance serves.</param>
        /// <param name="instanceCount">Number of instances.</param>
        /// <param name="breakAcknowledgmentTimeout">Break acknowledgment timeout of every instance.</param>
        /// <param name="bindAddress">Address to bind.</param>
        /// <param name="fixedPorts">Ports to use instead of free ones; one per instance.</param>
        /// <param name="token">Cancellation token.</param>
        /// <returns>Running cluster.</returns>
        internal static async Task<LoopbackServerCluster> StartAsync(
            IOpenCifsFileSystem fileSystem,
            int instanceCount,
            TimeSpan breakAcknowledgmentTimeout,
            string bindAddress,
            IReadOnlyList<int>? fixedPorts,
            CancellationToken token)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);
            LoopbackServerCluster cluster = new LoopbackServerCluster(fileSystem, new OpenCifsInMemorySharedStateStore());
            using CrossProcessTestLock portLock = new CrossProcessTestLock(PortReservationLockName);

            if (fixedPorts == null && !portLock.WaitOne(TimeSpan.FromSeconds(30)))
            {
                throw new InvalidOperationException("Timed out waiting to reserve the shared direct-TCP test port allocator.");
            }

            try
            {
                for (int index = 0; index < instanceCount; index++)
                {
                    int port = fixedPorts != null ? fixedPorts[index] : ReserveFreePort();
                    OpenCifsServerOptions options = new OpenCifsServerOptions
                    {
                        ServerName = "LAB-SERVER",
                        BindAddress = bindAddress,
                        BindPort = port,
                        SharedStateStore = cluster.Store,
                        InstanceId = "node-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        BreakAcknowledgmentTimeout = breakAcknowledgmentTimeout
                    };
                    OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
                    builder.AddShare(new OpenCifsServerShare(TestEnvironmentDefaults.DefaultShareName, fileSystem));
                    builder.AddAccount(new OpenCifsServerAccount
                    {
                        UserName = TestEnvironmentDefaults.DefaultUserName,
                        UserDomain = TestEnvironmentDefaults.DefaultUserDomain,
                        Password = TestEnvironmentDefaults.DefaultPassword
                    });
                    OpenCifsDirectTcpServer server = builder.BuildDirectTcpServer();
                    CancellationTokenSource stop = new CancellationTokenSource();
                    cluster._Ports.Add(port);
                    cluster._Servers.Add(server);
                    cluster._Stops.Add(stop);
                    cluster._Runs.Add(server.RunAsync(stop.Token));
                    await ClientTestSupport.WaitForDirectTcpServerAsync(port, token).ConfigureAwait(false);
                }

                return cluster;
            }
            catch
            {
                await cluster.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            finally
            {
                if (fixedPorts == null)
                {
                    portLock.Release();
                }
            }
        }

        /// <summary>
        /// Client for instance <paramref name="index" />.
        /// </summary>
        /// <param name="index">Instance index.</param>
        /// <returns>Unconnected client.</returns>
        internal OpenCifsClient BuildClient(int index)
        {
            return new OpenCifsClientBuilder()
                .WithServer("127.0.0.1", _Ports[index])
                .WithDialectRange(SmbDialect.Smb2002, SmbDialect.Smb21)
                .WithConnectTimeoutMs(10000)
                .Build();
        }

        /// <summary>
        /// Connect a client to instance <paramref name="index" /> and open the default share.
        /// </summary>
        /// <param name="index">Instance index.</param>
        /// <param name="token">Cancellation token.</param>
        /// <returns>Connected client and share.</returns>
        internal async Task<ConnectedShare> ConnectAsync(int index, CancellationToken token)
        {
            OpenCifsClient client = BuildClient(index);

            try
            {
                await client.ConnectAsync(ClientTestSupport.CreateCredential(), token).ConfigureAwait(false);
                OpenCifsShareSession share = await client.OpenShareAsync(TestEnvironmentDefaults.DefaultShareName, token).ConfigureAwait(false);
                return new ConnectedShare(client, share);
            }
            catch
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// Stop instance <paramref name="index" />: its listener and connections end and it unregisters from the store.
        /// </summary>
        /// <param name="index">Instance index.</param>
        /// <returns>Task.</returns>
        internal async Task StopAsync(int index)
        {
            _Stops[index].Cancel();

            try
            {
                await _Runs[index].ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        /// <inheritdoc />
        public async ValueTask DisposeAsync()
        {
            for (int index = 0; index < _Stops.Count; index++)
            {
                await StopAsync(index).ConfigureAwait(false);
                _Stops[index].Dispose();
            }

            _Stops.Clear();
            _Runs.Clear();
        }

        private static int ReserveFreePort()
        {
            TcpListener probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private readonly List<int> _Ports = new List<int>();
        private readonly List<OpenCifsDirectTcpServer> _Servers = new List<OpenCifsDirectTcpServer>();
        private readonly List<CancellationTokenSource> _Stops = new List<CancellationTokenSource>();
        private readonly List<Task> _Runs = new List<Task>();
    }
}
