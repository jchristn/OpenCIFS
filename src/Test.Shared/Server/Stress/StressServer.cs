namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.Net;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Client.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server;

    /// <summary>
    /// One direct-TCP server instance for the stress and abrupt-disconnect suites. It serves the share
    /// <see cref="TestEnvironmentDefaults.DefaultShareName" /> from a temporary directory through a
    /// <see cref="HandleCountingFileSystem" />, records every exception the listener reports, and reads the server's own
    /// state (connections, opens, detached durable opens, pending notifications, shared-state entries) so a case can
    /// check that everything a client left behind is released.
    /// </summary>
    internal sealed class StressServer : IAsyncDisposable
    {
        private StressServer(string sharePath, HandleCountingFileSystem fileSystem, OpenCifsInMemorySharedStateStore store, OpenCifsServerOptions options)
        {
            SharePath = sharePath;
            FileSystem = fileSystem;
            Store = store;
            Options = options;
        }

        internal string SharePath { get; }

        internal HandleCountingFileSystem FileSystem { get; }

        internal OpenCifsInMemorySharedStateStore Store { get; }

        internal OpenCifsServerOptions Options { get; }

        internal int Port
        {
            get
            {
                return Options.BindPort;
            }
        }

        internal OpenCifsDirectTcpServer Server
        {
            get
            {
                return _Server!;
            }
        }

        /// <summary>
        /// Exceptions the listener reported (connection faults that carry an exception, cleanup failures).
        /// </summary>
        internal IReadOnlyCollection<Exception> Exceptions
        {
            get
            {
                return _Exceptions;
            }
        }

        internal int HostCount
        {
            get
            {
                return Server.SharedState.Hosts.Count;
            }
        }

        internal long OpenCount
        {
            get
            {
                long count = 0;

                foreach (OpenCifsServerHost host in Server.SharedState.Hosts)
                {
                    count += host.TelemetryOpenCount;
                }

                return count;
            }
        }

        internal long PendingNotifyCount
        {
            get
            {
                long count = 0;

                foreach (OpenCifsServerHost host in Server.SharedState.Hosts)
                {
                    count += host.TelemetryPendingChangeNotifyCount;
                }

                return count;
            }
        }

        internal long DetachedDurableOpenCount
        {
            get
            {
                return Server.SharedState.TelemetryDetachedDurableOpenCount;
            }
        }

        /// <summary>
        /// Start a server on a free loopback port (or <paramref name="bindAddress" /> and <paramref name="port" />).
        /// </summary>
        internal static async Task<StressServer> StartAsync(Action<OpenCifsServerOptions>? configure, CancellationToken token, string bindAddress = "127.0.0.1", int? port = null)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            HandleCountingFileSystem fileSystem = new HandleCountingFileSystem(ServerTestBackend.CreateFileSystem(sharePath));
            OpenCifsInMemorySharedStateStore store = new OpenCifsInMemorySharedStateStore();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = bindAddress,
                BindPort = port ?? SecurityTestSupport.AllocatePort(),
                SharedStateStore = store,
                BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(30)
            };
            configure?.Invoke(options);
            StressServer server = new StressServer(sharePath, fileSystem, store, options);
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            builder.AddShare(new OpenCifsServerShare(TestEnvironmentDefaults.DefaultShareName, fileSystem));
            builder.AddAccount(new OpenCifsServerAccount
            {
                UserName = TestEnvironmentDefaults.DefaultUserName,
                UserDomain = TestEnvironmentDefaults.DefaultUserDomain,
                Password = TestEnvironmentDefaults.DefaultPassword
            });
            server._Server = builder.BuildDirectTcpServer(exception => server._Exceptions.Enqueue(exception));
            server._Run = server._Server.RunAsync(server._Stop.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(options.BindPort, token).ConfigureAwait(false);
                return server;
            }
            catch
            {
                await server.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// A library client of this server.
        /// </summary>
        internal OpenCifsClient BuildClient(SmbDialect maximumDialect)
        {
            return new OpenCifsClientBuilder()
                .WithServer("127.0.0.1", Port)
                .WithDialectRange(SmbDialect.Smb2002, maximumDialect)
                .WithConnectTimeoutMs(10000)
                .Build();
        }

        internal async Task<ConnectedShare> ConnectAsync(SmbDialect maximumDialect, CancellationToken token)
        {
            OpenCifsClient client = BuildClient(maximumDialect);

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
        /// One line with every counter, for failure messages and run logs.
        /// </summary>
        internal string Describe()
        {
            return string.Format(
                CultureInfo.InvariantCulture,
                "connections={0} opens={1} detachedDurable={2} pendingNotify={3} storageHandles={4} sharedStateFiles={5} listenerExceptions={6}",
                HostCount,
                OpenCount,
                DetachedDurableOpenCount,
                PendingNotifyCount,
                FileSystem.OpenHandles,
                Store.FileCount,
                _Exceptions.Count) + DescribeHosts();
        }

        /// <summary>
        /// The remote TCP ports of the connections the server still has.
        /// </summary>
        internal IReadOnlyList<int> RemotePorts()
        {
            List<int> ports = new List<int>();
            IReadOnlyList<OpenCifsServerHost> hosts = Server.SharedState.Hosts;

            for (int index = 0; index < hosts.Count; index++)
            {
                IPEndPoint? endPoint = hosts[index].RemoteEndPoint;

                if (endPoint != null)
                {
                    ports.Add(endPoint.Port);
                }
            }

            return ports;
        }

        private string DescribeHosts()
        {
            StringBuilder builder = new StringBuilder();
            IReadOnlyList<OpenCifsServerHost> hosts = Server.SharedState.Hosts;

            for (int index = 0; index < hosts.Count; index++)
            {
                builder.Append(index == 0 ? "; connections from " : ", ");
                IPEndPoint? endPoint = hosts[index].RemoteEndPoint;
                builder.Append(endPoint == null ? "(no endpoint)" : endPoint.ToString());
            }

            return builder.ToString();
        }

        /// <summary>
        /// Wait until no connection, open, storage handle, pending notification or shared-state entry is left (durable
        /// opens may stay detached when <paramref name="allowDetachedDurable" /> is set), and fail with the counters when
        /// that does not happen within <paramref name="timeout" />.
        /// </summary>
        internal async Task AssertReleasedAsync(TimeSpan timeout, string because, CancellationToken token, bool allowDetachedDurable = false)
        {
            Stopwatch watch = Stopwatch.StartNew();

            while (true)
            {
                bool released = HostCount == 0 &&
                    OpenCount == 0 &&
                    PendingNotifyCount == 0 &&
                    (allowDetachedDurable || (DetachedDurableOpenCount == 0 && FileSystem.OpenHandles == 0 && Store.FileCount == 0));

                if (released)
                {
                    return;
                }

                if (watch.Elapsed > timeout)
                {
                    throw new InvalidOperationException(because + ": server state was not released within " + timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s (" + Describe() + "; open storage handles: " + FileSystem.DescribeOpenHandles() + ").");
                }

                await Task.Delay(50, token).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Fail when the listener reported any exception.
        /// </summary>
        internal void AssertNoListenerExceptions()
        {
            if (!_Exceptions.IsEmpty)
            {
                List<string> lines = new List<string>();

                foreach (Exception exception in _Exceptions)
                {
                    lines.Add(exception.GetType().FullName + ": " + exception.Message + Environment.NewLine + exception.StackTrace);
                }

                throw new InvalidOperationException("The listener reported " + _Exceptions.Count + " exception(s):" + Environment.NewLine + string.Join(Environment.NewLine, lines));
            }
        }

        public async ValueTask DisposeAsync()
        {
            _Stop.Cancel();

            try
            {
                await _Run.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                _Stop.Dispose();
                ServerConcurrencySuite.DeleteShareDirectory(SharePath);
            }
        }

        private readonly ConcurrentQueue<Exception> _Exceptions = new ConcurrentQueue<Exception>();
        private readonly CancellationTokenSource _Stop = new CancellationTokenSource();
        private OpenCifsDirectTcpServer? _Server;
        private Task _Run = Task.CompletedTask;
    }
}
