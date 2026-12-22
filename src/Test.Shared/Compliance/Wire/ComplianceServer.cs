namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server;

    /// <summary>
    /// An in-process <see cref="OpenCifsDirectTcpServer" /> on a loopback port with an in-memory share named
    /// <c>share</c>, the srvsvc endpoint on IPC$, and the test account. The cases reach it only through TCP.
    /// </summary>
    internal sealed class ComplianceServer : IAsyncDisposable
    {
        internal const string ShareName = "share";
        internal const string UserName = SecurityTestSupport.UserName;
        internal const string UserDomain = SecurityTestSupport.UserDomain;
        internal const string Password = SecurityTestSupport.Password;

        private readonly CancellationTokenSource _Cancellation;
        private readonly Task _ServerTask;
        private readonly ConcurrentQueue<string> _Diagnostics;

        private ComplianceServer(int port, OpenCifsServerOptions options, ConcurrentQueue<string> diagnostics, CancellationTokenSource cancellation, Task serverTask)
        {
            Port = port;
            Options = options;
            _Diagnostics = diagnostics;
            _Cancellation = cancellation;
            _ServerTask = serverTask;
        }

        internal int Port { get; }

        internal OpenCifsServerOptions Options { get; }

        internal string Diagnostics => string.Join(Environment.NewLine, _Diagnostics);

        /// <summary>
        /// Start a server. The defaults are the library defaults except that signing is not required and SMB 3.x
        /// encryption is not required, so each case opts into the policy it checks.
        /// </summary>
        internal static async Task<ComplianceServer> StartAsync(Action<OpenCifsServerOptions>? configure, CancellationToken cancellationToken, Action<OpenCifsServerInMemoryFileSystem>? configureFileSystem = null, Func<IOpenCifsFileSystem, IOpenCifsFileSystem>? wrapFileSystem = null)
        {
            int port = SecurityTestSupport.AllocatePort();
            ConcurrentQueue<string> diagnostics = new ConcurrentQueue<string>();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port,
                RequireSigning = false,
                RequireEncryptionForSmb3 = false
            };
            options.DiagnosticLogger = message => diagnostics.Enqueue(message);
            configure?.Invoke(options);
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            OpenCifsServerInMemoryFileSystem fileSystem = new OpenCifsServerInMemoryFileSystem(false);
            configureFileSystem?.Invoke(fileSystem);
            builder.AddShare(ShareName, wrapFileSystem == null ? fileSystem : wrapFileSystem(fileSystem));
            builder.AddSrvsvcShareEnumerationEndpoint();
            builder.AddAccount(new OpenCifsServerAccount(UserName, Password, UserDomain));
            CancellationTokenSource cancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer(exception => diagnostics.Enqueue("connection exception: " + exception.GetType().Name + ": " + exception.Message)).RunAsync(cancellation.Token);
            ComplianceServer server = new ComplianceServer(port, options, diagnostics, cancellation, serverTask);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, cancellationToken).ConfigureAwait(false);
                return server;
            }
            catch
            {
                await server.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        internal Task<ComplianceConnection> ConnectAsync(CancellationToken cancellationToken)
        {
            return ComplianceConnection.ConnectAsync(Port, cancellationToken);
        }

        public async ValueTask DisposeAsync()
        {
            string? dumpPath = Environment.GetEnvironmentVariable("OPENCIFS_COMPLIANCE_DIAGNOSTICS");

            if (!string.IsNullOrEmpty(dumpPath))
            {
                System.IO.File.AppendAllText(dumpPath, "==== server on port " + Port + Environment.NewLine + Diagnostics + Environment.NewLine);
            }

            _Cancellation.Cancel();

            try
            {
                await _ServerTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                _Cancellation.Dispose();
            }
        }
    }
}
