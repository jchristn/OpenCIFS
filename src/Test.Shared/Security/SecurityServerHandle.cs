namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// In-process direct-TCP server on host loopback with one share and the default test account.
    /// </summary>
    internal sealed class SecurityServerHandle : IAsyncDisposable
    {
        private readonly CancellationTokenSource _Cancellation;
        private readonly Task _ServerTask;
        private readonly ConcurrentQueue<string> _Diagnostics;

        private SecurityServerHandle(int port, string sharePath, ConcurrentQueue<string> diagnostics, CancellationTokenSource cancellation, Task serverTask)
        {
            Port = port;
            SharePath = sharePath;
            _Diagnostics = diagnostics;
            _Cancellation = cancellation;
            _ServerTask = serverTask;
        }

        /// <summary>
        /// Server diagnostic messages and connection exceptions, for failure messages.
        /// </summary>
        internal string Diagnostics => string.Join(Environment.NewLine, _Diagnostics);

        /// <summary>
        /// Listening port.
        /// </summary>
        internal int Port { get; }

        /// <summary>
        /// Share root directory.
        /// </summary>
        internal string SharePath { get; }

        /// <summary>
        /// Start a server.
        /// </summary>
        /// <param name="port">Port to bind on 127.0.0.1.</param>
        /// <param name="configure">Options customization.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Handle.</returns>
        internal static async Task<SecurityServerHandle> StartAsync(int port, Action<OpenCifsServerOptions> configure, CancellationToken cancellationToken)
        {
            string sharePath = Path.Combine(Path.GetTempPath(), "ocifs-sec-" + Guid.NewGuid().ToString("N"));
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port
            };
            ConcurrentQueue<string> diagnostics = new ConcurrentQueue<string>();
            options.DiagnosticLogger = message => diagnostics.Enqueue(message);
            configure(options);
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            builder.AddFileSystemShare(new OpenCifsServerFileSystemShare { ShareName = SecurityTestSupport.ShareName, RootPath = sharePath, CreateRootIfMissing = true });
            builder.AddAccount(new OpenCifsServerAccount(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain));
            CancellationTokenSource cancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer(exception => diagnostics.Enqueue("connection exception: " + exception)).RunAsync(cancellation.Token);
            SecurityServerHandle handle = new SecurityServerHandle(port, sharePath, diagnostics, cancellation, serverTask);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, cancellationToken).ConfigureAwait(false);
                return handle;
            }
            catch
            {
                await handle.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// Stop the server and delete the share root.
        /// </summary>
        /// <returns>Task.</returns>
        public async ValueTask DisposeAsync()
        {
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

                if (Directory.Exists(SharePath))
                {
                    Directory.Delete(SharePath, recursive: true);
                }
            }
        }
    }
}
