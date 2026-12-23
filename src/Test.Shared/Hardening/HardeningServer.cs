namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server;

    /// <summary>
    /// A direct-TCP server on a loopback port for the hardening suites, over an in-memory share, that records every
    /// exception a connection ends with. <see cref="DisposeAsync" /> stops it and waits for the listener.
    /// </summary>
    internal sealed class HardeningServer : IAsyncDisposable
    {
        private readonly CancellationTokenSource _Cancellation;
        private readonly Task _ServerTask;
        private readonly ConcurrentQueue<Exception> _Exceptions;

        private HardeningServer(int port, OpenCifsServerOptions options, OpenCifsDirectTcpServer server, OpenCifsInMemorySharedStateStore store, ConcurrentQueue<Exception> exceptions, CancellationTokenSource cancellation, Task serverTask)
        {
            Port = port;
            Options = options;
            Server = server;
            Store = store;
            _Exceptions = exceptions;
            _Cancellation = cancellation;
            _ServerTask = serverTask;
        }

        internal int Port { get; }

        internal OpenCifsServerOptions Options { get; }

        internal OpenCifsDirectTcpServer Server { get; }

        internal OpenCifsInMemorySharedStateStore Store { get; }

        internal static async Task<HardeningServer> StartAsync(Action<OpenCifsServerOptions>? configure, CancellationToken cancellationToken)
        {
            int port = SecurityTestSupport.AllocatePort();
            ConcurrentQueue<Exception> exceptions = new ConcurrentQueue<Exception>();
            OpenCifsInMemorySharedStateStore store = new OpenCifsInMemorySharedStateStore();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port,
                RequireSigning = false,
                RequireEncryptionForSmb3 = false,
                SharedStateStore = store,
                BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(2)
            };
            configure?.Invoke(options);
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            // A small capacity, so a mutated SET_INFO or WRITE that asks for a huge file gets STATUS_DISK_FULL instead
            // of an allocation the fuzzers' allocation check would flag.
            builder.AddShare(ComplianceServer.ShareName, new OpenCifsServerInMemoryFileSystem(false, 32L * 1024L * 1024L));
            builder.AddSrvsvcShareEnumerationEndpoint();
            builder.AddAccount(new OpenCifsServerAccount(ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain));
            OpenCifsDirectTcpServer server = builder.BuildDirectTcpServer(exception => exceptions.Enqueue(exception));
            CancellationTokenSource cancellation = new CancellationTokenSource();
            Task serverTask = server.RunAsync(cancellation.Token);
            HardeningServer handle = new HardeningServer(port, options, server, store, exceptions, cancellation, serverTask);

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
        /// Exceptions recorded since the last call. An exception that is not a <see cref="ProtocolEncodingException" />
        /// or <see cref="ProtocolValidationException" />, or one of those wrapping another exception type (a parser
        /// that failed on its own checks rather than validating), is unexpected.
        /// </summary>
        /// <summary>
        /// Every exception the listener reported so far, expected or not, without removing them.
        /// </summary>
        internal Exception[] ReportedExceptions()
        {
            return _Exceptions.ToArray();
        }

        internal List<string> DrainUnexpected()
        {
            List<string> unexpected = new List<string>();

            while (_Exceptions.TryDequeue(out Exception? exception))
            {
                if (IsExpected(exception))
                {
                    continue;
                }

                Exception reported = exception;

                while ((reported is ProtocolEncodingException || reported is ProtocolValidationException) && reported.InnerException != null)
                {
                    reported = reported.InnerException;
                }

                string? trace = reported.StackTrace;
                string top = "(no stack)";

                if (!string.IsNullOrEmpty(trace))
                {
                    string[] frames = trace.Split('\n');
                    top = string.Join(" | ", frames, 0, Math.Min(6, frames.Length)).Replace("\r", string.Empty);
                }
                unexpected.Add(reported.GetType().Name + ": " + reported.Message + " at " + top);
            }

            return unexpected;
        }

        internal static bool IsExpected(Exception exception)
        {
            if (exception is not ProtocolEncodingException && exception is not ProtocolValidationException)
            {
                return false;
            }

            Exception? inner = exception.InnerException;
            return inner == null ||
                inner is ProtocolEncodingException ||
                inner is ProtocolValidationException ||
                inner is System.Formats.Asn1.AsnContentException ||
                inner is System.Security.Cryptography.CryptographicException;
        }

        /// <summary>
        /// Wait until no connection is open on the server and the shared-state store holds no file except those a
        /// detached durable open keeps for reconnection ([MS-SMB2] 3.3.7.1), up to <paramref name="timeout" />.
        /// </summary>
        internal async Task<bool> WaitForQuiescenceAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            Stopwatch watch = Stopwatch.StartNew();

            while (watch.Elapsed < timeout)
            {
                if (IsQuiescent)
                {
                    return true;
                }

                await Task.Delay(20, cancellationToken).ConfigureAwait(false);
            }

            return IsQuiescent;
        }

        internal bool IsQuiescent
        {
            get
            {
                return Server.ActiveConnectionCount == 0 && Store.FileCount <= Server.SharedState.TelemetryDetachedDurableOpenCount;
            }
        }

        public async ValueTask DisposeAsync()
        {
            _Cancellation.Cancel();

            try
            {
                await _ServerTask.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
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
