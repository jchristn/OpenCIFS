namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// A scripted SMB2 server on a loopback port: it accepts one connection and hands it to a script that reads the
    /// client's requests and answers with hand-built responses, so a case can put in front of the client exactly the
    /// response [MS-SMB2] 3.2.5 says it must reject or handle. <see cref="CompleteAsync" /> surfaces the script's
    /// failure.
    /// </summary>
    internal sealed class ComplianceClientFakeServer : IAsyncDisposable
    {
        private readonly TcpListener _Listener;
        private readonly CancellationTokenSource _Cancellation;
        private readonly Task _ScriptTask;
        private TcpClient? _Accepted;
        private ComplianceClientFakeConnection? _Connection;

        private ComplianceClientFakeServer(Func<ComplianceClientFakeConnection, CancellationToken, Task> script, CancellationToken token)
        {
            _Listener = new TcpListener(IPAddress.Loopback, 0);
            _Listener.Start();
            Port = ((IPEndPoint)_Listener.LocalEndpoint).Port;
            _Cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            _ScriptTask = RunAsync(script, _Cancellation.Token);
        }

        internal int Port { get; }

        internal static ComplianceClientFakeServer Start(Func<ComplianceClientFakeConnection, CancellationToken, Task> script, CancellationToken token)
        {
            return new ComplianceClientFakeServer(script, token);
        }

        /// <summary>
        /// Wait for the script to finish and rethrow its failure.
        /// </summary>
        internal async Task CompleteAsync(TimeSpan timeout)
        {
            Task finished = await Task.WhenAny(_ScriptTask, Task.Delay(timeout)).ConfigureAwait(false);

            if (finished != _ScriptTask)
            {
                throw new TimeoutException("The scripted server did not finish within " + timeout.TotalSeconds + " seconds.");
            }

            await _ScriptTask.ConfigureAwait(false);
        }

        /// <summary>
        /// The script's state and the requests it received, for a failure message.
        /// </summary>
        internal string Describe()
        {
            System.Text.StringBuilder builder = new System.Text.StringBuilder();
            builder.Append("script: ").Append(_ScriptTask.Status);

            if (_ScriptTask.Exception != null)
            {
                builder.Append(" (").Append(_ScriptTask.Exception.GetBaseException().GetType().Name).Append(": ").Append(_ScriptTask.Exception.GetBaseException().Message).Append(')');
            }

            if (_Connection != null)
            {
                foreach (ComplianceClientWireMessage message in _Connection.Received)
                {
                    builder.Append(Environment.NewLine).Append("  ").Append(message);
                }
            }

            return builder.ToString();
        }

        public async ValueTask DisposeAsync()
        {
            _Cancellation.Cancel();
            _Listener.Stop();
            _Accepted?.Dispose();

            try
            {
                await _ScriptTask.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The case reads the script's outcome through CompleteAsync; disposal only stops it.
            }

            _Cancellation.Dispose();
        }

        private async Task RunAsync(Func<ComplianceClientFakeConnection, CancellationToken, Task> script, CancellationToken token)
        {
            _Accepted = await _Listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
            _Accepted.NoDelay = true;
            _Connection = new ComplianceClientFakeConnection(_Accepted.GetStream());
            await script(_Connection, token).ConfigureAwait(false);
        }
    }
}
