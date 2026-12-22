namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// A recording TCP proxy on a loopback port between the client under test and a real server. It forwards every
    /// direct TCP frame ([MS-SMB2] 2.1) unchanged and records it, in wire order, before forwarding it, so a response is
    /// never recorded ahead of its request. <see cref="Decode" /> turns the recording into SMB2 messages. Thread-safe.
    /// </summary>
    internal sealed class ComplianceClientProxy : IAsyncDisposable
    {
        private readonly TcpListener _Listener;
        private readonly string _UpstreamHost;
        private readonly int _UpstreamPort;
        private readonly CancellationTokenSource _Cancellation = new CancellationTokenSource();
        private readonly List<ComplianceClientCapturedFrame> _Frames = new List<ComplianceClientCapturedFrame>();
        private readonly List<Task> _Pumps = new List<Task>();
        private readonly List<TcpClient> _Sockets = new List<TcpClient>();
        private readonly object _Lock = new object();
        private readonly Task _AcceptTask;
        private long _Sequence;
        private int _ConnectionCount;

        private ComplianceClientProxy(string upstreamHost, int upstreamPort)
        {
            _UpstreamHost = upstreamHost;
            _UpstreamPort = upstreamPort;
            _Listener = new TcpListener(IPAddress.Loopback, 0);
            _Listener.Start();
            Port = ((IPEndPoint)_Listener.LocalEndpoint).Port;
            _AcceptTask = AcceptLoopAsync(_Cancellation.Token);
        }

        internal int Port { get; }

        internal int ConnectionCount
        {
            get
            {
                lock (_Lock)
                {
                    return _ConnectionCount;
                }
            }
        }

        internal static ComplianceClientProxy Start(string upstreamHost, int upstreamPort)
        {
            return new ComplianceClientProxy(upstreamHost, upstreamPort);
        }

        /// <summary>
        /// A snapshot of every frame recorded so far, in capture order.
        /// </summary>
        internal IReadOnlyList<ComplianceClientCapturedFrame> Frames
        {
            get
            {
                lock (_Lock)
                {
                    return _Frames.ToArray();
                }
            }
        }

        /// <summary>
        /// Decode the recording, one decoder per connection, into SMB2 messages in capture order.
        /// </summary>
        internal List<ComplianceClientWireMessage> Decode(string password)
        {
            Dictionary<int, ComplianceClientWireDecoder> decoders = new Dictionary<int, ComplianceClientWireDecoder>();
            List<ComplianceClientWireMessage> messages = new List<ComplianceClientWireMessage>();
            IReadOnlyList<ComplianceClientCapturedFrame> frames = Frames;

            for (int index = 0; index < frames.Count; index++)
            {
                ComplianceClientCapturedFrame frame = frames[index];

                if (!decoders.TryGetValue(frame.ConnectionIndex, out ComplianceClientWireDecoder? decoder))
                {
                    decoder = new ComplianceClientWireDecoder(password);
                    decoders[frame.ConnectionIndex] = decoder;
                }

                messages.AddRange(decoder.Observe(frame));
            }

            return messages;
        }

        public async ValueTask DisposeAsync()
        {
            _Cancellation.Cancel();
            _Listener.Stop();

            lock (_Lock)
            {
                for (int index = 0; index < _Sockets.Count; index++)
                {
                    _Sockets[index].Dispose();
                }
            }

            try
            {
                await _AcceptTask.ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is OperationCanceledException || exception is SocketException || exception is ObjectDisposedException)
            {
            }

            Task[] pumps;

            lock (_Lock)
            {
                pumps = _Pumps.ToArray();
            }

            try
            {
                await Task.WhenAll(pumps).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is OperationCanceledException || exception is IOException || exception is SocketException || exception is ObjectDisposedException)
            {
            }

            _Cancellation.Dispose();
        }

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient downstream = await _Listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                downstream.NoDelay = true;
                TcpClient upstream = new TcpClient { NoDelay = true };

                try
                {
                    await upstream.ConnectAsync(_UpstreamHost, _UpstreamPort, cancellationToken).ConfigureAwait(false);
                }
                catch (SocketException)
                {
                    upstream.Dispose();
                    downstream.Dispose();
                    continue;
                }

                int connectionIndex;

                lock (_Lock)
                {
                    connectionIndex = _ConnectionCount++;
                    _Sockets.Add(downstream);
                    _Sockets.Add(upstream);
                    _Pumps.Add(PumpAsync(connectionIndex, ComplianceClientDirection.ClientToServer, downstream, upstream, cancellationToken));
                    _Pumps.Add(PumpAsync(connectionIndex, ComplianceClientDirection.ServerToClient, upstream, downstream, cancellationToken));
                }
            }
        }

        private async Task PumpAsync(int connectionIndex, ComplianceClientDirection direction, TcpClient source, TcpClient destination, CancellationToken cancellationToken)
        {
            try
            {
                NetworkStream input = source.GetStream();
                NetworkStream output = destination.GetStream();
                byte[] transportHeader = new byte[4];

                while (!cancellationToken.IsCancellationRequested)
                {
                    if (!await ReadExactAsync(input, transportHeader, cancellationToken).ConfigureAwait(false))
                    {
                        break;
                    }

                    int length = (transportHeader[1] << 16) | (transportHeader[2] << 8) | transportHeader[3];
                    byte[] payload = new byte[length];

                    if (!await ReadExactAsync(input, payload, cancellationToken).ConfigureAwait(false))
                    {
                        break;
                    }

                    lock (_Lock)
                    {
                        _Frames.Add(new ComplianceClientCapturedFrame(connectionIndex, _Sequence++, direction, payload));
                    }

                    byte[] frame = new byte[length + 4];
                    Buffer.BlockCopy(transportHeader, 0, frame, 0, 4);
                    Buffer.BlockCopy(payload, 0, frame, 4, length);
                    await output.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                    await output.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException || exception is IOException || exception is SocketException || exception is ObjectDisposedException || exception is InvalidOperationException)
            {
            }
            finally
            {
                // Closing one side closes the other, the way a transparent proxy does.
                try
                {
                    destination.Client?.Shutdown(SocketShutdown.Send);
                }
                catch (Exception exception) when (exception is SocketException || exception is ObjectDisposedException)
                {
                }
            }
        }

        private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken cancellationToken)
        {
            int read = 0;

            while (read < buffer.Length)
            {
                int count = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);

                if (count == 0)
                {
                    return false;
                }

                read += count;
            }

            return true;
        }
    }
}
