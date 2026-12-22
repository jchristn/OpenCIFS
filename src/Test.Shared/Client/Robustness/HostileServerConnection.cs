namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;

    /// <summary>
    /// One accepted connection of a <see cref="HostileServer" />: reads the client's direct-TCP frames (decoded by a
    /// <see cref="ComplianceClientWireDecoder" />, which also derives the session keys the server signs and encrypts
    /// with) and writes frames that may be malformed. Frames the server sends are shown to the decoder only when the
    /// caller asks, so a mutated frame never confuses the decoder.
    /// </summary>
    internal sealed class HostileServerConnection
    {
        private readonly NetworkStream _Stream;
        private readonly ComplianceClientWireDecoder _Decoder = new ComplianceClientWireDecoder(ComplianceServer.Password);
        private long _Sequence;

        internal HostileServerConnection(NetworkStream stream)
        {
            _Stream = stream ?? throw new ArgumentNullException(nameof(stream));
        }

        internal ComplianceClientWireDecoder Decoder => _Decoder;

        internal int FramesReceived { get; private set; }

        /// <summary>
        /// Read the next client frame. Returns null when the client closed the connection; throws
        /// <see cref="TimeoutException" /> when no frame arrives within <paramref name="timeout" />.
        /// </summary>
        internal async Task<IReadOnlyList<ComplianceClientWireMessage>?> ReceiveAsync(TimeSpan timeout, CancellationToken token)
        {
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutSource.CancelAfter(timeout);
            byte[] transportHeader = new byte[4];

            try
            {
                if (!await ReadExactAsync(transportHeader, timeoutSource.Token).ConfigureAwait(false))
                {
                    return null;
                }

                int length = (transportHeader[1] << 16) | (transportHeader[2] << 8) | transportHeader[3];
                byte[] payload = new byte[length];

                if (!await ReadExactAsync(payload, timeoutSource.Token).ConfigureAwait(false))
                {
                    return null;
                }

                FramesReceived++;
                return _Decoder.Observe(new ComplianceClientCapturedFrame(0, _Sequence++, ComplianceClientDirection.ClientToServer, payload));
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                throw new TimeoutException("The client sent no frame within " + timeout.TotalMilliseconds + " ms.");
            }
            catch (IOException)
            {
                return null;
            }
            catch (SocketException)
            {
                return null;
            }
            catch (ObjectDisposedException)
            {
                return null;
            }
        }

        /// <summary>
        /// Show a well-formed server frame to the decoder (NEGOTIATE and SESSION_SETUP responses feed the preauth hash
        /// and the NTLM challenge it derives keys from) without sending it.
        /// </summary>
        internal void Observe(byte[] payload)
        {
            _Decoder.Observe(new ComplianceClientCapturedFrame(0, _Sequence++, ComplianceClientDirection.ServerToClient, payload));
        }

        /// <summary>
        /// Send <paramref name="payload" /> in a direct-TCP frame whose 3-byte length is <paramref name="declaredLength" />
        /// (the payload length when null) and whose zero byte is <paramref name="firstByte" />.
        /// </summary>
        internal async Task SendFrameAsync(byte[] payload, CancellationToken token, int? declaredLength = null, byte firstByte = 0)
        {
            int length = declaredLength ?? payload.Length;
            byte[] frame = new byte[payload.Length + 4];
            frame[0] = firstByte;
            frame[1] = (byte)(length >> 16);
            frame[2] = (byte)(length >> 8);
            frame[3] = (byte)length;
            Buffer.BlockCopy(payload, 0, frame, 4, payload.Length);
            await SendRawAsync(frame, token).ConfigureAwait(false);
        }

        internal async Task SendRawAsync(byte[] bytes, CancellationToken token)
        {
            try
            {
                await _Stream.WriteAsync(bytes, token).ConfigureAwait(false);
                await _Stream.FlushAsync(token).ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        internal void Close()
        {
            try
            {
                _Stream.Socket.Shutdown(SocketShutdown.Both);
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }

            _Stream.Dispose();
        }

        private async Task<bool> ReadExactAsync(byte[] buffer, CancellationToken token)
        {
            int read = 0;

            while (read < buffer.Length)
            {
                int count = await _Stream.ReadAsync(buffer.AsMemory(read), token).ConfigureAwait(false);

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
