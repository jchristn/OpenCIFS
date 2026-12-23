namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// A raw SMB2 client connection over direct TCP ([MS-SMB2] 2.1) used by the compliance cases. It frames, numbers,
    /// signs and encrypts requests itself and parses responses at fixed offsets, so a case sees exactly what the peer
    /// put on the wire. Not thread-safe: one case drives one connection.
    /// </summary>
    internal sealed class ComplianceConnection : IAsyncDisposable
    {
        internal static readonly TimeSpan DefaultReceiveTimeout = TimeSpan.FromSeconds(10);

        private readonly TcpClient _Client;
        private readonly NetworkStream _Stream;
        private readonly Dictionary<ulong, ComplianceSession> _Sessions = new Dictionary<ulong, ComplianceSession>();
        private ulong _NextMessageId;

        private ComplianceConnection(TcpClient client)
        {
            _Client = client;
            _Stream = client.GetStream();
        }

        /// <summary>
        /// Negotiated dialect, or <c>null</c> before a successful NEGOTIATE.
        /// </summary>
        internal SmbDialect? Dialect { get; private set; }

        internal ushort DialectRevision { get; private set; }

        internal bool ServerRequiresSigning { get; private set; }

        internal uint ServerCapabilities { get; private set; }

        internal uint ClientCapabilities { get; private set; }

        internal Guid ClientGuid { get; private set; } = Guid.NewGuid();

        internal ushort ClientSecurityMode { get; private set; }

        internal IReadOnlyList<ushort> OfferedDialects { get; private set; } = Array.Empty<ushort>();

        internal SigningAlgorithmId? NegotiatedSigningAlgorithm { get; private set; }

        internal SmbCipherAlgorithmId? NegotiatedCipher { get; private set; }

        internal PreauthIntegrityHashAccumulator? ConnectionPreauth { get; private set; }

        internal uint MaxReadSize { get; private set; }

        internal uint MaxWriteSize { get; private set; }

        internal uint MaxTransactSize { get; private set; }

        /// <summary>
        /// Credits granted by the peer less the credits charged by requests sent so far.
        /// </summary>
        internal int CreditBalance { get; private set; } = 1;

        internal ulong NextMessageId
        {
            get
            {
                return _NextMessageId;
            }
            set
            {
                _NextMessageId = value;
            }
        }

        internal ComplianceSession? CurrentSession { get; private set; }

        /// <summary>
        /// The plaintext SMB2 messages of the last frame sent, as signed (before any transform).
        /// </summary>
        internal IReadOnlyList<byte[]> LastSentMessages { get; private set; } = Array.Empty<byte[]>();

        internal static async Task<ComplianceConnection> ConnectAsync(int port, CancellationToken cancellationToken)
        {
            TcpClient client = new TcpClient();

            try
            {
                client.NoDelay = true;
                await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
                return new ComplianceConnection(client);
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Close with a reset instead of a FIN, so the client port does not enter TIME_WAIT: a test that opens tens of
        /// thousands of connections in a short time would otherwise run out of ephemeral ports.
        /// </summary>
        internal void UseAbortiveClose()
        {
            try
            {
                _Client.LingerState = new LingerOption(true, 0);
            }
            catch (SocketException)
            {
                // The peer already reset the connection (EINVAL on macOS); there is nothing left to linger.
            }
        }

        internal void AddSession(ComplianceSession session)
        {
            _Sessions[session.SessionId] = session;
            CurrentSession = session;
        }

        internal IReadOnlyCollection<ComplianceSession> Sessions
        {
            get
            {
                return _Sessions.Values;
            }
        }

        internal bool TryGetSession(ulong sessionId, out ComplianceSession? session)
        {
            return _Sessions.TryGetValue(sessionId, out session);
        }

        /// <summary>
        /// Write bytes to the socket exactly as given (no framing).
        /// </summary>
        internal async Task SendRawAsync(byte[] bytes, CancellationToken cancellationToken)
        {
            await _Stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            await _Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Frame a payload with the 4-byte direct TCP header ([MS-SMB2] 2.1) and send it.
        /// </summary>
        internal Task SendFrameAsync(byte[] payload, CancellationToken cancellationToken)
        {
            byte[] frame = new byte[payload.Length + 4];
            frame[0] = 0;
            frame[1] = (byte)(payload.Length >> 16);
            frame[2] = (byte)(payload.Length >> 8);
            frame[3] = (byte)payload.Length;
            Buffer.BlockCopy(payload, 0, frame, 4, payload.Length);
            return SendRawAsync(frame, cancellationToken);
        }

        /// <summary>
        /// Build, sign and (when required) encrypt one request; returns the MessageId used.
        /// </summary>
        internal async Task<ulong> SendAsync(ComplianceRequest request, CancellationToken cancellationToken)
        {
            List<ComplianceRequest> requests = new List<ComplianceRequest> { request };
            IReadOnlyList<ulong> ids = await SendCompoundAsync(requests, related: false, cancellationToken).ConfigureAwait(false);
            return ids[0];
        }

        /// <summary>
        /// Send requests chained in one frame ([MS-SMB2] 3.2.4.1.4). Each message is 8-byte aligned and signed over its
        /// own bytes, padding included. With <paramref name="related" />, every message after the first has
        /// SMB2_FLAGS_RELATED_OPERATIONS.
        /// </summary>
        internal async Task<IReadOnlyList<ulong>> SendCompoundAsync(IReadOnlyList<ComplianceRequest> requests, bool related, CancellationToken cancellationToken)
        {
            List<byte[]> messages = new List<byte[]>();
            List<ulong> messageIds = new List<ulong>();
            bool encrypt = false;
            ulong encryptSessionId = 0;

            for (int index = 0; index < requests.Count; index++)
            {
                ComplianceRequest request = requests[index];
                ulong sessionId = request.SessionId ?? CurrentSession?.SessionId ?? 0;
                ComplianceSession? session = null;

                if (sessionId != 0)
                {
                    _Sessions.TryGetValue(sessionId, out session);
                }

                uint treeId = request.TreeId ?? 0;
                ushort charge = request.CreditCharge ?? DefaultCreditCharge();
                ulong messageId;

                if (request.MessageId.HasValue)
                {
                    messageId = request.MessageId.Value;
                }
                else
                {
                    messageId = _NextMessageId;
                    _NextMessageId += Math.Max((ushort)1, charge);
                }

                if (request.Command != (ushort)Smb2Command.Cancel)
                {
                    CreditBalance -= Math.Max(1, (int)charge);
                }

                ComplianceHeader header = new ComplianceHeader
                {
                    CreditCharge = charge,
                    Status = request.StatusField,
                    Command = request.Command,
                    Credits = request.CreditRequest,
                    Flags = request.ExtraFlags | (related && index > 0 ? ComplianceHeader.FlagRelatedOperations : 0U),
                    MessageId = messageId,
                    TreeId = treeId,
                    SessionId = sessionId
                };

                if (request.AsyncId.HasValue)
                {
                    header.Flags |= ComplianceHeader.FlagAsyncCommand;
                    header.AsyncId = request.AsyncId.Value;
                }

                bool encryptThis = request.Encrypt ?? (session != null && session.ClientToServerKey != null && (session.EncryptData || session.EncryptedTrees.Contains(treeId)));
                // A 3.1.1 client signs TREE_CONNECT even when signing is not required ([MS-SMB2] 3.2.4.1.1, 3.3.5.7).
                bool smb311TreeConnect = Dialect == SmbDialect.Smb311 && request.Command == (ushort)Smb2Command.TreeConnect;
                bool sign = request.Sign ?? (!encryptThis && session != null && (session.SigningRequired || smb311TreeConnect) && request.Command != (ushort)Smb2Command.Negotiate && request.Command != (ushort)Smb2Command.SessionSetup);

                if (sign)
                {
                    header.Flags |= ComplianceHeader.FlagSigned;
                }

                int bodyLength = request.Body.Length;
                int paddedLength = ComplianceHeader.Size + bodyLength;

                if (index < requests.Count - 1)
                {
                    paddedLength = (paddedLength + 7) & ~7;
                    header.NextCommand = (uint)paddedLength;
                }

                byte[] message = new byte[paddedLength];
                header.WriteTo(message);
                Buffer.BlockCopy(request.Body, 0, message, ComplianceHeader.Size, bodyLength);

                if (sign)
                {
                    if (session == null)
                    {
                        throw new ComplianceWireException("A signed request needs a session the harness holds keys for.");
                    }

                    byte[] signature = ComputeSignature(session, message, messageId, isServerToClient: false, isCancel: request.Command == (ushort)Smb2Command.Cancel);

                    if (request.CorruptSignature)
                    {
                        signature[0] ^= 0xFF;
                    }

                    Buffer.BlockCopy(signature, 0, message, 48, 16);
                }

                if (encryptThis)
                {
                    encrypt = true;
                    encryptSessionId = sessionId;
                }

                messages.Add(message);
                messageIds.Add(messageId);
            }

            int total = 0;

            for (int index = 0; index < messages.Count; index++)
            {
                total += messages[index].Length;
            }

            byte[] packet = new byte[total];
            int position = 0;

            for (int index = 0; index < messages.Count; index++)
            {
                Buffer.BlockCopy(messages[index], 0, packet, position, messages[index].Length);
                position += messages[index].Length;
            }

            LastSentMessages = messages;

            if (encrypt)
            {
                ComplianceSession session = _Sessions[encryptSessionId];
                packet = Smb3MessageTransform.EncryptPacket(packet, encryptSessionId, session.ClientToServerKey!, session.Cipher);
            }

            await SendFrameAsync(packet, cancellationToken).ConfigureAwait(false);
            return messageIds;
        }

        /// <summary>
        /// Receive the next frame. Throws when the peer closes the connection or the timeout elapses.
        /// </summary>
        internal async Task<ComplianceFrame> ReceiveFrameAsync(CancellationToken cancellationToken, TimeSpan? timeout = null)
        {
            ComplianceFrame? frame = await TryReceiveFrameAsync(cancellationToken, timeout ?? DefaultReceiveTimeout).ConfigureAwait(false);

            if (frame == null)
            {
                throw new ComplianceWireException("The peer closed the connection instead of answering.");
            }

            return frame;
        }

        /// <summary>
        /// Receive the next frame, or <c>null</c> when the peer closes the connection. Throws on timeout.
        /// </summary>
        internal async Task<ComplianceFrame?> TryReceiveFrameAsync(CancellationToken cancellationToken, TimeSpan timeout)
        {
            byte[]? payload = await TryReceivePayloadAsync(cancellationToken, timeout).ConfigureAwait(false);
            return payload == null ? null : ParseFrame(payload);
        }

        /// <summary>
        /// Receive one raw frame payload (after the 4-byte transport header), or <c>null</c> when the peer closes.
        /// </summary>
        internal async Task<byte[]?> TryReceivePayloadAsync(CancellationToken cancellationToken, TimeSpan timeout)
        {
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);

            try
            {
                byte[] transportHeader = new byte[4];

                if (!await ReadExactAsync(transportHeader, timeoutSource.Token).ConfigureAwait(false))
                {
                    return null;
                }

                if (transportHeader[0] != 0)
                {
                    throw new ComplianceWireException("The direct TCP header's first byte is 0x" + transportHeader[0].ToString("X2") + "; [MS-SMB2] 2.1 requires zero.");
                }

                int length = (transportHeader[1] << 16) | (transportHeader[2] << 8) | transportHeader[3];
                byte[] payload = new byte[length];

                if (!await ReadExactAsync(payload, timeoutSource.Token).ConfigureAwait(false))
                {
                    throw new ComplianceWireException("The peer closed the connection inside a frame.");
                }

                return payload;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("No frame arrived within " + timeout.TotalSeconds + " seconds.");
            }
        }

        /// <summary>
        /// Receive frames until one carries a final (not STATUS_PENDING) response for <paramref name="messageId" />.
        /// Frames for other messages are collected in <paramref name="others" /> when given.
        /// </summary>
        internal async Task<ComplianceMessage> ReceiveResponseAsync(ulong messageId, CancellationToken cancellationToken, TimeSpan? timeout = null, List<ComplianceMessage>? others = null, bool returnInterim = false)
        {
            while (true)
            {
                ComplianceFrame frame = await ReceiveFrameAsync(cancellationToken, timeout).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    ComplianceMessage message = frame.Messages[index];
                    bool interim = message.Status == NtStatus.Pending && message.Header.IsAsync;

                    if (message.Header.MessageId == messageId && (returnInterim || !interim))
                    {
                        return message;
                    }

                    others?.Add(message);
                }
            }
        }

        /// <summary>
        /// Send one request and return its final response.
        /// </summary>
        internal async Task<ComplianceMessage> ExchangeAsync(ComplianceRequest request, CancellationToken cancellationToken, TimeSpan? timeout = null)
        {
            ulong messageId = await SendAsync(request, cancellationToken).ConfigureAwait(false);
            return await ReceiveResponseAsync(messageId, cancellationToken, timeout).ConfigureAwait(false);
        }

        /// <summary>
        /// Wait for the peer to close the connection; returns <c>false</c> if a frame arrives first or the wait times
        /// out ([MS-SMB2] 3.3.7.1, "disconnect ... and not reply").
        /// </summary>
        internal async Task<bool> WaitForDisconnectAsync(CancellationToken cancellationToken, TimeSpan? timeout = null)
        {
            try
            {
                byte[]? payload = await TryReceivePayloadAsync(cancellationToken, timeout ?? DefaultReceiveTimeout).ConfigureAwait(false);
                return payload == null;
            }
            catch (TimeoutException)
            {
                return false;
            }
            catch (IOException)
            {
                return true;
            }
            catch (SocketException)
            {
                return true;
            }
        }

        /// <summary>
        /// Record the outcome of a NEGOTIATE exchange the case sent itself.
        /// </summary>
        internal void ApplyNegotiate(byte[] requestMessage, ComplianceMessage response, IReadOnlyList<ushort> offeredDialects, ushort securityMode, uint capabilities, Guid clientGuid)
        {
            OfferedDialects = offeredDialects;
            ClientSecurityMode = securityMode;
            ClientCapabilities = capabilities;
            ClientGuid = clientGuid;

            if (response.Status != NtStatus.Success)
            {
                return;
            }

            ComplianceNegotiateResponse parsed = ComplianceNegotiateResponse.Parse(response.Body);
            DialectRevision = parsed.DialectRevision;
            Dialect = ComplianceDialects.FromRevision(parsed.DialectRevision);
            ServerRequiresSigning = (parsed.SecurityMode & 0x0002) != 0;
            ServerCapabilities = parsed.Capabilities;
            MaxReadSize = parsed.MaxReadSize;
            MaxWriteSize = parsed.MaxWriteSize;
            MaxTransactSize = parsed.MaxTransactSize;

            if (Dialect == SmbDialect.Smb311)
            {
                ConnectionPreauth = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
                ConnectionPreauth.Append(requestMessage);
                ConnectionPreauth.Append(response.Raw);

                for (int index = 0; index < parsed.Contexts.Count; index++)
                {
                    ComplianceNegotiateContext context = parsed.Contexts[index];

                    if (context.ContextType == 0x0002 && context.Data.Length >= 4)
                    {
                        ushort cipher = ComplianceReader.U16(context.Data, 2, "Ciphers[0]");
                        NegotiatedCipher = cipher == 0 ? null : (SmbCipherAlgorithmId)cipher;
                    }
                    else if (context.ContextType == 0x0008 && context.Data.Length >= 4)
                    {
                        NegotiatedSigningAlgorithm = (SigningAlgorithmId)ComplianceReader.U16(context.Data, 2, "SigningAlgorithms[0]");
                    }
                }
            }
            else if (Dialect == SmbDialect.Smb30 || Dialect == SmbDialect.Smb302)
            {
                NegotiatedCipher = (parsed.Capabilities & 0x00000040U) != 0 ? SmbCipherAlgorithmId.Aes128Ccm : null;
            }
        }

        /// <summary>
        /// Compute an SMB2 signature over <paramref name="message" /> with its signature field taken as zero
        /// ([MS-SMB2] 3.1.4.1).
        /// </summary>
        internal static byte[] ComputeSignature(ComplianceSession session, byte[] message, ulong messageId, bool isServerToClient, bool isCancel)
        {
            byte[] copy = (byte[])message.Clone();
            Array.Clear(copy, 48, 16);
            IMessageSigner signer = MessageSignerFactory.Create(session.SigningAlgorithm);
            byte[] nonce = signer.RequiresNonce ? Smb2SigningNonce.BuildSmb311GmacNonce(messageId, isServerToClient, isCancel) : Array.Empty<byte>();
            byte[] signature = signer.Sign(copy, session.SigningKey, nonce);
            byte[] result = new byte[16];
            Buffer.BlockCopy(signature, 0, result, 0, 16);
            return result;
        }

        /// <summary>
        /// Drop the connection at once with a TCP reset, as a client that crashes or loses its network does: no SMB
        /// request is completed and nothing still queued is sent.
        /// </summary>
        internal void Abort()
        {
            try
            {
                _Client.Client.LingerState = new LingerOption(true, 0);
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }

            _Client.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                await _Stream.DisposeAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }

            _Client.Dispose();
        }

        internal ComplianceFrame ParseFrame(byte[] payload)
        {
            bool wasEncrypted = false;
            byte[] plain = payload;

            if (payload.Length >= 4 && payload[0] == 0xFD && payload[1] == 0x53 && payload[2] == 0x4D && payload[3] == 0x42)
            {
                ulong sessionId = ComplianceReader.U64(payload, 44, "TransformHeader.SessionId");

                if (!_Sessions.TryGetValue(sessionId, out ComplianceSession? session) || session.ServerToClientKey == null)
                {
                    throw new ComplianceWireException("An encrypted frame arrived for session 0x" + sessionId.ToString("X16") + ", which the harness has no keys for.");
                }

                plain = Smb3MessageTransform.DecryptPacket(payload, session.ServerToClientKey, sessionId, session.Cipher);
                wasEncrypted = true;
            }

            List<ComplianceMessage> messages = new List<ComplianceMessage>();
            int offset = 0;

            while (true)
            {
                ComplianceHeader header = ComplianceHeader.Parse(plain.AsSpan(offset));
                int end = header.NextCommand == 0 ? plain.Length : offset + (int)header.NextCommand;

                if (end > plain.Length || end < offset + ComplianceHeader.Size)
                {
                    throw new ComplianceWireException("NextCommand " + header.NextCommand + " points outside the frame.");
                }

                byte[] raw = plain.AsSpan(offset, end - offset).ToArray();
                byte[] body = plain.AsSpan(offset + ComplianceHeader.Size, end - offset - ComplianceHeader.Size).ToArray();
                bool? signatureValid = null;

                if (header.IsSigned && _Sessions.TryGetValue(header.SessionId, out ComplianceSession? signingSession))
                {
                    byte[] expected = ComputeSignature(signingSession, raw, header.MessageId, isServerToClient: true, isCancel: header.Command == (ushort)Smb2Command.Cancel);
                    signatureValid = CryptographicOperations.FixedTimeEquals(expected, header.Signature);
                }

                if (header.ProtocolId == ComplianceHeader.ProtocolIdSmb2)
                {
                    CreditBalance += header.Credits;
                }

                messages.Add(new ComplianceMessage(header, body, raw, wasEncrypted, signatureValid));

                if (header.NextCommand == 0)
                {
                    break;
                }

                offset = end;
            }

            return new ComplianceFrame(payload, messages, wasEncrypted);
        }

        private ushort DefaultCreditCharge()
        {
            // [MS-SMB2] 2.2.1.2: in the SMB 2.0.2 dialect CreditCharge is reserved and the client sets it to 0.
            return Dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)1;
        }

        private async Task<bool> ReadExactAsync(byte[] buffer, CancellationToken cancellationToken)
        {
            int read = 0;

            while (read < buffer.Length)
            {
                int count;

                try
                {
                    count = await _Stream.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);
                }
                catch (IOException) when (read == 0)
                {
                    return false;
                }

                if (count == 0)
                {
                    if (read == 0)
                    {
                        return false;
                    }

                    throw new ComplianceWireException("The peer closed the connection after " + read + " of " + buffer.Length + " bytes.");
                }

                read += count;
            }

            return true;
        }
    }
}
