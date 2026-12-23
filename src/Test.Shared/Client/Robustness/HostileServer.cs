namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.Sockets;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// An in-process SMB2 server on an ephemeral loopback port that answers every request of the OpenCIFS client with a
    /// well-formed, signed (and, when the session encrypts, encrypted) response from a small in-memory share, and lets
    /// a test change any response before it is sent: its header and body, its signature, its frame, or whether it is
    /// sent at all. It serves one connection.
    /// </summary>
    /// <remarks>
    /// Used by <see cref="ClientRobustnessSuite" /> (one misbehavior per case) and <see cref="ClientResponseFuzzSuite" />
    /// (seeded mutations of the responses). Disposal closes the listener and the connection and waits for the script.
    /// </remarks>
    internal sealed class HostileServer : IAsyncDisposable
    {
        internal const ulong SessionId = 0x0000400000000051UL;
        internal const uint TreeId = 0x00000009U;
        internal const string ShareName = "share";
        internal const uint FsctlValidateNegotiateInfo = 0x00140204U;
        internal static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

        private const NtlmNegotiateFlags ChallengeFlags =
            NtlmNegotiateFlags.Unicode |
            NtlmNegotiateFlags.RequestTarget |
            NtlmNegotiateFlags.Sign |
            NtlmNegotiateFlags.Seal |
            NtlmNegotiateFlags.AlwaysSign |
            NtlmNegotiateFlags.Ntlm |
            NtlmNegotiateFlags.ExtendedSessionSecurity |
            NtlmNegotiateFlags.Key128 |
            NtlmNegotiateFlags.Key56;

        private readonly TcpListener _Listener;
        private readonly CancellationTokenSource _Cancellation;
        private readonly Task _RunTask;
        private readonly Dictionary<string, byte[]> _Files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _Directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { string.Empty };
        private readonly Dictionary<ulong, HostileServerOpen> _Opens = new Dictionary<ulong, HostileServerOpen>();
        private readonly Guid _ServerGuid = Guid.NewGuid();
        private TcpClient? _Accepted;
        private HostileServerConnection? _Connection;
        private ulong _NextFileId = 0x100;
        private int _ResponseIndex;
        private int _CreditsOutstanding = 1;
        private bool _SessionEstablished;

        private HostileServer(SmbDialect dialect, Func<HostileServer, HostileServerResponse, CancellationToken, Task>? hook, CancellationToken token)
        {
            Dialect = dialect;
            Hook = hook;
            _Listener = new TcpListener(IPAddress.Loopback, 0);
            _Listener.Start();
            Port = ((IPEndPoint)_Listener.LocalEndpoint).Port;
            _Cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            _RunTask = RunAsync(_Cancellation.Token);
        }

        internal int Port { get; }

        internal SmbDialect Dialect { get; }

        /// <summary>
        /// Called for every response before it is signed and sent.
        /// </summary>
        internal Func<HostileServer, HostileServerResponse, CancellationToken, Task>? Hook { get; }

        /// <summary>
        /// Session flags of the final SESSION_SETUP response; 0x0004 (SMB2_SESSION_FLAG_ENCRYPT_DATA) makes the session encrypt.
        /// </summary>
        internal ushort SessionFlags { get; set; }

        /// <summary>
        /// Size of the credit window the server grants. Default 512.
        /// </summary>
        internal int MaximumCredits { get; set; } = 512;

        /// <summary>
        /// MaxReadSize, MaxWriteSize and MaxTransactSize of the NEGOTIATE response. Default 65536.
        /// </summary>
        internal uint MaxSize { get; set; } = 65536;

        /// <summary>
        /// How long the server waits for the client's next frame before it closes the connection; also how long a
        /// stalled server keeps the connection open. Default 30 seconds.
        /// </summary>
        internal TimeSpan ReceiveTimeout { get; set; } = IdleTimeout;

        /// <summary>
        /// Exception the script ended with, if any (the server's own failures are test failures).
        /// </summary>
        internal Exception? ScriptException { get; private set; }

        internal int ResponsesSent => _ResponseIndex;

        /// <summary>
        /// Requests that arrived inside an SMB3 transform.
        /// </summary>
        internal int EncryptedRequests { get; private set; }

        /// <summary>
        /// DialectRevision to answer NEGOTIATE with instead of the server's dialect.
        /// </summary>
        internal ushort? NegotiateDialectRevision { get; set; }

        /// <summary>
        /// Negotiate contexts to answer an SMB 3.1.1 NEGOTIATE with instead of the server's own.
        /// </summary>
        internal List<ComplianceNegotiateContext>? NegotiateContexts { get; set; }

        internal HostileServerConnection? Connection => _Connection;

        internal static HostileServer Start(SmbDialect dialect, Func<HostileServer, HostileServerResponse, CancellationToken, Task>? hook, CancellationToken token, Action<HostileServer>? configure = null)
        {
            HostileServer server = new HostileServer(dialect, hook, token);
            configure?.Invoke(server);
            return server;
        }

        /// <summary>
        /// Wait until the script has finished, up to <paramref name="timeout" />.
        /// </summary>
        internal async Task<bool> WaitAsync(TimeSpan timeout)
        {
            Task finished = await Task.WhenAny(_RunTask, Task.Delay(timeout)).ConfigureAwait(false);
            return finished == _RunTask;
        }

        /// <summary>
        /// Build, sign or encrypt as asked, and send one SMB2 message outside the request flow (an unsolicited
        /// response or notification).
        /// </summary>
        internal Task SendMessageAsync(byte[] message, bool sign, bool encrypt, CancellationToken token)
        {
            HostileServerConnection connection = _Connection ?? throw new InvalidOperationException("No client is connected.");
            byte[] payload = Seal(new List<byte[]> { (byte[])message.Clone() }, new List<bool> { sign }, encrypt, corruptSignature: false);
            return connection.SendFrameAsync(payload, token);
        }

        /// <summary>
        /// A response header for <paramref name="request" />: the request's command, MessageId, CreditCharge, session
        /// and tree, flagged as a response, granting the credits asked for (at least 1, at most 128).
        /// </summary>
        internal ComplianceHeader ResponseHeader(ComplianceClientWireMessage request, NtStatus status)
        {
            // A window of MaximumCredits, like a real server: each request uses its charge, and a response grants what
            // was asked for up to the room left, and at least one credit when the client would otherwise have none.
            _CreditsOutstanding = Math.Max(0, _CreditsOutstanding - Math.Max(1, (int)request.Header.CreditCharge));
            int grant = Math.Min((int)request.Header.Credits, Math.Max(0, MaximumCredits - _CreditsOutstanding));

            if (grant == 0 && _CreditsOutstanding == 0)
            {
                grant = 1;
            }

            _CreditsOutstanding += grant;
            ushort credits = (ushort)grant;
            return new ComplianceHeader
            {
                CreditCharge = request.Header.CreditCharge,
                Status = (uint)status,
                Command = request.Header.Command,
                Credits = credits,
                Flags = ComplianceHeader.FlagServerToRedirector | (request.Header.Flags & ComplianceHeader.FlagRelatedOperations),
                MessageId = request.Header.MessageId,
                SessionId = request.Header.SessionId,
                TreeId = request.Header.TreeId
            };
        }

        internal static byte[] Compose(ComplianceHeader header, byte[] body)
        {
            byte[] message = new byte[ComplianceHeader.Size + body.Length];
            header.WriteTo(message);
            Buffer.BlockCopy(body, 0, message, ComplianceHeader.Size, body.Length);
            return message;
        }

        internal bool TryGetSession(out ComplianceSession? session)
        {
            session = null;
            return _Connection != null && _Connection.Decoder.TryGetSession(SessionId, out session) && session != null;
        }

        public async ValueTask DisposeAsync()
        {
            _Cancellation.Cancel();
            _Listener.Stop();
            _Connection?.Close();
            _Accepted?.Dispose();

            try
            {
                await _RunTask.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // ScriptException holds the outcome; disposal only stops the script.
            }

            _Cancellation.Dispose();
        }

        private async Task RunAsync(CancellationToken token)
        {
            try
            {
                _Accepted = await _Listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
                _Accepted.NoDelay = true;
                _Connection = new HostileServerConnection(_Accepted.GetStream());
                await ServeAsync(_Connection, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
            }
            catch (Exception exception) when (!(exception is OutOfMemoryException))
            {
                ScriptException = exception;
            }
            finally
            {
                _Connection?.Close();
            }
        }

        private async Task ServeAsync(HostileServerConnection connection, CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                IReadOnlyList<ComplianceClientWireMessage>? frame;

                try
                {
                    frame = await connection.ReceiveAsync(ReceiveTimeout, token).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    return;
                }
                catch (ComplianceWireException)
                {
                    // The decoder could not read the client's frame (for example after a mutated NEGOTIATE response
                    // changed the keys the client uses); a server would drop such a connection.
                    return;
                }

                if (frame == null)
                {
                    return;
                }

                List<HostileServerResponse> responses = new List<HostileServerResponse>();
                bool encrypt = false;
                ulong lastCreatedFileId = 0;

                foreach (ComplianceClientWireMessage request in frame)
                {
                    if (request.Command == Smb2Command.Cancel)
                    {
                        continue;
                    }

                    if (request.WasEncrypted)
                    {
                        encrypt = true;
                        EncryptedRequests++;
                    }

                    HostileServerResponse response = Answer(request, ref lastCreatedFileId);
                    encrypt |= response.Encrypt;
                    responses.Add(response);
                }

                if (responses.Count == 0)
                {
                    continue;
                }

                HostileServerAfterSend after = HostileServerAfterSend.Continue;
                List<byte[]> messages = new List<byte[]>();
                List<bool> signs = new List<bool>();
                bool corrupt = false;
                bool duplicate = false;
                int? partial = null;
                int? declared = null;
                Func<byte[], byte[]>? transform = null;

                foreach (HostileServerResponse response in responses)
                {
                    response.Encrypt = encrypt && response.Encrypt;

                    if (Hook != null)
                    {
                        await Hook(this, response, token).ConfigureAwait(false);
                    }

                    if (response.After > after)
                    {
                        after = response.After;
                    }

                    if (response.Suppress)
                    {
                        continue;
                    }

                    encrypt = response.Encrypt;
                    corrupt |= response.CorruptSignature;
                    duplicate |= response.Duplicate;
                    partial ??= response.PartialFrameBytes;
                    declared ??= response.DeclaredFrameLength;
                    transform ??= response.TransformPayload;
                    messages.Add(response.Message);
                    signs.Add(response.Sign);
                }

                if (messages.Count != 0)
                {
                    byte[] payload = Seal(messages, signs, encrypt, corrupt);

                    if (transform != null)
                    {
                        payload = transform(payload);
                    }

                    if (partial.HasValue)
                    {
                        byte[] full = new byte[payload.Length + 4];
                        int length = declared ?? payload.Length;
                        full[1] = (byte)(length >> 16);
                        full[2] = (byte)(length >> 8);
                        full[3] = (byte)length;
                        Buffer.BlockCopy(payload, 0, full, 4, payload.Length);
                        int count = Math.Clamp(partial.Value, 0, full.Length);
                        await connection.SendRawAsync(full.AsSpan(0, count).ToArray(), token).ConfigureAwait(false);

                        // A partial frame is followed by a stall, or by a close when the response asks for one.
                        after = after == HostileServerAfterSend.Close ? HostileServerAfterSend.Close : HostileServerAfterSend.Stall;
                    }
                    else
                    {
                        await connection.SendFrameAsync(payload, token, declared).ConfigureAwait(false);

                        if (duplicate)
                        {
                            await connection.SendFrameAsync(payload, token, declared).ConfigureAwait(false);
                        }
                    }
                }

                if (after == HostileServerAfterSend.Close)
                {
                    connection.Close();
                    return;
                }

                if (after == HostileServerAfterSend.Stall)
                {
                    await StallAsync(connection, token).ConfigureAwait(false);
                    return;
                }
            }
        }

        private async Task StallAsync(HostileServerConnection connection, CancellationToken token)
        {
            // Read and ignore everything until the client gives up and closes the connection.
            while (!token.IsCancellationRequested)
            {
                IReadOnlyList<ComplianceClientWireMessage>? frame;

                try
                {
                    frame = await connection.ReceiveAsync(ReceiveTimeout, token).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    return;
                }
                catch (ComplianceWireException)
                {
                    continue;
                }

                if (frame == null)
                {
                    return;
                }
            }
        }

        private byte[] Seal(List<byte[]> messages, List<bool> signs, bool encrypt, bool corruptSignature)
        {
            ComplianceSession? session = null;
            bool haveSession = TryGetSession(out session);
            int total = 0;
            List<byte[]> laidOut = new List<byte[]>();

            for (int index = 0; index < messages.Count; index++)
            {
                byte[] message = messages[index];
                bool last = index == messages.Count - 1;

                if (!last && message.Length >= ComplianceHeader.Size)
                {
                    int padded = (message.Length + 7) & ~7;
                    byte[] copy = new byte[padded];
                    Buffer.BlockCopy(message, 0, copy, 0, message.Length);

                    if (BinaryPrimitives.ReadUInt32LittleEndian(copy.AsSpan(20, 4)) == 0)
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(20, 4), (uint)padded);
                    }

                    message = copy;
                }

                if (signs[index] && !encrypt && haveSession && session != null && message.Length >= ComplianceHeader.Size)
                {
                    uint flags = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(16, 4));
                    BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(16, 4), flags | ComplianceHeader.FlagSigned);
                    Array.Clear(message, 48, 16);
                    ulong messageId = BinaryPrimitives.ReadUInt64LittleEndian(message.AsSpan(24, 8));
                    byte[] signature = ComplianceConnection.ComputeSignature(session, message, messageId, isServerToClient: true, isCancel: false);

                    if (corruptSignature)
                    {
                        signature[5] ^= 0x41;
                    }

                    Buffer.BlockCopy(signature, 0, message, 48, 16);
                }

                laidOut.Add(message);
                total += message.Length;
            }

            byte[] packet = new byte[total];
            int offset = 0;

            foreach (byte[] message in laidOut)
            {
                Buffer.BlockCopy(message, 0, packet, offset, message.Length);
                offset += message.Length;
            }

            if (encrypt && haveSession && session != null && session.ServerToClientKey != null)
            {
                packet = Smb3MessageTransform.EncryptPacket(packet, SessionId, session.ServerToClientKey, session.Cipher);

                if (corruptSignature)
                {
                    packet[20] ^= 0x41;
                }
            }

            return packet;
        }

        private HostileServerResponse Answer(ComplianceClientWireMessage request, ref ulong lastCreatedFileId)
        {
            int index = _ResponseIndex++;
            bool encrypt = _SessionEstablished && (SessionFlags & 0x0004) != 0 && ComplianceDialects.IsSmb3(Dialect);
            NtStatus status = NtStatus.Success;
            byte[] body;
            bool sign = _SessionEstablished;
            ulong sessionId = request.Header.SessionId;
            uint treeId = request.Header.TreeId;

            try
            {
                switch (request.Command)
                {
                    case Smb2Command.Negotiate:
                        body = NegotiateBody();
                        sign = false;
                        break;
                    case Smb2Command.SessionSetup:
                        sessionId = SessionId;
                        body = SessionSetupBody(request, out status, out sign);
                        encrypt = false;
                        break;
                    case Smb2Command.TreeConnect:
                        treeId = TreeId;
                        body = ComplianceClientResponses.TreeConnect(0);
                        break;
                    case Smb2Command.TreeDisconnect:
                    case Smb2Command.Logoff:
                    case Smb2Command.Echo:
                        body = ComplianceClientResponses.Echo();
                        break;
                    case Smb2Command.Ioctl:
                        body = IoctlBody(request, out status);
                        break;
                    case Smb2Command.Create:
                        body = CreateBody(request, out status, ref lastCreatedFileId);
                        break;
                    case Smb2Command.Close:
                        body = CloseBody(request, lastCreatedFileId);
                        break;
                    case Smb2Command.Read:
                        body = ReadBody(request, lastCreatedFileId, out status);
                        break;
                    case Smb2Command.Write:
                        body = WriteBody(request, lastCreatedFileId);
                        break;
                    case Smb2Command.Flush:
                        body = new Smb2FlushResponse().ToByteArray();
                        break;
                    case Smb2Command.Lock:
                        body = new Smb2LockResponse().ToByteArray();
                        break;
                    case Smb2Command.QueryInfo:
                        body = QueryInfoBody(request, lastCreatedFileId, out status);
                        break;
                    case Smb2Command.QueryDirectory:
                        body = QueryDirectoryBody(request, lastCreatedFileId, out status);
                        break;
                    case Smb2Command.SetInfo:
                        body = SetInfoBody(request, lastCreatedFileId, out status);
                        break;
                    default:
                        status = NtStatus.NotSupported;
                        body = ComplianceClientResponses.Error();
                        break;
                }
            }
            catch (ArgumentException)
            {
                status = NtStatus.InvalidParameter;
                body = ComplianceClientResponses.Error();
            }
            catch (ProtocolEncodingException)
            {
                status = NtStatus.InvalidParameter;
                body = ComplianceClientResponses.Error();
            }
            catch (ComplianceWireException)
            {
                // The client's exchange no longer matches what the decoder can follow (an earlier response was mutated).
                status = request.Command == Smb2Command.SessionSetup ? NtStatus.LogonFailure : NtStatus.InvalidParameter;
                body = ComplianceClientResponses.Error();
            }

            if (status != NtStatus.Success && status != NtStatus.MoreProcessingRequired && body.Length == 0)
            {
                body = ComplianceClientResponses.Error();
            }

            ComplianceHeader header = ResponseHeader(request, status);
            header.SessionId = sessionId;
            header.TreeId = treeId;
            byte[] message = Compose(header, body);

            if (request.Command == Smb2Command.Negotiate || request.Command == Smb2Command.SessionSetup)
            {
                // The decoder follows the preauth hash and the NTLM challenge through the well-formed response.
                try
                {
                    _Connection!.Observe(message);
                }
                catch (ComplianceWireException)
                {
                }
            }

            if (request.Command == Smb2Command.SessionSetup && status == NtStatus.Success)
            {
                _SessionEstablished = true;
            }

            return new HostileServerResponse(index, request, message, sign, encrypt);
        }

        internal static byte[] Body(ComplianceClientWireMessage request)
        {
            try
            {
                return Smb2CompoundPayloadHelper.TrimRequestPayload(request.Command, request.Body);
            }
            catch (ArgumentException)
            {
                return request.Body;
            }
            catch (ProtocolEncodingException)
            {
                return request.Body;
            }
        }

        private byte[] NegotiateBody()
        {
            uint capabilities = 0;

            if (Dialect >= SmbDialect.Smb21)
            {
                capabilities |= ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu;
            }

            if (Dialect == SmbDialect.Smb30 || Dialect == SmbDialect.Smb302)
            {
                capabilities |= ComplianceSteps.CapEncryption;
            }

            List<ComplianceNegotiateContext>? contexts = null;

            if (NegotiateContexts != null)
            {
                contexts = NegotiateContexts;
            }
            else if (Dialect == SmbDialect.Smb311)
            {
                contexts = new List<ComplianceNegotiateContext>
                {
                    ComplianceClientResponses.PreauthContext(),
                    ComplianceClientResponses.EncryptionContext(0x0002),
                    ComplianceClientResponses.SigningContext(0x0001)
                };
            }

            ushort securityMode = ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired;
            return ComplianceClientResponses.Negotiate(NegotiateDialectRevision ?? ComplianceDialects.Revision(Dialect), securityMode, capabilities, _ServerGuid, MaxSize, contexts);
        }

        private byte[] SessionSetupBody(ComplianceClientWireMessage request, out NtStatus status, out bool sign)
        {
            byte[]? token = ComplianceClientWireDecoder.SessionSetupNtlmToken(request);

            if (token != null && token.Length >= 12 && BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(8, 4)) == 1)
            {
                NtlmNegotiateFlags clientFlags = NtlmNegotiateMessage.ReadFrom(token).Flags;
                byte[] serverChallenge = new byte[8];
                RandomNumberGenerator.Fill(serverChallenge);
                byte[] timestamp = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(timestamp, (ulong)DateTime.UtcNow.ToFileTimeUtc());
                NtlmChallengeMessage challenge = new NtlmChallengeMessage
                {
                    Flags = (clientFlags & ChallengeFlags) | NtlmNegotiateFlags.TargetInfo | NtlmNegotiateFlags.TargetTypeServer,
                    ServerChallenge = serverChallenge,
                    TargetName = "HOSTILE",
                    TargetInfo = new NtlmAvPair[]
                    {
                        new NtlmAvPair { AvId = NtlmAvPairId.NetBiosComputerName, Value = Encoding.Unicode.GetBytes("HOSTILE") },
                        new NtlmAvPair { AvId = NtlmAvPairId.NetBiosDomainName, Value = Encoding.Unicode.GetBytes(ComplianceServer.UserDomain) },
                        new NtlmAvPair { AvId = NtlmAvPairId.Timestamp, Value = timestamp }
                    }
                };
                byte[] challengeToken = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    NegotiationState = SpnegoNegState.AcceptIncomplete,
                    SupportedMechanism = SpnegoMechanismOid.Ntlm,
                    ResponseToken = challenge.ToByteArray()
                });
                status = NtStatus.MoreProcessingRequired;
                sign = false;
                return ComplianceClientResponses.SessionSetup(0, challengeToken);
            }

            _Connection!.Decoder.DeriveSession(SessionId, SessionFlags);
            byte[] completed = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { NegotiationState = SpnegoNegState.AcceptCompleted });
            status = NtStatus.Success;
            sign = true;
            return ComplianceClientResponses.SessionSetup(SessionFlags, completed);
        }

        private byte[] IoctlBody(ComplianceClientWireMessage request, out NtStatus status)
        {
            Smb2IoctlRequest ioctl = Smb2IoctlRequest.ReadFrom(Body(request));

            if (ioctl.CtlCode != FsctlValidateNegotiateInfo)
            {
                status = NtStatus.NotSupported;
                return ComplianceClientResponses.Error();
            }

            uint capabilities = Dialect == SmbDialect.Smb30 || Dialect == SmbDialect.Smb302
                ? ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu | ComplianceSteps.CapEncryption
                : ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu;
            byte[] output = new ValidateNegotiateInfoResponse
            {
                Capabilities = (Smb2GlobalCapabilities)capabilities,
                ServerGuid = _ServerGuid,
                SecurityMode = (Smb2SecurityMode)(ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired),
                Dialect = Dialect
            }.ToByteArray();
            status = NtStatus.Success;
            return new Smb2IoctlResponse
            {
                CtlCode = FsctlValidateNegotiateInfo,
                PersistentFileId = UInt64.MaxValue,
                VolatileFileId = UInt64.MaxValue,
                OutputBuffer = output
            }.ToByteArray();
        }

        private byte[] CreateBody(ComplianceClientWireMessage request, out NtStatus status, ref ulong lastCreatedFileId)
        {
            Smb2CreateRequest create = Smb2CreateRequest.ReadFrom(Body(request));
            string path = create.Name.Trim('\\');
            bool exists = _Directories.Contains(path) || _Files.ContainsKey(path);
            bool wantsDirectory = (create.CreateOptions & Smb2CreateOptions.DirectoryFile) != 0;
            Smb2CreateAction action = Smb2CreateAction.Opened;

            if (!exists)
            {
                if (create.CreateDisposition == Smb2CreateDisposition.Open || create.CreateDisposition == Smb2CreateDisposition.Overwrite)
                {
                    status = NtStatus.ObjectNameNotFound;
                    return ComplianceClientResponses.Error();
                }

                if (wantsDirectory)
                {
                    _Directories.Add(path);
                }
                else
                {
                    _Files[path] = Array.Empty<byte>();
                }

                action = Smb2CreateAction.Created;
            }
            else if (create.CreateDisposition == Smb2CreateDisposition.Create)
            {
                status = NtStatus.ObjectNameCollision;
                return ComplianceClientResponses.Error();
            }
            else if ((create.CreateDisposition == Smb2CreateDisposition.Overwrite || create.CreateDisposition == Smb2CreateDisposition.OverwriteIf || create.CreateDisposition == Smb2CreateDisposition.Supersede) && _Files.ContainsKey(path))
            {
                _Files[path] = Array.Empty<byte>();
                action = Smb2CreateAction.Overwritten;
            }

            bool isDirectory = _Directories.Contains(path);
            ulong fileId = _NextFileId++;
            _Opens[fileId] = new HostileServerOpen(path, isDirectory, (create.CreateOptions & Smb2CreateOptions.DeleteOnClose) != 0);
            lastCreatedFileId = fileId;
            ulong now = (ulong)DateTime.UtcNow.ToFileTimeUtc();
            ulong size = isDirectory ? 0UL : (ulong)_Files[path].Length;
            status = NtStatus.Success;
            return new Smb2CreateResponse
            {
                CreateAction = action,
                CreationTime = now,
                LastAccessTime = now,
                LastWriteTime = now,
                ChangeTime = now,
                AllocationSize = size,
                EndOfFile = size,
                FileAttributes = isDirectory ? FileAttributes.Directory : FileAttributes.Archive,
                PersistentFileId = fileId,
                VolatileFileId = fileId
            }.ToByteArray();
        }

        private HostileServerOpen? FindOpen(byte[] body, int fileIdOffset, ulong lastCreatedFileId)
        {
            if (body.Length < fileIdOffset + 16)
            {
                return null;
            }

            ulong volatileId = BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(fileIdOffset + 8, 8));

            if (volatileId == UInt64.MaxValue)
            {
                volatileId = lastCreatedFileId;
            }

            return _Opens.TryGetValue(volatileId, out HostileServerOpen? open) ? open : null;
        }

        private byte[] CloseBody(ComplianceClientWireMessage request, ulong lastCreatedFileId)
        {
            HostileServerOpen? open = FindOpen(Body(request), 8, lastCreatedFileId);

            if (open != null && open.DeleteOnClose)
            {
                _Files.Remove(open.Path);
                _Directories.Remove(open.Path);
            }

            if (Body(request).Length >= 24)
            {
                _Opens.Remove(BinaryPrimitives.ReadUInt64LittleEndian(Body(request).AsSpan(16, 8)));
            }

            return new Smb2CloseResponse().ToByteArray();
        }

        private byte[] ReadBody(ComplianceClientWireMessage request, ulong lastCreatedFileId, out NtStatus status)
        {
            Smb2ReadRequest read = Smb2ReadRequest.ReadFrom(Body(request));
            HostileServerOpen? open = FindOpen(Body(request), 16, lastCreatedFileId);
            byte[] data = open != null && _Files.TryGetValue(open.Path, out byte[]? content) ? content : Array.Empty<byte>();

            if (read.Offset >= (ulong)data.Length)
            {
                status = NtStatus.EndOfFile;
                return ComplianceClientResponses.Error();
            }

            int count = (int)Math.Min((ulong)read.Length, (ulong)data.Length - read.Offset);
            byte[] slice = new byte[count];
            Buffer.BlockCopy(data, (int)read.Offset, slice, 0, count);
            status = NtStatus.Success;
            return new Smb2ReadResponse { DataBuffer = slice }.ToByteArray();
        }

        private byte[] WriteBody(ComplianceClientWireMessage request, ulong lastCreatedFileId)
        {
            Smb2WriteRequest write = Smb2WriteRequest.ReadFrom(Body(request));
            HostileServerOpen? open = FindOpen(Body(request), 16, lastCreatedFileId);

            if (open != null && !open.IsDirectory)
            {
                byte[] existing = _Files.TryGetValue(open.Path, out byte[]? content) ? content : Array.Empty<byte>();
                int end = (int)write.Offset + write.DataBuffer.Length;
                byte[] updated = new byte[Math.Max(existing.Length, end)];
                Buffer.BlockCopy(existing, 0, updated, 0, existing.Length);
                Buffer.BlockCopy(write.DataBuffer, 0, updated, (int)write.Offset, write.DataBuffer.Length);
                _Files[open.Path] = updated;
            }

            return new Smb2WriteResponse { Count = (uint)write.DataBuffer.Length }.ToByteArray();
        }

        private byte[] QueryInfoBody(ComplianceClientWireMessage request, ulong lastCreatedFileId, out NtStatus status)
        {
            Smb2QueryInfoRequest query = Smb2QueryInfoRequest.ReadFrom(Body(request));
            HostileServerOpen? open = FindOpen(Body(request), 24, lastCreatedFileId);

            if (open == null || query.InfoType != Smb2InfoType.File)
            {
                status = NtStatus.NotSupported;
                return ComplianceClientResponses.Error();
            }

            ulong size = open.IsDirectory || !_Files.TryGetValue(open.Path, out byte[]? content) ? 0UL : (ulong)content.Length;
            ulong now = (ulong)DateTime.UtcNow.ToFileTimeUtc();
            FileAttributes attributes = open.IsDirectory ? FileAttributes.Directory : FileAttributes.Archive;
            FileBasicInformation basic = new FileBasicInformation { CreationTime = now, LastAccessTime = now, LastWriteTime = now, ChangeTime = now, FileAttributes = attributes };
            FileStandardInformation standard = new FileStandardInformation { AllocationSize = size, EndOfFile = size, NumberOfLinks = 1, Directory = open.IsDirectory };
            byte[] output;

            switch (query.FileInfoClass)
            {
                case FileInformationClass.BasicInformation:
                    output = basic.ToByteArray();
                    break;
                case FileInformationClass.StandardInformation:
                    output = standard.ToByteArray();
                    break;
                case FileInformationClass.NetworkOpenInformation:
                    output = new FileNetworkOpenInformation { CreationTime = now, LastAccessTime = now, LastWriteTime = now, ChangeTime = now, AllocationSize = size, EndOfFile = size, FileAttributes = attributes }.ToByteArray();
                    break;
                case FileInformationClass.AllInformation:
                    output = new FileAllInformation { BasicInformation = basic, StandardInformation = standard, NameInformation = new FileNameInformation { FileName = "\\" + open.Path } }.ToByteArray();
                    break;
                case FileInformationClass.NameInformation:
                    output = new FileNameInformation { FileName = "\\" + open.Path }.ToByteArray();
                    break;
                default:
                    status = NtStatus.InvalidInfoClass;
                    return ComplianceClientResponses.Error();
            }

            if (output.Length > query.OutputBufferLength)
            {
                status = NtStatus.InfoLengthMismatch;
                return ComplianceClientResponses.Error();
            }

            status = NtStatus.Success;
            return new Smb2QueryInfoResponse { OutputBuffer = output }.ToByteArray();
        }

        private byte[] QueryDirectoryBody(ComplianceClientWireMessage request, ulong lastCreatedFileId, out NtStatus status)
        {
            Smb2QueryDirectoryRequest query = Smb2QueryDirectoryRequest.ReadFrom(Body(request));
            HostileServerOpen? open = FindOpen(Body(request), 8, lastCreatedFileId);

            if (open == null || !open.IsDirectory)
            {
                status = NtStatus.InvalidParameter;
                return ComplianceClientResponses.Error();
            }

            if ((query.Flags & (Smb2QueryDirectoryFlags.RestartScans | Smb2QueryDirectoryFlags.Reopen)) != 0)
            {
                open.Enumerated = false;
            }

            if (open.Enumerated)
            {
                status = NtStatus.NoMoreFiles;
                return ComplianceClientResponses.Error();
            }

            open.Enumerated = true;
            List<string> names = new List<string> { ".", ".." };
            string prefix = open.Path.Length == 0 ? string.Empty : open.Path + "\\";

            foreach (string file in _Files.Keys)
            {
                if (file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && file.IndexOf('\\', prefix.Length) < 0)
                {
                    names.Add(file.Substring(prefix.Length));
                }
            }

            byte[] output;

            if (query.FileInfoClass == FileInformationClass.FullDirectoryInformation)
            {
                List<FileFullDirectoryInformationEntry> entries = new List<FileFullDirectoryInformationEntry>();

                foreach (string name in names)
                {
                    entries.Add(new FileFullDirectoryInformationEntry { FileName = name, FileAttributes = name.StartsWith(".", StringComparison.Ordinal) ? FileAttributes.Directory : FileAttributes.Archive });
                }

                output = FileFullDirectoryInformationEntry.EncodeEntries(entries);
            }
            else if (query.FileInfoClass == FileInformationClass.IdBothDirectoryInformation)
            {
                List<FileIdBothDirectoryInformationEntry> entries = new List<FileIdBothDirectoryInformationEntry>();

                foreach (string name in names)
                {
                    entries.Add(new FileIdBothDirectoryInformationEntry { FileName = name, FileAttributes = name.StartsWith(".", StringComparison.Ordinal) ? FileAttributes.Directory : FileAttributes.Archive });
                }

                output = FileIdBothDirectoryInformationEntry.EncodeEntries(entries);
            }
            else
            {
                status = NtStatus.InvalidInfoClass;
                return ComplianceClientResponses.Error();
            }

            status = NtStatus.Success;
            return new Smb2QueryDirectoryResponse { OutputBuffer = output }.ToByteArray();
        }

        private byte[] SetInfoBody(ComplianceClientWireMessage request, ulong lastCreatedFileId, out NtStatus status)
        {
            Smb2SetInfoRequest set = Smb2SetInfoRequest.ReadFrom(Body(request));
            HostileServerOpen? open = FindOpen(Body(request), 16, lastCreatedFileId);
            status = NtStatus.Success;

            if (open == null)
            {
                status = NtStatus.InvalidHandle;
                return ComplianceClientResponses.Error();
            }

            if (set.FileInfoClass == FileInformationClass.DispositionInformation)
            {
                open.DeleteOnClose = FileDispositionInformation.ReadFrom(set.Buffer).DeletePending;
            }
            else if (set.FileInfoClass == FileInformationClass.EndOfFileInformation && !open.IsDirectory)
            {
                ulong endOfFile = FileEndOfFileInformation.ReadFrom(set.Buffer).EndOfFile;
                byte[] existing = _Files.TryGetValue(open.Path, out byte[]? content) ? content : Array.Empty<byte>();
                byte[] resized = new byte[(int)Math.Min(endOfFile, 1UL << 24)];
                Buffer.BlockCopy(existing, 0, resized, 0, Math.Min(existing.Length, resized.Length));
                _Files[open.Path] = resized;
            }
            else if (set.FileInfoClass == FileInformationClass.RenameInformation)
            {
                string target = FileRenameInformationType2.ReadFrom(set.Buffer).FileName.Trim('\\');

                if (open.IsDirectory)
                {
                    _Directories.Remove(open.Path);
                    _Directories.Add(target);
                }
                else if (_Files.TryGetValue(open.Path, out byte[]? content))
                {
                    _Files.Remove(open.Path);
                    _Files[target] = content;
                }

                open.Path = target;
            }

            return new Smb2SetInfoResponse().ToByteArray();
        }
    }
}
