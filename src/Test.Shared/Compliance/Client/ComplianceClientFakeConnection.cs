namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Net.Sockets;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// The server side of one scripted connection: it reads the client's frames, decodes them with a
    /// <see cref="ComplianceClientWireDecoder" /> (which also sees every frame the script sends, so it holds the session
    /// keys), and sends hand-built responses, signed or not as the script asks. Not thread-safe.
    /// </summary>
    internal sealed class ComplianceClientFakeConnection
    {
        internal static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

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

        private readonly NetworkStream _Stream;
        private readonly ComplianceClientWireDecoder _Decoder = new ComplianceClientWireDecoder(ComplianceServer.Password);
        private readonly List<ComplianceClientWireMessage> _Received = new List<ComplianceClientWireMessage>();
        private long _Sequence;

        internal ComplianceClientFakeConnection(NetworkStream stream)
        {
            _Stream = stream;
        }

        internal ComplianceClientWireDecoder Decoder => _Decoder;

        /// <summary>
        /// Every request received so far.
        /// </summary>
        internal IReadOnlyList<ComplianceClientWireMessage> Received => _Received;

        /// <summary>
        /// Receive the next frame's messages, or <c>null</c> when the client closed the connection.
        /// </summary>
        internal async Task<IReadOnlyList<ComplianceClientWireMessage>?> ReceiveFrameAsync(CancellationToken token, TimeSpan? timeout = null)
        {
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutSource.CancelAfter(timeout ?? DefaultTimeout);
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

                IReadOnlyList<ComplianceClientWireMessage> messages = _Decoder.Observe(new ComplianceClientCapturedFrame(0, _Sequence++, ComplianceClientDirection.ClientToServer, payload));
                _Received.AddRange(messages);
                return messages;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                throw new TimeoutException("The client sent no frame within " + (timeout ?? DefaultTimeout).TotalSeconds + " seconds.");
            }
        }

        /// <summary>
        /// Receive the next request, which must be <paramref name="command" />.
        /// </summary>
        internal async Task<ComplianceClientWireMessage> ExpectAsync(Smb2Command command, CancellationToken token)
        {
            IReadOnlyList<ComplianceClientWireMessage>? frame = await ReceiveFrameAsync(token).ConfigureAwait(false);

            if (frame == null)
            {
                throw new ComplianceWireException("The client closed the connection instead of sending " + command + ".");
            }

            if (frame[0].Command != command)
            {
                throw new ComplianceWireException("Expected a " + command + " request; the client sent " + frame[0] + ".");
            }

            return frame[0];
        }

        /// <summary>
        /// Wait for the client to close the connection; <c>false</c> when it sends a frame or stays open.
        /// </summary>
        internal async Task<bool> WaitForCloseAsync(CancellationToken token, TimeSpan timeout)
        {
            try
            {
                return await ReceiveFrameAsync(token, timeout).ConfigureAwait(false) == null;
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
        /// Answer whatever the client still sends (LOGOFF, TREE_DISCONNECT and ECHO with success, signed when the session
        /// has keys; anything else with STATUS_NOT_SUPPORTED) until it closes the connection. Returns <c>false</c> when
        /// the connection is still open after <paramref name="timeout" />.
        /// </summary>
        internal async Task<bool> DrainAsync(ulong sessionId, CancellationToken token, TimeSpan timeout)
        {
            DateTime deadline = DateTime.UtcNow + timeout;

            while (DateTime.UtcNow < deadline)
            {
                IReadOnlyList<ComplianceClientWireMessage>? frame;

                try
                {
                    frame = await ReceiveFrameAsync(token, deadline - DateTime.UtcNow).ConfigureAwait(false);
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

                if (frame == null)
                {
                    return true;
                }

                bool sign = sessionId != 0 && _Decoder.TryGetSession(sessionId, out ComplianceSession? session) && session != null;

                foreach (ComplianceClientWireMessage message in frame)
                {
                    if (message.Command == Smb2Command.Logoff || message.Command == Smb2Command.TreeDisconnect || message.Command == Smb2Command.Echo)
                    {
                        await RespondAsync(message, 0, ComplianceClientResponses.Echo(), token, sign: sign, sessionId: message.Header.SessionId).ConfigureAwait(false);
                    }
                    else if (message.Command != Smb2Command.Cancel)
                    {
                        await RespondAsync(message, (uint)NtStatus.NotSupported, ComplianceClientResponses.Error(), token, sign: sign, sessionId: message.Header.SessionId).ConfigureAwait(false);
                    }
                }
            }

            return false;
        }

        /// <summary>
        /// Send one response to <paramref name="request" />. With <paramref name="sign" /> the response is signed with the
        /// session's key ([MS-SMB2] 3.1.4.1), and <paramref name="corruptSignature" /> flips a signature bit afterwards.
        /// </summary>
        internal Task RespondAsync(
            ComplianceClientWireMessage request,
            uint status,
            byte[] body,
            CancellationToken token,
            ushort credits = 1,
            bool sign = false,
            bool corruptSignature = false,
            ulong? sessionId = null,
            uint? treeId = null,
            ulong? asyncId = null)
        {
            ComplianceHeader header = new ComplianceHeader
            {
                CreditCharge = request.Header.CreditCharge,
                Status = status,
                Command = request.Header.Command,
                Credits = credits,
                Flags = ComplianceHeader.FlagServerToRedirector,
                MessageId = request.Header.MessageId,
                SessionId = sessionId ?? request.Header.SessionId,
                TreeId = treeId ?? request.Header.TreeId
            };

            if (asyncId.HasValue)
            {
                header.Flags |= ComplianceHeader.FlagAsyncCommand;
                header.AsyncId = asyncId.Value;
            }

            if (sign)
            {
                header.Flags |= ComplianceHeader.FlagSigned;
            }

            byte[] message = new byte[ComplianceHeader.Size + body.Length];
            header.WriteTo(message);
            Buffer.BlockCopy(body, 0, message, ComplianceHeader.Size, body.Length);

            if (sign)
            {
                if (!_Decoder.TryGetSession(header.SessionId, out ComplianceSession? session) || session == null)
                {
                    throw new ComplianceWireException("The script asked to sign a response for session 0x" + header.SessionId.ToString("X16") + ", which has no keys.");
                }

                byte[] signature = ComplianceConnection.ComputeSignature(session, message, header.MessageId, isServerToClient: true, isCancel: false);

                if (corruptSignature)
                {
                    signature[3] ^= 0x5A;
                }

                Buffer.BlockCopy(signature, 0, message, 48, 16);
            }

            return SendPayloadAsync(message, token);
        }

        /// <summary>
        /// Send one hand-built message with any header (for example an unsolicited notification with MessageId
        /// 0xFFFFFFFFFFFFFFFF, or a response to a MessageId the client never used), signed with the session's key when
        /// <paramref name="sign" /> is set.
        /// </summary>
        internal Task SendMessageAsync(ComplianceHeader header, byte[] body, CancellationToken token, bool sign = false)
        {
            if (sign)
            {
                header.Flags |= ComplianceHeader.FlagSigned;
            }

            byte[] message = new byte[ComplianceHeader.Size + body.Length];
            header.WriteTo(message);
            Buffer.BlockCopy(body, 0, message, ComplianceHeader.Size, body.Length);

            if (sign)
            {
                if (!_Decoder.TryGetSession(header.SessionId, out ComplianceSession? session) || session == null)
                {
                    throw new ComplianceWireException("The script asked to sign a message for session 0x" + header.SessionId.ToString("X16") + ", which has no keys.");
                }

                byte[] signature = ComplianceConnection.ComputeSignature(session, message, header.MessageId, isServerToClient: true, isCancel: false);
                Buffer.BlockCopy(signature, 0, message, 48, 16);
            }

            return SendPayloadAsync(message, token);
        }

        /// <summary>
        /// Answer the client's NEGOTIATE with the given dialect and contexts ([MS-SMB2] 2.2.4).
        /// </summary>
        internal async Task<ComplianceClientWireMessage> NegotiateAsync(ushort dialectRevision, ushort securityMode, uint capabilities, IReadOnlyList<ComplianceNegotiateContext>? contexts, CancellationToken token)
        {
            ComplianceClientWireMessage request = await ExpectAsync(Smb2Command.Negotiate, token).ConfigureAwait(false);
            byte[] body = ComplianceClientResponses.Negotiate(dialectRevision, securityMode, capabilities, Guid.NewGuid(), 1048576, contexts);
            await RespondAsync(request, 0, body, token).ConfigureAwait(false);
            return request;
        }

        /// <summary>
        /// The NEGOTIATE response a real server of <paramref name="dialect" /> sends: signing required, LEASING and
        /// LARGE_MTU from 2.1, ENCRYPTION on 3.0 and 3.0.2, and on 3.1.1 the preauth, AES-128-GCM and AES-CMAC contexts.
        /// </summary>
        internal Task<ComplianceClientWireMessage> NegotiateAsync(SmbDialect dialect, CancellationToken token)
        {
            uint capabilities = 0;

            if (dialect >= SmbDialect.Smb21)
            {
                capabilities |= ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu;
            }

            if (dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302)
            {
                capabilities |= ComplianceSteps.CapEncryption;
            }

            List<ComplianceNegotiateContext>? contexts = null;

            if (dialect == SmbDialect.Smb311)
            {
                contexts = new List<ComplianceNegotiateContext>
                {
                    ComplianceClientResponses.PreauthContext(),
                    ComplianceClientResponses.EncryptionContext(0x0002),
                    ComplianceClientResponses.SigningContext(0x0001)
                };
            }

            return NegotiateAsync(ComplianceDialects.Revision(dialect), ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired, capabilities, contexts, token);
        }

        /// <summary>
        /// Run the two SESSION_SETUP legs ([MS-SMB2] 3.3.5.5) with an NTLM CHALLENGE built here, verify the client's
        /// NTLMv2 response with the test password, and sign the final response. Returns the session identifier.
        /// </summary>
        internal async Task<ulong> SessionSetupAsync(CancellationToken token, ulong sessionId = 0x0000400000000011UL, ushort sessionFlags = 0, ushort finalCredits = 8)
        {
            ComplianceClientWireMessage first = await ExpectAsync(Smb2Command.SessionSetup, token).ConfigureAwait(false);
            await ChallengeAsync(first, sessionId, token).ConfigureAwait(false);
            ComplianceClientWireMessage second = await ExpectAsync(Smb2Command.SessionSetup, token).ConfigureAwait(false);
            _Decoder.DeriveSession(sessionId, sessionFlags);
            byte[] completed = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { NegotiationState = SpnegoNegState.AcceptCompleted });
            await RespondAsync(second, 0, ComplianceClientResponses.SessionSetup(sessionFlags, completed), token, credits: finalCredits, sign: true, sessionId: sessionId).ConfigureAwait(false);
            return sessionId;
        }

        /// <summary>
        /// Answer the first SESSION_SETUP leg with STATUS_MORE_PROCESSING_REQUIRED and an NTLM CHALLENGE in an SPNEGO
        /// negTokenResp ([MS-SMB2] 3.3.5.5.3, [MS-NLMP] 2.2.1.2).
        /// </summary>
        internal async Task ChallengeAsync(ComplianceClientWireMessage first, ulong sessionId, CancellationToken token, bool sign = false)
        {
            byte[]? negotiateToken = ComplianceClientWireDecoder.SessionSetupNtlmToken(first);
            NtlmNegotiateFlags clientFlags = negotiateToken != null ? NtlmNegotiateMessage.ReadFrom(negotiateToken).Flags : ChallengeFlags;
            byte[] serverChallenge = new byte[8];
            RandomNumberGenerator.Fill(serverChallenge);
            byte[] timestamp = new byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(timestamp, (ulong)DateTime.UtcNow.ToFileTimeUtc());
            NtlmChallengeMessage challenge = new NtlmChallengeMessage
            {
                Flags = (clientFlags & ChallengeFlags) | NtlmNegotiateFlags.TargetInfo | NtlmNegotiateFlags.TargetTypeServer,
                ServerChallenge = serverChallenge,
                TargetName = "FAKESERVER",
                TargetInfo = new NtlmAvPair[]
                {
                    new NtlmAvPair { AvId = NtlmAvPairId.NetBiosComputerName, Value = Encoding.Unicode.GetBytes("FAKESERVER") },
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
            await RespondAsync(first, (uint)NtStatus.MoreProcessingRequired, ComplianceClientResponses.SessionSetup(0, challengeToken), token, sign: sign, sessionId: sessionId).ConfigureAwait(false);
        }

        /// <summary>
        /// Send one hand-built SMB2 frame payload (for example a compound response chain) as it is.
        /// </summary>
        internal Task SendFrameAsync(byte[] payload, CancellationToken token)
        {
            return SendPayloadAsync(payload, token);
        }

        /// <summary>
        /// Close the connection from the server side, as a server that went away does.
        /// </summary>
        internal void Close()
        {
            try
            {
                _Stream.Socket.Shutdown(SocketShutdown.Both);
            }
            catch (SocketException)
            {
            }

            _Stream.Dispose();
        }

        private async Task SendPayloadAsync(byte[] payload, CancellationToken token)
        {
            _Decoder.Observe(new ComplianceClientCapturedFrame(0, _Sequence++, ComplianceClientDirection.ServerToClient, payload));
            byte[] frame = new byte[payload.Length + 4];
            frame[1] = (byte)(payload.Length >> 16);
            frame[2] = (byte)(payload.Length >> 8);
            frame[3] = (byte)payload.Length;
            Buffer.BlockCopy(payload, 0, frame, 4, payload.Length);
            await _Stream.WriteAsync(frame, token).ConfigureAwait(false);
            await _Stream.FlushAsync(token).ConfigureAwait(false);
        }

        private async Task<bool> ReadExactAsync(byte[] buffer, CancellationToken token)
        {
            int read = 0;

            while (read < buffer.Length)
            {
                int count;

                try
                {
                    count = await _Stream.ReadAsync(buffer.AsMemory(read), token).ConfigureAwait(false);
                }
                catch (IOException) when (read == 0)
                {
                    return false;
                }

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
