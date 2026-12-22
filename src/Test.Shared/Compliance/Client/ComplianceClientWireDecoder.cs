namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Follows one SMB2 connection from its frames alone, the way a passive observer that knows the account password
    /// can: it tracks the NEGOTIATE outcome and the SMB 3.1.1 preauthentication hash ([MS-SMB2] 3.2.5.2, 3.2.5.3.1),
    /// recomputes the NTLMv2 session key from the AUTHENTICATE message ([MS-NLMP] 3.3.2), derives the SMB 3.x keys
    /// ([MS-SMB2] 3.1.4.2), decrypts transformed frames ([MS-SMB2] 3.1.4.3) and verifies every signature
    /// ([MS-SMB2] 3.1.5.1). Frames must be fed in wire order. Not thread-safe.
    /// </summary>
    internal sealed class ComplianceClientWireDecoder
    {
        private readonly string _Password;
        private readonly Dictionary<ulong, ComplianceSession> _Sessions = new Dictionary<ulong, ComplianceSession>();
        private readonly Dictionary<ulong, PreauthIntegrityHashAccumulator> _SessionPreauth = new Dictionary<ulong, PreauthIntegrityHashAccumulator>();
        private readonly Dictionary<ulong, PreauthIntegrityHashAccumulator> _PendingPreauthByMessageId = new Dictionary<ulong, PreauthIntegrityHashAccumulator>();
        private readonly Dictionary<ulong, byte[]> _ServerChallenges = new Dictionary<ulong, byte[]>();
        private readonly Dictionary<ulong, NtlmAuthenticateMessage> _Authenticates = new Dictionary<ulong, NtlmAuthenticateMessage>();
        private readonly Dictionary<ulong, byte> _SessionSetupSecurityModes = new Dictionary<ulong, byte>();
        private readonly List<ComplianceClientWireMessage> _Messages = new List<ComplianceClientWireMessage>();
        private byte[]? _NegotiateRequest;
        private PreauthIntegrityHashAccumulator? _ConnectionPreauth;

        internal ComplianceClientWireDecoder(string password)
        {
            _Password = password ?? throw new ArgumentNullException(nameof(password));
        }

        internal IReadOnlyList<ComplianceClientWireMessage> Messages => _Messages;

        internal SmbDialect? Dialect { get; private set; }

        internal ushort ServerSecurityMode { get; private set; }

        internal ushort ClientSecurityMode { get; private set; }

        internal uint ServerCapabilities { get; private set; }

        internal SmbCipherAlgorithmId? Cipher { get; private set; }

        internal SigningAlgorithmId? SigningAlgorithm { get; private set; }

        internal bool TryGetSession(ulong sessionId, out ComplianceSession? session)
        {
            return _Sessions.TryGetValue(sessionId, out session);
        }

        /// <summary>
        /// Decode one frame and return its messages. Throws <see cref="ComplianceWireException" /> when an encrypted
        /// frame names a session the decoder has no keys for or fails to decrypt.
        /// </summary>
        internal IReadOnlyList<ComplianceClientWireMessage> Observe(ComplianceClientCapturedFrame frame)
        {
            byte[] plain = frame.Payload;
            ComplianceClientTransformInfo? transform = null;
            bool toServer = frame.Direction == ComplianceClientDirection.ClientToServer;

            if (ComplianceClientTransformInfo.IsTransform(frame.Payload))
            {
                transform = ComplianceClientTransformInfo.Parse(frame.Payload);

                if (!_Sessions.TryGetValue(transform.SessionId, out ComplianceSession? session))
                {
                    throw new ComplianceWireException("An encrypted " + frame.Direction + " frame names session 0x" + transform.SessionId.ToString("X16") + ", which no SESSION_SETUP established.");
                }

                byte[]? key = toServer ? session!.ClientToServerKey : session!.ServerToClientKey;

                if (key == null)
                {
                    throw new ComplianceWireException("An encrypted frame arrived for session 0x" + transform.SessionId.ToString("X16") + ", but the connection negotiated no cipher.");
                }

                try
                {
                    plain = Smb3MessageTransform.DecryptPacket(frame.Payload, key, transform.SessionId, session.Cipher);
                }
                catch (Exception exception) when (exception is CryptographicException || exception is ProtocolValidationException || exception is ProtocolEncodingException || exception is AuthenticationTagMismatchException)
                {
                    throw new ComplianceWireException("A " + frame.Direction + " transform for session 0x" + transform.SessionId.ToString("X16") + " did not decrypt: " + exception.Message);
                }
            }

            List<ComplianceClientWireMessage> messages = new List<ComplianceClientWireMessage>();
            int offset = 0;

            while (true)
            {
                ComplianceHeader header = ComplianceHeader.Parse(plain.AsSpan(offset));
                int end = header.NextCommand == 0 ? plain.Length : offset + (int)header.NextCommand;

                if (end > plain.Length || end < offset + ComplianceHeader.Size)
                {
                    throw new ComplianceWireException("NextCommand " + header.NextCommand + " points outside the " + frame.Direction + " frame.");
                }

                byte[] raw = plain.AsSpan(offset, end - offset).ToArray();
                byte[] body = plain.AsSpan(offset + ComplianceHeader.Size, end - offset - ComplianceHeader.Size).ToArray();
                Track(frame.Direction, header, body, raw);
                bool? signatureValid = null;

                if (header.IsSigned && _Sessions.TryGetValue(header.SessionId, out ComplianceSession? signingSession))
                {
                    byte[] expected = ComplianceConnection.ComputeSignature(signingSession, raw, header.MessageId, isServerToClient: !toServer, isCancel: header.Command == (ushort)Smb2Command.Cancel);
                    signatureValid = CryptographicOperations.FixedTimeEquals(expected, header.Signature);
                }

                messages.Add(new ComplianceClientWireMessage(frame, messages.Count, 0, offset, header, body, raw, transform, signatureValid));

                if (header.NextCommand == 0)
                {
                    break;
                }

                offset = end;
            }

            for (int index = 0; index < messages.Count; index++)
            {
                messages[index].CountInFrame = messages.Count;
            }

            _Messages.AddRange(messages);
            return messages;
        }

        /// <summary>
        /// Derive the keys of <paramref name="sessionId" /> from the SESSION_SETUP exchange seen so far (the scripted
        /// server calls this before it signs the final SESSION_SETUP response).
        /// </summary>
        internal ComplianceSession DeriveSession(ulong sessionId, ushort sessionFlags)
        {
            if (_Sessions.TryGetValue(sessionId, out ComplianceSession? existing))
            {
                return existing;
            }

            if (!_Authenticates.TryGetValue(sessionId, out NtlmAuthenticateMessage? authenticate) || !_ServerChallenges.TryGetValue(sessionId, out byte[]? serverChallenge))
            {
                throw new ComplianceWireException("Session 0x" + sessionId.ToString("X16") + " completed without an NTLM CHALLENGE and AUTHENTICATE the decoder saw.");
            }

            if (!NtlmV2Authentication.TryVerifyChallengeResponseSet(_Password, authenticate.UserName, authenticate.DomainName, serverChallenge, authenticate.NtChallengeResponse, authenticate.LmChallengeResponse, out NtlmV2ChallengeResponseSet? responseSet) || responseSet == null)
            {
                throw new ComplianceWireException("The client's NTLMv2 response for " + authenticate.DomainName + "\\" + authenticate.UserName + " does not verify with the test password.");
            }

            byte[] exportedSessionKey = responseSet.SessionBaseKey;

            if ((authenticate.Flags & NtlmNegotiateFlags.KeyExchange) != 0 && authenticate.EncryptedRandomSessionKey.Length == 16)
            {
                // [MS-NLMP] 3.1.5.1.2: ExportedSessionKey = RC4(KeyExchangeKey, EncryptedRandomSessionKey); with NTLMv2
                // the KeyExchangeKey is the SessionBaseKey.
                exportedSessionKey = Rc4(responseSet.SessionBaseKey, authenticate.EncryptedRandomSessionKey);
            }

            byte[] sessionKey = new byte[16];
            Buffer.BlockCopy(exportedSessionKey, 0, sessionKey, 0, Math.Min(16, exportedSessionKey.Length));
            byte securityMode = _SessionSetupSecurityModes.TryGetValue(sessionId, out byte mode) ? mode : (byte)0;
            byte[]? preauthHash = _SessionPreauth.TryGetValue(sessionId, out PreauthIntegrityHashAccumulator? accumulator) ? accumulator.CurrentHash : null;
            ComplianceSession session = new ComplianceSession
            {
                SessionId = sessionId,
                SessionKey = sessionKey,
                SessionFlags = sessionFlags,
                PreauthHash = preauthHash,
                EncryptData = (sessionFlags & 0x0004) != 0,
                SigningRequired = (sessionFlags & 0x0003) == 0 && ((ServerSecurityMode & 0x0002) != 0 || (ClientSecurityMode & 0x0002) != 0 || (securityMode & 0x02) != 0)
            };
            SmbDialect dialect = Dialect ?? SmbDialect.Smb2002;

            if (dialect < SmbDialect.Smb30)
            {
                session.SigningKey = sessionKey;
                session.SigningAlgorithm = SigningAlgorithmId.HmacSha256;
                _Sessions[sessionId] = session;
                return session;
            }

            SmbCipherAlgorithmId cipher = Cipher ?? SmbCipherAlgorithmId.Aes128Ccm;
            SmbKeyDerivationInputs inputs = new SmbKeyDerivationInputs
            {
                SessionKey = sessionKey,
                FullSessionKey = exportedSessionKey,
                Dialect = dialect,
                CipherAlgorithmId = cipher,
                PreauthIntegrityHash = dialect == SmbDialect.Smb311 ? (preauthHash ?? Array.Empty<byte>()) : Array.Empty<byte>()
            };
            SmbSessionKeySet keys = SmbSessionKeyDerivation.DeriveKeys(inputs);
            session.SigningKey = keys.SigningKey;
            session.SigningAlgorithm = dialect == SmbDialect.Smb311 ? (SigningAlgorithm ?? SigningAlgorithmId.AesCmac) : SigningAlgorithmId.AesCmac;
            session.Cipher = cipher;

            if (Cipher.HasValue)
            {
                // The derivation labels name the directions from the server's side ([MS-SMB2] 3.3.5.5.3).
                session.ClientToServerKey = keys.DecryptionKey;
                session.ServerToClientKey = keys.EncryptionKey;
            }

            _Sessions[sessionId] = session;
            return session;
        }

        private void Track(ComplianceClientDirection direction, ComplianceHeader header, byte[] body, byte[] raw)
        {
            bool toServer = direction == ComplianceClientDirection.ClientToServer;

            if (header.Command == (ushort)Smb2Command.Negotiate)
            {
                if (toServer)
                {
                    _NegotiateRequest = raw;
                    ClientSecurityMode = body.Length >= 6 ? ComplianceReader.U16(body, 4, "SecurityMode") : (ushort)0;
                    return;
                }

                if (header.Status != 0)
                {
                    return;
                }

                ComplianceNegotiateResponse parsed = ComplianceNegotiateResponse.Parse(body);
                Dialect = ComplianceDialects.FromRevision(parsed.DialectRevision);
                ServerSecurityMode = parsed.SecurityMode;
                ServerCapabilities = parsed.Capabilities;
                Cipher = null;
                SigningAlgorithm = null;

                if (Dialect == SmbDialect.Smb311)
                {
                    _ConnectionPreauth = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);

                    if (_NegotiateRequest != null)
                    {
                        _ConnectionPreauth.Append(_NegotiateRequest);
                    }

                    _ConnectionPreauth.Append(raw);

                    for (int index = 0; index < parsed.Contexts.Count; index++)
                    {
                        ComplianceNegotiateContext context = parsed.Contexts[index];

                        if (context.ContextType == 0x0002 && context.Data.Length >= 4)
                        {
                            ushort cipher = ComplianceReader.U16(context.Data, 2, "Ciphers[0]");
                            Cipher = cipher == 0 ? null : (SmbCipherAlgorithmId)cipher;
                        }
                        else if (context.ContextType == 0x0008 && context.Data.Length >= 4)
                        {
                            SigningAlgorithm = (SigningAlgorithmId)ComplianceReader.U16(context.Data, 2, "SigningAlgorithms[0]");
                        }
                    }
                }
                else if (Dialect == SmbDialect.Smb30 || Dialect == SmbDialect.Smb302)
                {
                    Cipher = (parsed.Capabilities & 0x00000040U) != 0 ? SmbCipherAlgorithmId.Aes128Ccm : null;
                }

                return;
            }

            if (header.Command != (ushort)Smb2Command.SessionSetup)
            {
                return;
            }

            if (toServer)
            {
                TrackSessionSetupRequest(header, body, raw);
                return;
            }

            TrackSessionSetupResponse(header, body, raw);
        }

        private void TrackSessionSetupRequest(ComplianceHeader header, byte[] body, byte[] raw)
        {
            if (body.Length < 24)
            {
                return;
            }

            byte flags = body[2];

            if ((flags & 0x01) != 0)
            {
                // Channel binding ([MS-SMB2] 3.2.4.1.7) is outside what the client under test does.
                return;
            }

            if (Dialect == SmbDialect.Smb311 && _ConnectionPreauth != null)
            {
                PreauthIntegrityHashAccumulator accumulator;

                if (header.SessionId != 0 && _SessionPreauth.TryGetValue(header.SessionId, out PreauthIntegrityHashAccumulator? existing))
                {
                    accumulator = existing;
                }
                else
                {
                    accumulator = _ConnectionPreauth.Clone();

                    if (header.SessionId != 0)
                    {
                        _SessionPreauth[header.SessionId] = accumulator;
                    }
                }

                accumulator.Append(raw);

                if (header.SessionId == 0)
                {
                    _PendingPreauthByMessageId[header.MessageId] = accumulator;
                }
            }

            byte[]? token = ExtractNtlmToken(body, 12, 14);

            if (header.SessionId != 0)
            {
                _SessionSetupSecurityModes[header.SessionId] = body[3];
            }

            if (token != null && token.Length >= 12 && token[8] == 3 && header.SessionId != 0)
            {
                _Authenticates[header.SessionId] = NtlmAuthenticateMessage.ReadFrom(token);
            }
        }

        private void TrackSessionSetupResponse(ComplianceHeader header, byte[] body, byte[] raw)
        {
            if (header.Status == (uint)NtStatus.MoreProcessingRequired)
            {
                if (_PendingPreauthByMessageId.TryGetValue(header.MessageId, out PreauthIntegrityHashAccumulator? pending))
                {
                    _PendingPreauthByMessageId.Remove(header.MessageId);
                    _SessionPreauth[header.SessionId] = pending;
                }

                if (_SessionPreauth.TryGetValue(header.SessionId, out PreauthIntegrityHashAccumulator? accumulator))
                {
                    accumulator.Append(raw);
                }

                byte[]? token = ExtractNtlmToken(body, 4, 6);

                if (token != null && token.Length >= 12 && token[8] == 2)
                {
                    _ServerChallenges[header.SessionId] = NtlmChallengeMessage.ReadFrom(token).ServerChallenge;
                }

                return;
            }

            if (header.Status == (uint)NtStatus.Success && body.Length >= 4 && !_Sessions.ContainsKey(header.SessionId) && _Authenticates.ContainsKey(header.SessionId))
            {
                DeriveSession(header.SessionId, ComplianceReader.U16(body, 2, "SessionFlags"));
            }
        }

        /// <summary>
        /// The NTLM message a SESSION_SETUP request or response carries, unwrapped from SPNEGO; <c>null</c> when there
        /// is none.
        /// </summary>
        internal static byte[]? SessionSetupNtlmToken(ComplianceClientWireMessage message)
        {
            return message.IsRequest ? ExtractNtlmToken(message.Body, 12, 14) : ExtractNtlmToken(message.Body, 4, 6);
        }

        private static byte[]? ExtractNtlmToken(byte[] body, int offsetField, int lengthField)
        {
            ushort bufferOffset = ComplianceReader.U16(body, offsetField, "SecurityBufferOffset");
            ushort bufferLength = ComplianceReader.U16(body, lengthField, "SecurityBufferLength");
            int start = bufferOffset - ComplianceHeader.Size;

            if (bufferLength == 0 || start < 0 || start + bufferLength > body.Length)
            {
                return null;
            }

            byte[] buffer = ComplianceReader.Slice(body, start, bufferLength, "SecurityBuffer");

            if (StartsWithNtlmSignature(buffer))
            {
                return buffer;
            }

            try
            {
                if (buffer[0] == 0x60)
                {
                    return SpnegoTokenCodec.DecodeNegTokenInit(buffer).MechanismToken;
                }

                return SpnegoTokenCodec.DecodeNegTokenResp(buffer).ResponseToken;
            }
            catch (ProtocolEncodingException)
            {
                return null;
            }
        }

        private static bool StartsWithNtlmSignature(byte[] buffer)
        {
            return buffer.Length >= 8 && buffer[0] == (byte)'N' && buffer[1] == (byte)'T' && buffer[2] == (byte)'L' && buffer[3] == (byte)'M' &&
                buffer[4] == (byte)'S' && buffer[5] == (byte)'S' && buffer[6] == (byte)'P' && buffer[7] == 0;
        }

        private static byte[] Rc4(byte[] key, byte[] data)
        {
            byte[] state = new byte[256];

            for (int index = 0; index < 256; index++)
            {
                state[index] = (byte)index;
            }

            int j = 0;

            for (int index = 0; index < 256; index++)
            {
                j = (j + state[index] + key[index % key.Length]) & 0xFF;
                byte swap = state[index];
                state[index] = state[j];
                state[j] = swap;
            }

            byte[] output = new byte[data.Length];
            int x = 0;
            int y = 0;

            for (int index = 0; index < data.Length; index++)
            {
                x = (x + 1) & 0xFF;
                y = (y + state[x]) & 0xFF;
                byte swap = state[x];
                state[x] = state[y];
                state[y] = swap;
                output[index] = (byte)(data[index] ^ state[(state[x] + state[y]) & 0xFF]);
            }

            return output;
        }
    }
}
