namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server.Tests.Shared;

    /// <summary>
    /// The setup exchanges every case needs (NEGOTIATE, NTLMv2 SESSION_SETUP, TREE_CONNECT, CREATE), built from
    /// <see cref="ComplianceRequests" /> and sent through a <see cref="ComplianceConnection" />.
    /// </summary>
    internal static class ComplianceSteps
    {
        internal const ushort SigningEnabled = 0x0001;
        internal const ushort SigningRequired = 0x0002;
        internal const uint CapDfs = 0x00000001U;
        internal const uint CapLeasing = 0x00000002U;
        internal const uint CapLargeMtu = 0x00000004U;
        internal const uint CapMultiChannel = 0x00000008U;
        internal const uint CapPersistentHandles = 0x00000010U;
        internal const uint CapDirectoryLeasing = 0x00000020U;
        internal const uint CapEncryption = 0x00000040U;
        internal const uint CapNotifications = 0x00000080U;

        private const NtlmNegotiateFlags ClientNtlmFlags =
            NtlmNegotiateFlags.Unicode |
            NtlmNegotiateFlags.RequestTarget |
            NtlmNegotiateFlags.Sign |
            NtlmNegotiateFlags.Seal |
            NtlmNegotiateFlags.AlwaysSign |
            NtlmNegotiateFlags.Ntlm |
            NtlmNegotiateFlags.ExtendedSessionSecurity |
            NtlmNegotiateFlags.Key128 |
            NtlmNegotiateFlags.Key56;

        /// <summary>
        /// The capabilities a client of <paramref name="dialect" /> offers ([MS-SMB2] 3.2.4.2.2.2).
        /// </summary>
        internal static uint DefaultCapabilities(SmbDialect dialect)
        {
            uint capabilities = 0;

            if (dialect >= SmbDialect.Smb21)
            {
                capabilities |= CapLeasing | CapLargeMtu;
            }

            if (dialect >= SmbDialect.Smb30)
            {
                capabilities |= CapEncryption | CapMultiChannel | CapPersistentHandles | CapDirectoryLeasing;
            }

            return capabilities;
        }

        /// <summary>
        /// The negotiate contexts a 3.1.1 client sends: SHA-512 preauth, every cipher, every signing algorithm.
        /// </summary>
        internal static List<ComplianceNegotiateContext> DefaultContexts()
        {
            return new List<ComplianceNegotiateContext>
            {
                ComplianceRequests.PreauthContext(null, 0x0001),
                ComplianceRequests.EncryptionContext(0x0002, 0x0001, 0x0004, 0x0003),
                ComplianceRequests.SigningContext(0x0002, 0x0001, 0x0000)
            };
        }

        /// <summary>
        /// NEGOTIATE offering only <paramref name="dialect" />, as a client pinned to that dialect does.
        /// </summary>
        internal static Task<ComplianceMessage> NegotiateAsync(ComplianceConnection connection, SmbDialect dialect, CancellationToken cancellationToken)
        {
            return NegotiateAsync(
                connection,
                new ushort[] { ComplianceDialects.Revision(dialect) },
                SigningEnabled,
                DefaultCapabilities(dialect),
                Guid.NewGuid(),
                dialect == SmbDialect.Smb311 ? DefaultContexts() : null,
                cancellationToken);
        }

        internal static async Task<ComplianceMessage> NegotiateAsync(
            ComplianceConnection connection,
            IReadOnlyList<ushort> dialects,
            ushort securityMode,
            uint capabilities,
            Guid clientGuid,
            IReadOnlyList<ComplianceNegotiateContext>? contexts,
            CancellationToken cancellationToken)
        {
            byte[] body = ComplianceRequests.Negotiate(dialects, securityMode, capabilities, clientGuid, contexts);
            ComplianceRequest request = new ComplianceRequest(Smb2Command.Negotiate, body)
            {
                CreditCharge = 0,
                CreditRequest = 1,
                SessionId = 0,
                Sign = false,
                Encrypt = false
            };
            ulong messageId = await connection.SendAsync(request, cancellationToken).ConfigureAwait(false);
            byte[] requestMessage = connection.LastSentMessages[0];
            ComplianceMessage response = await connection.ReceiveResponseAsync(messageId, cancellationToken).ConfigureAwait(false);
            connection.ApplyNegotiate(requestMessage, response, dialects, securityMode, capabilities, clientGuid);
            return response;
        }

        /// <summary>
        /// Two-leg SPNEGO/NTLMv2 SESSION_SETUP ([MS-SMB2] 3.2.5.3, [MS-NLMP] 3.1.5). On success the session's keys
        /// are derived as [MS-SMB2] 3.2.5.3.1 specifies and the session becomes the connection's current session.
        /// </summary>
        internal static async Task<ComplianceSessionSetupOutcome> SessionSetupAsync(
            ComplianceConnection connection,
            CancellationToken cancellationToken,
            string userName = ComplianceServer.UserName,
            string password = ComplianceServer.Password,
            string userDomain = ComplianceServer.UserDomain,
            byte securityMode = (byte)SigningEnabled,
            byte flags = 0,
            ulong previousSessionId = 0,
            ulong bindSessionId = 0)
        {
            NtlmNegotiateMessage negotiateMessage = new NtlmNegotiateMessage
            {
                Flags = ClientNtlmFlags,
                DomainName = userDomain,
                Workstation = string.Empty
            };
            byte[] negotiateBytes = negotiateMessage.ToByteArray();
            byte[] firstBody = ComplianceRequests.SessionSetup(flags, securityMode, 0, previousSessionId, SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                MechanismToken = negotiateBytes
            }));
            PreauthIntegrityHashAccumulator? preauth = connection.ConnectionPreauth?.Clone();
            ComplianceRequest first = new ComplianceRequest(Smb2Command.SessionSetup, firstBody)
            {
                SessionId = bindSessionId,
                Sign = false,
                Encrypt = false
            };
            ulong firstId = connection.NextMessageId;
            await connection.SendAsync(first, cancellationToken).ConfigureAwait(false);
            preauth?.Append(connection.LastSentMessages[0]);
            ComplianceMessage firstResponse = await connection.ReceiveResponseAsync(firstId, cancellationToken).ConfigureAwait(false);
            ComplianceSessionSetupOutcome outcome = new ComplianceSessionSetupOutcome { First = firstResponse, Final = firstResponse };

            if (firstResponse.Status != NtStatus.MoreProcessingRequired)
            {
                return outcome;
            }

            preauth?.Append(firstResponse.Raw);
            ulong sessionId = firstResponse.Header.SessionId;
            byte[] challengeBuffer = ComplianceSessionSetupResponse.Parse(firstResponse.Body).SecurityBuffer;
            byte[] challengeBytes = SpnegoTokenCodec.DecodeNegTokenResp(challengeBuffer).ResponseToken!;
            NtlmChallengeMessage challenge = NtlmChallengeMessage.ReadFrom(challengeBytes);
            NtlmV2ClientChallenge clientChallenge = new NtlmV2ClientChallenge
            {
                Timestamp = ServerTestSupport.TryGetChallengeTimestamp(challenge.TargetInfo, out ulong timestamp) ? timestamp : (ulong)DateTime.UtcNow.ToFileTimeUtc(),
                ClientChallenge = RandomBytes(8),
                AvPairs = ServerTestSupport.CloneAvPairs(challenge.TargetInfo),
                TrailingBytes = new byte[4]
            };
            NtlmV2ChallengeResponseSet responseSet = NtlmV2Authentication.CreateChallengeResponseSet(password, userName, userDomain, challenge.ServerChallenge, clientChallenge);
            NtlmAuthenticateMessage authenticate = new NtlmAuthenticateMessage
            {
                Flags = challenge.Flags & ClientNtlmFlags,
                DomainName = userDomain,
                UserName = userName,
                Workstation = string.Empty,
                NtChallengeResponse = responseSet.NtChallengeResponse.ToByteArray(),
                LmChallengeResponse = responseSet.LmChallengeResponse,
                IncludeMessageIntegrityCodeField = true
            };
            byte[] exportedSessionKey = responseSet.SessionBaseKey;
            authenticate.MessageIntegrityCode = NtlmMessageIntegrityCode.Compute(exportedSessionKey, negotiateBytes, challengeBytes, authenticate.ToByteArray(zeroMessageIntegrityCode: true));
            byte[] secondBody = ComplianceRequests.SessionSetup(flags, securityMode, 0, previousSessionId, SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
            {
                ResponseToken = authenticate.ToByteArray()
            }));
            ComplianceRequest second = new ComplianceRequest(Smb2Command.SessionSetup, secondBody)
            {
                SessionId = sessionId,
                Sign = false,
                Encrypt = false
            };
            ulong secondId = connection.NextMessageId;
            await connection.SendAsync(second, cancellationToken).ConfigureAwait(false);
            preauth?.Append(connection.LastSentMessages[0]);
            ComplianceMessage finalResponse = await connection.ReceiveResponseAsync(secondId, cancellationToken).ConfigureAwait(false);
            outcome.Final = finalResponse;

            if (finalResponse.Status != NtStatus.Success)
            {
                return outcome;
            }

            ComplianceSessionSetupResponse parsed = ComplianceSessionSetupResponse.Parse(finalResponse.Body);
            ComplianceSession session = BuildSession(connection, sessionId, exportedSessionKey, preauth?.CurrentHash, parsed.SessionFlags, securityMode);
            outcome.Session = session;

            if (finalResponse.Header.IsSigned)
            {
                byte[] expected = ComplianceConnection.ComputeSignature(session, finalResponse.Raw, finalResponse.Header.MessageId, isServerToClient: true, isCancel: false);
                outcome.FinalSignatureValid = CryptographicOperations.FixedTimeEquals(expected, finalResponse.Header.Signature);
            }

            connection.AddSession(session);
            return outcome;
        }

        /// <summary>
        /// The first-leg SPNEGO NegTokenInit carrying an NTLM NEGOTIATE_MESSAGE, for cases that send SESSION_SETUP by hand.
        /// </summary>
        internal static byte[] FirstLegToken(string userDomain = ComplianceServer.UserDomain)
        {
            NtlmNegotiateMessage negotiateMessage = new NtlmNegotiateMessage
            {
                Flags = ClientNtlmFlags,
                DomainName = userDomain,
                Workstation = string.Empty
            };
            return SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                MechanismToken = negotiateMessage.ToByteArray()
            });
        }

        internal static ComplianceSession BuildSession(ComplianceConnection connection, ulong sessionId, byte[] exportedSessionKey, byte[]? preauthHash, ushort sessionFlags, byte securityMode)
        {
            byte[] sessionKey = new byte[16];
            Buffer.BlockCopy(exportedSessionKey, 0, sessionKey, 0, Math.Min(16, exportedSessionKey.Length));
            bool anonymousOrGuest = (sessionFlags & 0x0003) != 0;
            ComplianceSession session = new ComplianceSession
            {
                SessionId = sessionId,
                SessionKey = sessionKey,
                SessionFlags = sessionFlags,
                PreauthHash = preauthHash,
                EncryptData = (sessionFlags & 0x0004) != 0,
                SigningRequired = !anonymousOrGuest && (connection.ServerRequiresSigning || (securityMode & SigningRequired) != 0)
            };
            SmbDialect dialect = connection.Dialect ?? SmbDialect.Smb2002;

            if (dialect < SmbDialect.Smb30)
            {
                session.SigningKey = sessionKey;
                session.SigningAlgorithm = SigningAlgorithmId.HmacSha256;
                return session;
            }

            SmbCipherAlgorithmId cipher = connection.NegotiatedCipher ?? SmbCipherAlgorithmId.Aes128Ccm;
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
            session.SigningAlgorithm = dialect == SmbDialect.Smb311 ? (connection.NegotiatedSigningAlgorithm ?? SigningAlgorithmId.AesCmac) : SigningAlgorithmId.AesCmac;
            session.Cipher = cipher;

            if (connection.NegotiatedCipher.HasValue)
            {
                session.ClientToServerKey = keys.DecryptionKey;
                session.ServerToClientKey = keys.EncryptionKey;
            }

            return session;
        }

        internal static async Task<ComplianceMessage> TreeConnectAsync(ComplianceConnection connection, string shareName, CancellationToken cancellationToken)
        {
            byte[] body = ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + shareName);
            ComplianceMessage response = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.TreeConnect, body), cancellationToken).ConfigureAwait(false);

            if (response.Status == NtStatus.Success && connection.CurrentSession != null)
            {
                uint shareFlags = ComplianceReader.U32(response.Body, 4, "ShareFlags");

                if ((shareFlags & 0x00008000U) != 0)
                {
                    connection.CurrentSession.EncryptedTrees.Add(response.Header.TreeId);
                }
            }

            return response;
        }

        internal static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }

        private static byte[] RandomBytes(int length)
        {
            byte[] value = new byte[length];
            RandomNumberGenerator.Fill(value);
            return value;
        }
    }
}
