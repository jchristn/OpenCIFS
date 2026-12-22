namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Security.Cryptography;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using OpenCIFS.Server.Tests.Shared;

    /// <summary>
    /// Drives NEGOTIATE and a two-leg SPNEGO/NTLM SESSION_SETUP through the server dispatch path, building every
    /// client message itself so the test can hash, sign, and verify the exchange independently of the server.
    /// </summary>
    internal static class SecurityNtlmExchange
    {
        private const ulong NegotiateMessageId = 0;
        private const ulong FirstSessionSetupMessageId = 1;
        private const ulong SecondSessionSetupMessageId = 2;
        private const int NtlmV1ResponseLength = 24;

        private const NtlmNegotiateFlags ClientFlags =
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
        /// Send NEGOTIATE through the dispatch path and require success.
        /// </summary>
        /// <param name="host">Server host.</param>
        /// <param name="request">Negotiate request.</param>
        /// <param name="connectionPreauth">Accumulator the request and response are appended to, or <c>null</c>.</param>
        /// <returns>Negotiate response.</returns>
        internal static Smb2NegotiateResponse Negotiate(OpenCifsServerHost host, Smb2NegotiateRequest request, PreauthIntegrityHashAccumulator? connectionPreauth)
        {
            Smb2Header header = SecurityTestSupport.CreateHeader(Smb2Command.Negotiate, NegotiateMessageId, 0);
            byte[] body = request.ToByteArray();
            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(header, body) }));
            TestAssertions.Equal(NtStatus.Success, response.Entries[0].Header.Status, "Expected NEGOTIATE to succeed.");
            byte[] responseBytes = host.FinalizeResponsePacket(response);
            connectionPreauth?.Append(Concat(header.ToByteArray(), body));
            connectionPreauth?.Append(responseBytes);
            return Smb2NegotiateResponse.ReadFrom(response.Entries[0].Payload);
        }

        /// <summary>
        /// Run both SESSION_SETUP legs.
        /// </summary>
        /// <param name="host">Server host.</param>
        /// <param name="connectionPreauth">Connection preauth hash after NEGOTIATE, or <c>null</c> below SMB 3.1.1.</param>
        /// <param name="userName">User name.</param>
        /// <param name="userDomain">User domain.</param>
        /// <param name="password">Password used for the NTLMv2 proof.</param>
        /// <param name="kind">AUTHENTICATE shape.</param>
        /// <param name="securityMode">SESSION_SETUP SecurityMode.</param>
        /// <returns>Outcome of the final leg, or of the first leg when it did not return MORE_PROCESSING_REQUIRED.</returns>
        internal static SecuritySessionSetupOutcome Authenticate(
            OpenCifsServerHost host,
            PreauthIntegrityHashAccumulator? connectionPreauth,
            string userName,
            string userDomain,
            string password,
            SecurityNtlmResponseKind kind,
            Smb2SecurityMode securityMode)
        {
            NtlmNegotiateMessage negotiateMessage = new NtlmNegotiateMessage
            {
                Flags = ClientFlags,
                DomainName = userDomain,
                Workstation = string.Empty
            };
            byte[] negotiateBytes = negotiateMessage.ToByteArray();
            Smb2SessionSetupRequest first = new Smb2SessionSetupRequest
            {
                SecurityMode = securityMode,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
                {
                    MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                    MechanismToken = negotiateBytes
                })
            };
            Smb2Header firstHeader = SecurityTestSupport.CreateHeader(Smb2Command.SessionSetup, FirstSessionSetupMessageId, 0);
            byte[] firstBody = first.ToByteArray();
            PreauthIntegrityHashAccumulator? sessionPreauth = connectionPreauth?.Clone();
            sessionPreauth?.Append(Concat(firstHeader.ToByteArray(), firstBody));
            Smb2CompoundPacket firstResponse = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(firstHeader, firstBody) }));
            byte[] firstResponseBytes = host.FinalizeResponsePacket(firstResponse);
            Smb2CompoundPacketEntry firstEntry = firstResponse.Entries[0];

            if (firstEntry.Header.Status != NtStatus.MoreProcessingRequired)
            {
                return CreateOutcome(firstEntry, firstResponseBytes, null, null);
            }

            sessionPreauth?.Append(firstResponseBytes);
            Smb2SessionSetupResponse challengeResponse = Smb2SessionSetupResponse.ReadFrom(firstEntry.Payload);
            byte[] challengeBytes = SpnegoTokenCodec.DecodeNegTokenResp(challengeResponse.SecurityBuffer).ResponseToken!;
            NtlmChallengeMessage challenge = NtlmChallengeMessage.ReadFrom(challengeBytes);
            NtlmAuthenticateMessage authenticate = new NtlmAuthenticateMessage
            {
                Flags = challenge.Flags & ClientFlags,
                DomainName = kind == SecurityNtlmResponseKind.Anonymous ? string.Empty : userDomain,
                UserName = kind == SecurityNtlmResponseKind.Anonymous ? string.Empty : userName,
                Workstation = string.Empty
            };
            byte[]? exportedSessionKey = null;

            switch (kind)
            {
                case SecurityNtlmResponseKind.NtlmV2:
                    NtlmV2ClientChallenge clientChallenge = new NtlmV2ClientChallenge
                    {
                        Timestamp = ServerTestSupport.TryGetChallengeTimestamp(challenge.TargetInfo, out ulong timestamp) ? timestamp : (ulong)DateTime.UtcNow.ToFileTimeUtc(),
                        ClientChallenge = RandomBytes(8),
                        AvPairs = ServerTestSupport.CloneAvPairs(challenge.TargetInfo),
                        TrailingBytes = new byte[4]
                    };
                    NtlmV2ChallengeResponseSet responseSet = NtlmV2Authentication.CreateChallengeResponseSet(password, userName, userDomain, challenge.ServerChallenge, clientChallenge);
                    authenticate.NtChallengeResponse = responseSet.NtChallengeResponse.ToByteArray();
                    authenticate.LmChallengeResponse = responseSet.LmChallengeResponse;
                    authenticate.IncludeMessageIntegrityCodeField = true;
                    exportedSessionKey = responseSet.SessionBaseKey;
                    byte[] withZeroMic = authenticate.ToByteArray(zeroMessageIntegrityCode: true);
                    authenticate.MessageIntegrityCode = NtlmMessageIntegrityCode.Compute(exportedSessionKey, negotiateBytes, challengeBytes, withZeroMic);
                    break;
                case SecurityNtlmResponseKind.NtlmV1:
                    authenticate.NtChallengeResponse = RandomBytes(NtlmV1ResponseLength);
                    authenticate.LmChallengeResponse = RandomBytes(NtlmV1ResponseLength);
                    break;
                case SecurityNtlmResponseKind.LmOnly:
                    authenticate.NtChallengeResponse = Array.Empty<byte>();
                    authenticate.LmChallengeResponse = RandomBytes(NtlmV1ResponseLength);
                    break;
                default:
                    authenticate.NtChallengeResponse = Array.Empty<byte>();
                    authenticate.LmChallengeResponse = new byte[1];
                    break;
            }

            Smb2SessionSetupRequest second = new Smb2SessionSetupRequest
            {
                SecurityMode = securityMode,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    ResponseToken = authenticate.ToByteArray()
                })
            };
            Smb2Header secondHeader = SecurityTestSupport.CreateHeader(Smb2Command.SessionSetup, SecondSessionSetupMessageId, firstEntry.Header.SessionId);
            byte[] secondBody = second.ToByteArray();
            sessionPreauth?.Append(Concat(secondHeader.ToByteArray(), secondBody));
            Smb2CompoundPacket secondResponse = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(secondHeader, secondBody) }));
            byte[] secondResponseBytes = host.FinalizeResponsePacket(secondResponse);
            SecuritySessionSetupOutcome outcome = CreateOutcome(secondResponse.Entries[0], secondResponseBytes, sessionPreauth?.CurrentHash, exportedSessionKey);
            outcome.SessionId = firstEntry.Header.SessionId;
            return outcome;
        }

        /// <summary>
        /// Concatenate two byte arrays.
        /// </summary>
        /// <param name="first">First array.</param>
        /// <param name="second">Second array.</param>
        /// <returns>Concatenation.</returns>
        internal static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }

        private static SecuritySessionSetupOutcome CreateOutcome(Smb2CompoundPacketEntry entry, byte[] responseBytes, byte[]? preauthHash, byte[]? exportedSessionKey)
        {
            return new SecuritySessionSetupOutcome
            {
                Status = entry.Header.Status,
                SessionId = entry.Header.SessionId,
                ResponseHeader = entry.Header,
                Response = entry.Header.Status == NtStatus.Success ? Smb2SessionSetupResponse.ReadFrom(entry.Payload) : null,
                FinalResponseBytes = responseBytes,
                ExpectedPreauthHash = preauthHash == null ? null : (byte[])preauthHash.Clone(),
                ExportedSessionKey = exportedSessionKey
            };
        }

        private static byte[] RandomBytes(int length)
        {
            byte[] value = new byte[length];
            RandomNumberGenerator.Fill(value);
            return value;
        }
    }
}
