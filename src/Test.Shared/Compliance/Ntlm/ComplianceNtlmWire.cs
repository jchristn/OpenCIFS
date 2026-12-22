namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// SESSION_SETUP legs carrying hand-built NTLM and SPNEGO tokens ([MS-SMB2] 3.2.4.2.3, 3.3.5.5), with the 3.1.1
    /// preauthentication hash kept so the session's signing key can be derived ([MS-SMB2] 3.2.5.3.1).
    /// </summary>
    internal static class ComplianceNtlmWire
    {
        internal const ushort SessionFlagIsGuest = 0x0001;
        internal const ushort SessionFlagIsNull = 0x0002;

        internal static async Task<ComplianceConnection> ConnectAsync(ComplianceServer server, CancellationToken cancellationToken)
        {
            ComplianceConnection connection = await server.ConnectAsync(cancellationToken).ConfigureAwait(false);
            ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, cancellationToken).ConfigureAwait(false);

            if (negotiate.Status != NtStatus.Success)
            {
                throw new ComplianceWireException("NEGOTIATE failed with " + negotiate.Status + ".");
            }

            return connection;
        }

        /// <summary>
        /// Send one SESSION_SETUP request carrying <paramref name="securityBuffer" /> and receive its reply.
        /// </summary>
        internal static async Task<ComplianceMessage> SendLegAsync(ComplianceConnection connection, PreauthIntegrityHashAccumulator? preauth, ulong sessionId, byte[] securityBuffer, CancellationToken cancellationToken)
        {
            byte[] body = ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, securityBuffer);
            ComplianceRequest request = new ComplianceRequest(Smb2Command.SessionSetup, body)
            {
                SessionId = sessionId,
                Sign = false,
                Encrypt = false
            };
            ulong messageId = connection.NextMessageId;
            await connection.SendAsync(request, cancellationToken).ConfigureAwait(false);
            preauth?.Append(connection.LastSentMessages[0]);
            return await connection.ReceiveResponseAsync(messageId, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// First leg: a NEGOTIATE_MESSAGE with <paramref name="flags" />, in a NegTokenInit offering NTLM, or raw.
        /// </summary>
        internal static async Task<ComplianceNtlmHandshake> BeginAsync(ComplianceConnection connection, uint flags, bool raw, CancellationToken cancellationToken)
        {
            ComplianceNtlmHandshake handshake = new ComplianceNtlmHandshake
            {
                Connection = connection,
                Preauth = connection.ConnectionPreauth?.Clone(),
                Raw = raw,
                MechTypes = new byte[][] { ComplianceDer.NtlmOid },
                NegotiateMessage = ComplianceNtlm.Negotiate(flags, string.Empty, string.Empty)
            };
            byte[] token = raw ? handshake.NegotiateMessage : ComplianceDer.NegTokenInit(handshake.MechTypes, handshake.NegotiateMessage, null);
            handshake.First = await SendLegAsync(connection, handshake.Preauth, 0, token, cancellationToken).ConfigureAwait(false);

            if (handshake.First.Status != NtStatus.MoreProcessingRequired)
            {
                return handshake;
            }

            handshake.Preauth?.Append(handshake.First.Raw);
            handshake.SessionId = handshake.First.Header.SessionId;
            byte[] buffer = ComplianceSessionSetupResponse.Parse(handshake.First.Body).SecurityBuffer;

            if (raw)
            {
                handshake.ChallengeMessage = buffer;
            }
            else
            {
                handshake.SpnegoReply = SpnegoTokenCodec.DecodeNegTokenResp(buffer);
                handshake.ChallengeMessage = handshake.SpnegoReply.ResponseToken ?? new byte[0];
            }

            handshake.Challenge = ComplianceNtlmChallenge.Parse(handshake.ChallengeMessage);
            return handshake;
        }

        /// <summary>
        /// The AUTHENTICATE_MESSAGE fields a correct NTLMv2 client sends ([MS-NLMP] 3.1.5.1.2): the negotiated flags,
        /// Z(24) as LmChallengeResponse because the CHALLENGE carried MsvAvTimestamp, and the server's AV pairs with
        /// MsvAvFlags 0x00000002 added when a MIC is sent.
        /// </summary>
        internal static ComplianceNtlmAuthenticate Authenticate(ComplianceNtlmHandshake handshake, uint clientFlags, string userName, string password, string userDomain, bool mic, out ComplianceNtlmResponse response)
        {
            ComplianceNtlmChallenge challenge = handshake.Challenge ?? throw new ComplianceWireException("The first leg returned no CHALLENGE_MESSAGE.");
            List<KeyValuePair<ushort, byte[]>> pairs = new List<KeyValuePair<ushort, byte[]>>();

            for (int index = 0; index < challenge.AvPairs.Count; index++)
            {
                if (challenge.AvPairs[index].Key != ComplianceNtlm.AvEol)
                {
                    pairs.Add(challenge.AvPairs[index]);
                }
            }

            if (mic)
            {
                pairs.Add(new KeyValuePair<ushort, byte[]>(ComplianceNtlm.AvFlags, new byte[] { 0x02, 0x00, 0x00, 0x00 }));
            }

            byte[]? timestamp = challenge.Find(ComplianceNtlm.AvTimestamp);
            ulong time = timestamp != null && timestamp.Length == 8 ? BitConverter.ToUInt64(timestamp, 0) : (ulong)DateTime.UtcNow.ToFileTimeUtc();
            byte[] clientChallenge = RandomNumberGenerator.GetBytes(8);
            response = ComplianceNtlm.NtlmV2(password, userName, userDomain, challenge.ServerChallenge, clientChallenge, time, ComplianceNtlm.AvPairs(pairs));
            return new ComplianceNtlmAuthenticate
            {
                Flags = challenge.Flags & clientFlags,
                LmChallengeResponse = timestamp != null ? new byte[24] : response.LmChallengeResponse,
                NtChallengeResponse = response.NtChallengeResponse,
                DomainName = userDomain,
                UserName = userName,
                Workstation = "COMPLIANCE",
                Version = (challenge.Flags & clientFlags & ComplianceNtlm.FlagVersion) != 0 ? ComplianceNtlm.ClientVersion : new byte[8],
                IncludeMic = mic
            };
        }

        /// <summary>
        /// Second leg. <paramref name="exportedSessionKey" /> keys the MIC, the mechListMIC and the SMB2 session keys.
        /// </summary>
        internal static async Task<ComplianceNtlmResult> FinishAsync(ComplianceNtlmHandshake handshake, ComplianceNtlmAuthenticate fields, byte[] exportedSessionKey, ComplianceNtlmFinish? options, CancellationToken cancellationToken)
        {
            ComplianceNtlmFinish finish = options ?? new ComplianceNtlmFinish();
            byte[] authenticate = ComplianceNtlm.Authenticate(fields);

            if (fields.IncludeMic)
            {
                authenticate = ComplianceNtlm.WithMic(authenticate, exportedSessionKey, handshake.NegotiateMessage, handshake.ChallengeMessage);

                if (finish.CorruptMic)
                {
                    authenticate[72] ^= 0xFF;
                }
            }

            byte[] token = authenticate;

            if (!handshake.Raw)
            {
                byte[]? mechListMic = null;

                if (finish.SendMechListMic)
                {
                    mechListMic = ComplianceNtlm.GetMic(exportedSessionKey, fields.Flags, serverToClient: false, 0, ComplianceDer.MechTypeList(handshake.MechTypes));

                    if (finish.CorruptMechListMic)
                    {
                        mechListMic[4] ^= 0xFF;
                    }
                }

                token = ComplianceDer.NegTokenResp(null, null, authenticate, mechListMic);
            }

            ulong sessionId = finish.SessionId ?? handshake.SessionId;
            ComplianceMessage final = await SendLegAsync(handshake.Connection, handshake.Preauth, sessionId, token, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmResult result = new ComplianceNtlmResult { Final = final };

            if (final.Status != NtStatus.Success)
            {
                return result;
            }

            ComplianceSessionSetupResponse parsed = ComplianceSessionSetupResponse.Parse(final.Body);
            result.SessionFlags = parsed.SessionFlags;
            result.SecurityBuffer = parsed.SecurityBuffer;

            if (!handshake.Raw && parsed.SecurityBuffer.Length != 0)
            {
                result.SpnegoReply = SpnegoTokenCodec.DecodeNegTokenResp(parsed.SecurityBuffer);
            }

            ComplianceSession session = ComplianceSteps.BuildSession(handshake.Connection, sessionId, exportedSessionKey, handshake.Preauth?.CurrentHash, parsed.SessionFlags, (byte)ComplianceSteps.SigningEnabled);
            result.Session = session;

            if (final.Header.IsSigned)
            {
                byte[] expected = ComplianceConnection.ComputeSignature(session, final.Raw, final.Header.MessageId, isServerToClient: true, isCancel: false);
                result.FinalSignatureValid = CryptographicOperations.FixedTimeEquals(expected, final.Header.Signature);
            }

            handshake.Connection.AddSession(session);
            return result;
        }

        /// <summary>
        /// A complete NTLMv2 exchange with MIC and mechListMIC, as a current Windows client performs it.
        /// </summary>
        internal static async Task<ComplianceNtlmResult> AuthenticateAsync(ComplianceConnection connection, string userName, string password, string userDomain, CancellationToken cancellationToken)
        {
            ComplianceNtlmHandshake handshake = await BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first SESSION_SETUP leg");
            ComplianceNtlmAuthenticate fields = Authenticate(handshake, ComplianceNtlm.ClientFlags, userName, password, userDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exportedSessionKey = ExchangeKey(fields, response);
            return await FinishAsync(handshake, fields, exportedSessionKey, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// With NTLMSSP_NEGOTIATE_KEY_EXCH negotiated the client picks a random ExportedSessionKey and sends it RC4-encrypted
        /// under the KeyExchangeKey, which for NTLMv2 is the SessionBaseKey ([MS-NLMP] 3.1.5.1.2, 3.4.5.1).
        /// </summary>
        internal static byte[] ExchangeKey(ComplianceNtlmAuthenticate fields, ComplianceNtlmResponse response)
        {
            if ((fields.Flags & ComplianceNtlm.FlagKeyExchange) == 0)
            {
                return response.SessionBaseKey;
            }

            byte[] exportedSessionKey = RandomNumberGenerator.GetBytes(16);
            fields.EncryptedRandomSessionKey = Rc4.Transform(response.SessionBaseKey, exportedSessionKey);
            return exportedSessionKey;
        }

        internal static void Expect(NtStatus expected, NtStatus actual, string what)
        {
            if (expected != actual)
            {
                throw new ComplianceWireException(what + ": expected " + expected + " but the server returned " + actual + ".");
            }
        }

        internal static string Utf16(byte[]? value)
        {
            return value == null ? string.Empty : Encoding.Unicode.GetString(value);
        }
    }
}
