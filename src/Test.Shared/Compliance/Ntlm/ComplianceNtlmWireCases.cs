namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;

    /// <summary>
    /// The server's NTLM and SPNEGO behavior on the wire, with every token built by hand. Each case negotiates
    /// SMB 3.1.1 so the final SESSION_SETUP response is signed ([MS-SMB2] 3.3.5.5.3).
    /// </summary>
    internal static class ComplianceNtlmWireCases
    {
        internal static void Add(List<ComplianceNtlmItem> items)
        {
            items.Add(new ComplianceNtlmItem("NTLM.SERVER_CHALLENGE", "ServerChallengeFlags", "Server CHALLENGE_MESSAGE flags, TargetName and fresh ServerChallenge", "[MS-NLMP] 2.2.1.2, 3.2.5.1.1", ServerChallengeFlags));
            items.Add(new ComplianceNtlmItem("NTLM.SERVER_TARGET_INFO", "ServerTargetInfo", "Server TargetInfo carries MsvAvNbComputerName, MsvAvNbDomainName and MsvAvTimestamp", "[MS-NLMP] 2.2.2.1, 3.2.5.1.1", ServerTargetInfo));
            items.Add(new ComplianceNtlmItem("NTLM.SERVER_VERSION", "ServerVersion", "Server sets the CHALLENGE Version when NTLMSSP_NEGOTIATE_VERSION is set", "[MS-NLMP] 2.2.1.2, 2.2.2.10, 3.2.5.1.1", ServerVersion, "SERVER-BUG: CHALLENGE echoes NTLMSSP_NEGOTIATE_VERSION but its Version field is all zero"));
            items.Add(new ComplianceNtlmItem("NTLM.NTLMV2_SUCCESS", "NtlmV2Success", "NTLMv2 with MIC succeeds, signed final response, signed TREE_CONNECT", "[MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3", NtlmV2Success));
            items.Add(new ComplianceNtlmItem("NTLM.KEY_EXCH", "WireKeyExchange", "KEY_EXCH: the server signs with the client's ExportedSessionKey; without KEY_EXCH with the SessionBaseKey", "[MS-NLMP] 3.1.5.1.2, 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3", KeyExchange));
            items.Add(new ComplianceNtlmItem("NTLM.WRONG_PASSWORD", "WrongPassword", "Wrong password fails with STATUS_LOGON_FAILURE and removes the session", "[MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5, 3.3.5.5.3", WrongPassword));
            items.Add(new ComplianceNtlmItem("NTLM.UNKNOWN_USER", "UnknownUser", "Unknown user fails with STATUS_LOGON_FAILURE", "[MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3", UnknownUser));
            items.Add(new ComplianceNtlmItem("NTLM.NTLMV1_REFUSED", "NtlmV1Refused", "Correct NTLMv1 and NTLMv1 extended-session-security responses are refused (server policy)", "[MS-NLMP] 3.2.5.1.2, 3.3.1", NtlmV1Refused));
            items.Add(new ComplianceNtlmItem("NTLM.LM_REFUSED", "LmRefused", "A correct LMv1-only response is refused (server policy)", "[MS-NLMP] 3.2.5.1.2, 3.3.1", LmRefused));
            items.Add(new ComplianceNtlmItem("NTLM.ANONYMOUS", "Anonymous", "Anonymous AUTHENTICATE: SMB2_SESSION_FLAG_IS_NULL when allowed, STATUS_LOGON_FAILURE by default", "[MS-NLMP] 3.2.5.1.2, [MS-SMB2] 2.2.6, 3.3.5.5.3", Anonymous));
            items.Add(new ComplianceNtlmItem("NTLM.GUEST", "Guest", "Guest when enabled: SMB2_SESSION_FLAG_IS_GUEST", "[MS-SMB2] 2.2.6, 3.3.5.5.3", Guest));
            items.Add(new ComplianceNtlmItem("NTLM.BAD_MIC", "BadMic", "AUTHENTICATE with MsvAvFlags MIC bit and a wrong MIC fails", "[MS-NLMP] 3.2.5.1.2", BadMic));
            items.Add(new ComplianceNtlmItem("NTLM.SESSION_ID_MISMATCH", "SessionIdMismatch", "Second leg with an unknown SessionId fails with STATUS_USER_SESSION_DELETED", "[MS-SMB2] 3.3.5.5", SessionIdMismatch));
            items.Add(new ComplianceNtlmItem("NTLM.RAW_NTLMSSP", "RawNtlmssp", "Raw NTLMSSP without SPNEGO is answered in kind and succeeds", "[MS-SMB2] 3.3.5.5.3 and its product note", RawNtlmssp));
            items.Add(new ComplianceNtlmItem("SPNEGO.SERVER_REPLY", "SpnegoServerReply", "Server NegTokenResp: accept-incomplete with supportedMech NTLM, then accept-completed", "[RFC4178] 4.2.2, [MS-SPNG] 3.2.5", SpnegoServerReply));
            items.Add(new ComplianceNtlmItem("SPNEGO.MECH_LIST_MIC", "SpnegoMechListMic", "Server mechListMIC is the NTLM GSS_GetMIC over mechTypes", "[RFC4178] 5, [MS-SPNG] 3.1.5.1, 3.2.5.1, [MS-NLMP] 3.4.4.2", SpnegoMechListMic));
            items.Add(new ComplianceNtlmItem("SPNEGO.BAD_MECH_LIST_MIC", "SpnegoBadMechListMic", "A wrong client mechListMIC terminates the negotiation", "[RFC4178] 5", SpnegoBadMechListMic, "SERVER-BUG: the client's mechListMIC is never verified, so a wrong one is accepted"));
            items.Add(new ComplianceNtlmItem("SPNEGO.NO_COMMON_MECH", "SpnegoNoCommonMech", "NegTokenInit without NTLM fails the session setup", "[RFC4178] 3.2, [MS-SMB2] 3.3.5.5.3", SpnegoNoCommonMech));
            items.Add(new ComplianceNtlmItem("SPNEGO.NTLM_NOT_FIRST", "SpnegoNtlmNotFirst", "NTLM offered after Kerberos without an optimistic token: server selects NTLM and the exchange completes", "[RFC4178] 3.2, 4.2.2, 5", SpnegoNtlmNotFirst, "SERVER-BUG: NegTokenInit without an NTLM mechToken fails with STATUS_INVALID_PARAMETER instead of selecting NTLM"));
        }

        private static Task<ComplianceServer> StartAsync(Action<OpenCifsServerOptions>? configure, CancellationToken cancellationToken)
        {
            return ComplianceServer.StartAsync(configure, cancellationToken);
        }

        private static async Task ServerChallengeFlags(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first SESSION_SETUP leg");
            TestAssertions.True(handshake.SessionId != 0 && handshake.SessionId != ulong.MaxValue, "[MS-SMB2] 3.3.5.5.1: the first reply carries a new SessionId (not 0 or -1).");
            ComplianceNtlmChallenge challenge = handshake.Challenge!;
            uint flags = challenge.Flags;
            TestAssertions.True((flags & ComplianceNtlm.FlagUnicode) != 0 && (flags & ComplianceNtlm.FlagOem) == 0, "UNICODE requested: the CHALLENGE sets NTLMSSP_NEGOTIATE_UNICODE and not NTLMSSP_NEGOTIATE_OEM. Flags 0x" + flags.ToString("X8") + ".");
            TestAssertions.True((flags & ComplianceNtlm.FlagExtendedSessionSecurity) != 0 && (flags & ComplianceNtlm.FlagLmKey) == 0, "EXTENDED_SESSIONSECURITY requested: it is set and NTLMSSP_NEGOTIATE_LM_KEY is not. Flags 0x" + flags.ToString("X8") + ".");
            uint required = ComplianceNtlm.FlagRequestTarget | ComplianceNtlm.FlagNtlm | ComplianceNtlm.FlagAlwaysSign | ComplianceNtlm.FlagTargetInfo;
            TestAssertions.Equal(required, flags & required, "REQUEST_TARGET, NTLM, ALWAYS_SIGN and TARGET_INFO are set.");
            bool typeServer = (flags & ComplianceNtlm.FlagTargetTypeServer) != 0;
            bool typeDomain = (flags & ComplianceNtlm.FlagTargetTypeDomain) != 0;
            TestAssertions.True(typeServer != typeDomain, "Exactly one of NTLMSSP_TARGET_TYPE_SERVER and NTLMSSP_TARGET_TYPE_DOMAIN is set. Flags 0x" + flags.ToString("X8") + ".");
            TestAssertions.True(challenge.TargetName.Length != 0, "REQUEST_TARGET: TargetName is not empty.");
            TestAssertions.True(challenge.TargetInfo.Length != 0 && challenge.TargetInfoOffset >= 48, "TargetInfo is present and its offset lies past the fixed fields.");
            TestAssertions.False(challenge.ServerChallenge.AsSpan().SequenceEqual(new byte[8]), "ServerChallenge is a nonce, not zero.");

            await using ComplianceConnection other = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake second = await ComplianceNtlmWire.BeginAsync(other, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            TestAssertions.False(second.Challenge!.ServerChallenge.AsSpan().SequenceEqual(challenge.ServerChallenge), "Each CHALLENGE carries a fresh ServerChallenge.");

            // A client that asks for OEM only gets OEM.
            await using ComplianceConnection oem = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake oemHandshake = await ComplianceNtlmWire.BeginAsync(oem, (ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagUnicode) | ComplianceNtlm.FlagOem, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, oemHandshake.First.Status, "first leg asking for OEM");
            uint oemFlags = oemHandshake.Challenge!.Flags;
            TestAssertions.True((oemFlags & ComplianceNtlm.FlagOem) != 0 && (oemFlags & ComplianceNtlm.FlagUnicode) == 0, "OEM only requested: the CHALLENGE sets NTLMSSP_NEGOTIATE_OEM and not UNICODE. Flags 0x" + oemFlags.ToString("X8") + ".");
        }

        private static async Task ServerTargetInfo(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first SESSION_SETUP leg");
            ComplianceNtlmChallenge challenge = handshake.Challenge!;
            byte[]? computer = challenge.Find(ComplianceNtlm.AvNbComputerName);
            byte[]? domain = challenge.Find(ComplianceNtlm.AvNbDomainName);
            byte[]? timestamp = challenge.Find(ComplianceNtlm.AvTimestamp);
            TestAssertions.True(computer != null && computer.Length != 0 && computer.Length % 2 == 0, "MsvAvNbComputerName is present and holds a Unicode name.");
            TestAssertions.True(domain != null && domain.Length != 0 && domain.Length % 2 == 0, "MsvAvNbDomainName is present and holds a Unicode name.");
            TestAssertions.True(timestamp != null && timestamp.Length == 8, "MsvAvTimestamp is present with an 8-byte FILETIME.");
            DateTime time = DateTime.FromFileTimeUtc((long)BitConverter.ToUInt64(timestamp!, 0));
            TestAssertions.True(Math.Abs((time - DateTime.UtcNow).TotalHours) < 24, "MsvAvTimestamp is the server's current time; got " + time.ToString("o") + ".");
            byte[]? dns = challenge.Find(ComplianceNtlm.AvDnsComputerName);
            TestAssertions.True(dns == null || (dns.Length != 0 && dns.Length % 2 == 0), "MsvAvDnsComputerName, when sent, holds a Unicode name.");
            KeyValuePair<ushort, byte[]> last = challenge.AvPairs[challenge.AvPairs.Count - 1];
            TestAssertions.True(last.Key == ComplianceNtlm.AvEol && last.Value.Length == 0, "The list ends with MsvAvEOL with AvLen 0.");

            if ((challenge.Flags & ComplianceNtlm.FlagTargetTypeServer) != 0)
            {
                TestAssertions.Equal(ComplianceNtlmWire.Utf16(computer), challenge.TargetName, "NTLMSSP_TARGET_TYPE_SERVER: TargetName is the NetBIOS machine name.");
            }
            else
            {
                TestAssertions.Equal(ComplianceNtlmWire.Utf16(domain), challenge.TargetName, "NTLMSSP_TARGET_TYPE_DOMAIN: TargetName is the NetBIOS domain name.");
            }
        }

        private static async Task ServerVersion(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first SESSION_SETUP leg");
            ComplianceNtlmChallenge challenge = handshake.Challenge!;

            if ((challenge.Flags & ComplianceNtlm.FlagVersion) == 0)
            {
                return;
            }

            TestAssertions.True(challenge.Version[0] != 0 && challenge.Version[7] == 0x0F, "NTLMSSP_NEGOTIATE_VERSION is set in the CHALLENGE, so Version holds the product version and NTLMRevisionCurrent 0x0F; got " + ComplianceEncodingAssert.Hex(challenge.Version) + ".");
        }

        private static async Task NtlmV2Success(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmResult result = await ComplianceNtlmWire.AuthenticateAsync(connection, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "NTLMv2 SESSION_SETUP");
            TestAssertions.Equal((ushort)0, (ushort)(result.SessionFlags & 0x0003), "An authenticated user is neither guest nor null.");
            TestAssertions.True(result.FinalSignatureValid == true, "[MS-SMB2] 3.3.5.5.3: the final 3.1.1 SESSION_SETUP response is signed with the session's signing key.");
            await CheckSignedTreeConnectAsync(connection, cancellationToken).ConfigureAwait(false);
        }

        private static async Task CheckSignedTreeConnectAsync(ComplianceConnection connection, CancellationToken cancellationToken)
        {
            ComplianceRequest tree = new ComplianceRequest(Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName)) { Sign = true };
            ComplianceMessage reply = await connection.ExchangeAsync(tree, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, reply.Status, "signed TREE_CONNECT");
            TestAssertions.True(reply.SignatureValid == true, "The TREE_CONNECT reply to a signed request is signed with the session's key.");
        }

        private static async Task KeyExchange(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);

            await using (ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false))
            {
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                TestAssertions.True((handshake.Challenge!.Flags & ComplianceNtlm.FlagKeyExchange) != 0, "KEY_EXCH requested with SIGN: the CHALLENGE keeps NTLMSSP_NEGOTIATE_KEY_EXCH.");
                ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
                byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
                TestAssertions.False(exported.AsSpan().SequenceEqual(response.SessionBaseKey), "The random ExportedSessionKey differs from the SessionBaseKey.");
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "KEY_EXCH SESSION_SETUP");
                TestAssertions.True(result.FinalSignatureValid == true, "The final response verifies with keys derived from the client's ExportedSessionKey.");
                ComplianceSession wrong = ComplianceSteps.BuildSession(connection, handshake.SessionId, response.SessionBaseKey, handshake.Preauth?.CurrentHash, result.SessionFlags, (byte)ComplianceSteps.SigningEnabled);
                byte[] wrongSignature = ComplianceConnection.ComputeSignature(wrong, result.Final.Raw, result.Final.Header.MessageId, isServerToClient: true, isCancel: false);
                TestAssertions.False(CryptographicOperations.FixedTimeEquals(wrongSignature, result.Final.Header.Signature), "The server did not sign with the SessionBaseKey, which KEY_EXCH replaces.");
                await CheckSignedTreeConnectAsync(connection, cancellationToken).ConfigureAwait(false);
            }

            await using (ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false))
            {
                uint flags = ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagKeyExchange;
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, flags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg without KEY_EXCH");
                TestAssertions.True((handshake.Challenge!.Flags & ComplianceNtlm.FlagKeyExchange) == 0, "KEY_EXCH not requested: the CHALLENGE does not set it.");
                ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, flags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
                byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "SESSION_SETUP without KEY_EXCH");
                TestAssertions.True(result.FinalSignatureValid == true, "Without KEY_EXCH the ExportedSessionKey is the SessionBaseKey.");
            }
        }

        private static async Task<ComplianceNtlmResult> FailingAsync(ComplianceConnection connection, ComplianceNtlmHandshake handshake, string userName, string password, CancellationToken cancellationToken)
        {
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, userName, password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            return await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
        }

        private static async Task WrongPassword(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmResult result = await FailingAsync(connection, handshake, ComplianceServer.UserName, ComplianceServer.Password + "x", cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "A wrong password fails with STATUS_LOGON_FAILURE.");

            // [MS-SMB2] 3.3.5.5.3: on failure the session is removed, so the SessionId no longer names one (3.3.5.5 step 4).
            ComplianceNtlmHandshake again = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, again.First.Status, "first leg of a fresh exchange");
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(again, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult stale = await ComplianceNtlmWire.FinishAsync(again, fields, exported, new ComplianceNtlmFinish { SessionId = handshake.SessionId, SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.UserSessionDeleted, stale.Final.Status, "A SESSION_SETUP on the failed session's SessionId fails with STATUS_USER_SESSION_DELETED.");
        }

        private static async Task UnknownUser(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmResult result = await FailingAsync(connection, handshake, "nosuchuser", ComplianceServer.Password, cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "An unknown user fails with STATUS_LOGON_FAILURE, the same status as a wrong password.");
        }

        private static ComplianceNtlmAuthenticate V1Fields(ComplianceNtlmHandshake handshake, byte[] nt, byte[] lm)
        {
            return new ComplianceNtlmAuthenticate
            {
                Flags = handshake.Challenge!.Flags & ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagKeyExchange,
                NtChallengeResponse = nt,
                LmChallengeResponse = lm,
                DomainName = ComplianceServer.UserDomain,
                UserName = ComplianceServer.UserName,
                Workstation = "COMPLIANCE"
            };
        }

        private static async Task NtlmV1Refused(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);

            await using (ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false))
            {
                uint flags = ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagExtendedSessionSecurity;
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, flags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg without extended session security");
                byte[] challenge = handshake.Challenge!.ServerChallenge;
                ComplianceNtlmAuthenticate fields = V1Fields(handshake, ComplianceNtlmV1.NtResponse(ComplianceServer.Password, challenge, null), ComplianceNtlmV1.LmResponse(ComplianceServer.Password, challenge));
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, new byte[16], null, cancellationToken).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "A correct NTLMv1 response is refused with STATUS_LOGON_FAILURE.");
            }

            await using (ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false))
            {
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                byte[] clientChallenge = RandomNumberGenerator.GetBytes(8);
                byte[] nt = ComplianceNtlmV1.NtResponse(ComplianceServer.Password, handshake.Challenge!.ServerChallenge, clientChallenge);
                ComplianceNtlmAuthenticate fields = V1Fields(handshake, nt, ComplianceDer.Concat(clientChallenge, new byte[16]));
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, new byte[16], null, cancellationToken).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "A correct NTLMv1 extended-session-security response is refused with STATUS_LOGON_FAILURE.");
            }
        }

        private static async Task LmRefused(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            uint flags = ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagExtendedSessionSecurity;
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, flags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmAuthenticate fields = V1Fields(handshake, new byte[0], ComplianceNtlmV1.LmResponse(ComplianceServer.Password, handshake.Challenge!.ServerChallenge));
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, new byte[16], null, cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "A correct LMv1 response with an empty NtChallengeResponse is refused with STATUS_LOGON_FAILURE.");
        }

        private static ComplianceNtlmAuthenticate AnonymousFields(ComplianceNtlmHandshake handshake)
        {
            return new ComplianceNtlmAuthenticate
            {
                Flags = (handshake.Challenge!.Flags & ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagKeyExchange) | ComplianceNtlm.FlagAnonymous,
                LmChallengeResponse = new byte[1],
                NtChallengeResponse = new byte[0]
            };
        }

        private static async Task Anonymous(CancellationToken cancellationToken)
        {
            await using (ComplianceServer server = await StartAsync(options => options.AllowAnonymous = true, cancellationToken).ConfigureAwait(false))
            {
                await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, AnonymousFields(handshake), new byte[16], null, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "anonymous SESSION_SETUP with AllowAnonymous");
                TestAssertions.Equal(ComplianceNtlmWire.SessionFlagIsNull, (ushort)(result.SessionFlags & 0x0003), "An anonymous session has SMB2_SESSION_FLAG_IS_NULL and not IS_GUEST.");
                TestAssertions.False(result.Final.Header.IsSigned, "A null session has no session key, so its final response is not signed.");
            }

            await using (ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false))
            {
                await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, AnonymousFields(handshake), new byte[16], null, cancellationToken).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "Anonymous is refused with STATUS_LOGON_FAILURE by default.");
            }
        }

        private static async Task Guest(CancellationToken cancellationToken)
        {
            await using (ComplianceServer server = await StartAsync(options => options.AllowGuest = true, cancellationToken).ConfigureAwait(false))
            {
                await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                ComplianceNtlmResult result = await FailingAsync(connection, handshake, server.Options.GuestUserName, "anything", cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "guest SESSION_SETUP with AllowGuest");
                TestAssertions.Equal(ComplianceNtlmWire.SessionFlagIsGuest, (ushort)(result.SessionFlags & 0x0003), "A guest session has SMB2_SESSION_FLAG_IS_GUEST and not IS_NULL.");
            }

            await using (ComplianceServer server = await StartAsync(options => { options.AllowGuest = true; options.MapUnknownUsersToGuest = true; }, cancellationToken).ConfigureAwait(false))
            {
                await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                ComplianceNtlmResult result = await FailingAsync(connection, handshake, "nosuchuser", "anything", cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "unknown user mapped to guest");
                TestAssertions.Equal(ComplianceNtlmWire.SessionFlagIsGuest, (ushort)(result.SessionFlags & 0x0003), "An unknown user mapped to guest has SMB2_SESSION_FLAG_IS_GUEST.");

                ComplianceNtlmHandshake known = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmResult wrong = await FailingAsync(connection, known, ComplianceServer.UserName, ComplianceServer.Password + "x", cancellationToken).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LogonFailure, wrong.Final.Status, "A known user with a wrong password is not mapped to guest.");
            }
        }

        private static async Task BadMic(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { CorruptMic = true, SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.LogonFailure, result.Final.Status, "A MIC that does not verify is an authentication failure.");
        }

        private static async Task SessionIdMismatch(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            PreauthIntegrityHashAccumulator? saved = handshake.Preauth?.Clone();
            ComplianceNtlmResult mismatch = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SessionId = handshake.SessionId + 0x10000UL, SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.UserSessionDeleted, mismatch.Final.Status, "A second leg whose SessionId names no session on the connection fails with STATUS_USER_SESSION_DELETED.");

            // The in-progress session is untouched and still completes under its own SessionId.
            handshake.Preauth = saved;
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "second leg on the right SessionId");
            TestAssertions.True(result.FinalSignatureValid == true, "The completed session signs its final response.");
        }

        private static async Task RawNtlmssp(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: true, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "raw NEGOTIATE_MESSAGE");
            TestAssertions.True(handshake.ChallengeMessage.Length >= 8 && handshake.ChallengeMessage[0] == (byte)'N' && handshake.ChallengeMessage[7] == 0, "A raw NEGOTIATE_MESSAGE is answered with a raw CHALLENGE_MESSAGE.");
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, null, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "raw AUTHENTICATE_MESSAGE");
            TestAssertions.Equal(0, result.SecurityBuffer.Length, "NTLM has no third token, so the final raw reply carries no security buffer.");
            TestAssertions.True(result.FinalSignatureValid == true, "The final response is signed with the ExportedSessionKey.");
        }

        private static async Task SpnegoServerReply(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            byte[] buffer = ComplianceSessionSetupResponse.Parse(handshake.First.Body).SecurityBuffer;
            TestAssertions.Equal((byte)0xA1, buffer[0], "The first reply is a NegotiationToken negTokenResp [1] without the GSS-API wrapper.");
            SpnegoNegTokenResp reply = handshake.SpnegoReply!;
            TestAssertions.True(reply.NegotiationState == SpnegoNegState.AcceptIncomplete, "The first reply has negState accept-incomplete.");
            TestAssertions.Equal(SpnegoMechanismOid.Ntlm, reply.SupportedMechanism, "The first reply names NTLM as supportedMech.");

            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "second leg");
            TestAssertions.True(result.SpnegoReply != null && result.SpnegoReply.NegotiationState == SpnegoNegState.AcceptCompleted, "The final reply is a negTokenResp with negState accept-completed.");
            TestAssertions.True(result.SpnegoReply!.ResponseToken == null, "NTLM has no third token, so the final reply carries no responseToken.");
        }

        private static async Task SpnegoMechListMic(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);

            foreach (uint flags in new uint[] { ComplianceNtlm.ClientFlags, ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagKeyExchange })
            {
                await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, flags, raw: false, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
                ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, flags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
                byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "second leg");
                string what = (flags & ComplianceNtlm.FlagKeyExchange) != 0 ? " (KEY_EXCH)" : " (no KEY_EXCH)";
                TestAssertions.True(result.SpnegoReply?.MechanismListMic != null, "The client sent a MIC, so the server's final negTokenResp carries mechListMIC" + what + ".");
                byte[] expected = ComplianceNtlm.GetMic(exported, fields.Flags, serverToClient: true, 0, ComplianceDer.MechTypeList(handshake.MechTypes));
                ComplianceEncodingAssert.Bytes(expected, result.SpnegoReply!.MechanismListMic!, "server mechListMIC" + what);
            }
        }

        private static async Task SpnegoBadMechListMic(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "first leg");
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true, CorruptMechListMic = true }, cancellationToken).ConfigureAwait(false);
            TestAssertions.True(result.Final.Status != NtStatus.Success, "A mechListMIC that does not verify terminates the negotiation; the server returned " + result.Final.Status + ".");
        }

        private static async Task SpnegoNoCommonMech(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            byte[] token = ComplianceDer.NegTokenInit(new byte[][] { ComplianceDer.KerberosOid }, null, null);
            ComplianceMessage reply = await ComplianceNtlmWire.SendLegAsync(connection, null, 0, token, cancellationToken).ConfigureAwait(false);
            TestAssertions.True(reply.Status != NtStatus.Success && reply.Status != NtStatus.MoreProcessingRequired, "No acceptable mechanism: the session setup fails; the server returned " + reply.Status + ".");

            if (reply.BodyStructureSize == 9)
            {
                byte[] buffer = ComplianceSessionSetupResponse.Parse(reply.Body).SecurityBuffer;

                if (buffer.Length != 0)
                {
                    TestAssertions.True(SpnegoTokenCodec.DecodeNegTokenResp(buffer).NegotiationState == SpnegoNegState.Reject, "A token sent with the failure has negState reject.");
                }
            }
        }

        private static async Task SpnegoNtlmNotFirst(CancellationToken cancellationToken)
        {
            await using ComplianceServer server = await StartAsync(null, cancellationToken).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmHandshake handshake = new ComplianceNtlmHandshake
            {
                Connection = connection,
                Preauth = connection.ConnectionPreauth?.Clone(),
                MechTypes = new byte[][] { ComplianceDer.KerberosOid, ComplianceDer.NtlmOid },
                NegotiateMessage = ComplianceNtlm.Negotiate(ComplianceNtlm.ClientFlags, string.Empty, string.Empty)
            };
            handshake.First = await ComplianceNtlmWire.SendLegAsync(connection, handshake.Preauth, 0, ComplianceDer.NegTokenInit(handshake.MechTypes, null, null), cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "NegTokenInit [Kerberos, NTLM] without mechToken");
            handshake.Preauth?.Append(handshake.First.Raw);
            handshake.SessionId = handshake.First.Header.SessionId;
            SpnegoNegTokenResp selection = SpnegoTokenCodec.DecodeNegTokenResp(ComplianceSessionSetupResponse.Parse(handshake.First.Body).SecurityBuffer);
            TestAssertions.Equal(SpnegoMechanismOid.Ntlm, selection.SupportedMechanism, "The server selects NTLM, the first mechanism it supports.");
            TestAssertions.True(selection.NegotiationState == SpnegoNegState.AcceptIncomplete || selection.NegotiationState == SpnegoNegState.RequestMic, "negState is accept-incomplete or request-mic.");

            ComplianceMessage challengeReply = await ComplianceNtlmWire.SendLegAsync(connection, handshake.Preauth, handshake.SessionId, ComplianceDer.NegTokenResp(null, null, handshake.NegotiateMessage, null), cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, challengeReply.Status, "NEGOTIATE_MESSAGE in a negTokenResp");
            handshake.Preauth?.Append(challengeReply.Raw);
            handshake.ChallengeMessage = SpnegoTokenCodec.DecodeNegTokenResp(ComplianceSessionSetupResponse.Parse(challengeReply.Body).SecurityBuffer).ResponseToken ?? new byte[0];
            handshake.Challenge = ComplianceNtlmChallenge.Parse(handshake.ChallengeMessage);
            ComplianceNtlmAuthenticate fields = ComplianceNtlmWire.Authenticate(handshake, ComplianceNtlm.ClientFlags, ComplianceServer.UserName, ComplianceServer.Password, ComplianceServer.UserDomain, mic: true, out ComplianceNtlmResponse response);
            byte[] exported = ComplianceNtlmWire.ExchangeKey(fields, response);
            ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, exported, new ComplianceNtlmFinish { SendMechListMic = true }, cancellationToken).ConfigureAwait(false);
            ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "AUTHENTICATE_MESSAGE");
            byte[] expected = ComplianceNtlm.GetMic(exported, fields.Flags, serverToClient: true, 0, ComplianceDer.MechTypeList(handshake.MechTypes));
            TestAssertions.True(result.SpnegoReply?.MechanismListMic != null, "NTLM was not the initiator's first choice, so the MIC exchange is required and the final reply carries mechListMIC.");
            ComplianceEncodingAssert.Bytes(expected, result.SpnegoReply!.MechanismListMic!, "server mechListMIC over [Kerberos, NTLM]");
        }
    }
}
