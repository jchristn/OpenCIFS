namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Kerberos SESSION_SETUP compliance through the server dispatch path ([MS-SMB2] 3.3.5.5, 3.3.5.5.3, [MS-SPNG],
    /// RFC 4120 section 3.2.3, RFC 4121 section 4.1) with tickets issued in-process against a known service key.
    /// </summary>
    internal static class KerberosSessionSetupSuiteBuilder
    {
        private const string SuiteId = OpenCIFS.Compliance.Tests.Shared.ComplianceTestSuites.KerberosSuiteId;

        private static readonly SmbCipherAlgorithmId[] AllCiphers = new SmbCipherAlgorithmId[]
        {
            SmbCipherAlgorithmId.Aes128Gcm,
            SmbCipherAlgorithmId.Aes128Ccm,
            SmbCipherAlgorithmId.Aes256Gcm,
            SmbCipherAlgorithmId.Aes256Ccm
        };

        private static readonly SigningAlgorithmId[] AllSigning = new SigningAlgorithmId[]
        {
            SigningAlgorithmId.AesGmac,
            SigningAlgorithmId.AesCmac,
            SigningAlgorithmId.HmacSha256
        };

        /// <summary>
        /// Build the suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (KerberosEncryptionType type in KerberosTestTickets.AesTypes)
            {
                KerberosEncryptionType captured = type;
                cases.Add(Case(new[] { "KRB.SPNEGO_ONE_LEG", "KRB.ENCTYPES", "KRB.AP_REP", "KRB.SESSION_KEY" },
                    "SpnegoKerberosSucceedsWith" + captured,
                    "SPNEGO Kerberos with a " + captured + " ticket and session key succeeds in one leg with a verifiable AP-REP and the initiator subkey as Session.SessionKey ([MS-SMB2] 3.3.5.5.3, RFC 4121 4.1)",
                    () => SpnegoSucceeds(captured)));
            }

            cases.Add(Case(new[] { "KRB.RAW_TOKEN" },
                "RawKerberosTokenSucceedsAndAnswersWithRawApRep",
                "A Kerberos initial context token without SPNEGO succeeds and the response carries the bare AP-REP token (RFC 4121 4.1)",
                RawKerberosSucceeds));
            cases.Add(Case(new[] { "KRB.TWO_LEG" },
                "KerberosWithoutOptimisticTokenTakesTwoLegs",
                "A NegTokenInit listing Kerberos without a mechToken gets accept-incomplete with supportedMech Kerberos, then the AP-REP in the next leg ([RFC4178] 3.2, 4.2.2)",
                TwoLegKerberosSucceeds));
            cases.Add(Case(new[] { "KRB.AP_REP" },
                "KerberosWithoutMutualRequestHasNoApRep",
                "An AP-REQ that requests no mutual authentication completes with no responseToken (RFC 4120 3.2.4)",
                NoMutualHasNoApRep));
            cases.Add(Case(new[] { "KRB.OPTIMISTIC_IGNORED" },
                "OptimisticKerberosTokenIgnoredWhenNtlmSelected",
                "A Kerberos optimistic token is ignored when the server selects NTLM, and the exchange continues as NTLM ([RFC4178] 3.2)",
                OptimisticTokenIgnoredForNtlm));
            cases.Add(Case(new[] { "KRB.STATUS.INVALID_TOKEN" },
                "MalformedApRequestFailsWithSecInvalidToken",
                "An undecodable AP-REQ fails with SEC_E_INVALID_TOKEN (GSS_S_DEFECTIVE_TOKEN, [MS-SMB2] 3.3.5.5.3)",
                MalformedFailsInvalidToken));
            cases.Add(Case(new[] { "KRB.STATUS.INVALID_TOKEN" },
                "NonApRequestKerberosTokenFailsWithSecInvalidToken",
                "A Kerberos token whose TOK_ID is not 01 00 fails with SEC_E_INVALID_TOKEN (RFC 4121 4.1)",
                WrongTokenIdFailsInvalidToken));
            cases.Add(Case(new[] { "KRB.STATUS.BAD_INTEGRITY" },
                "TamperedTicketFailsWithLogonFailure",
                "A ticket whose ciphertext was modified fails integrity (KRB_AP_ERR_BAD_INTEGRITY) with STATUS_LOGON_FAILURE ([MS-SMB2] 3.3.5.5.3)",
                () => FailsWith(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), tamper: true), NtStatus.LogonFailure, null)));
            cases.Add(Case(new[] { "KRB.STATUS.WRONG_KEY" },
                "WrongServiceKeyFailsWithLogonFailure",
                "A ticket encrypted in another key of the same type and kvno fails with STATUS_LOGON_FAILURE ([MS-SMB2] 3.3.5.5.3)",
                () => FailsWith(KerberosTestTickets.Issue(KerberosTestTickets.CreateServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)), NtStatus.LogonFailure, null)));
            cases.Add(Case(new[] { "KRB.STATUS.SKEW" },
                "ClockSkewFailsWithLogonFailure",
                "An authenticator ten minutes away from the server clock fails with KRB_AP_ERR_SKEW as STATUS_LOGON_FAILURE (RFC 4120 3.2.3)",
                ClockSkewFails));
            cases.Add(Case(new[] { "KRB.STATUS.REPLAY" },
                "ReplayedAuthenticatorFailsWithLogonFailure",
                "Replaying an accepted AP-REQ fails with KRB_AP_ERR_REPEAT as STATUS_LOGON_FAILURE (RFC 4120 3.2.3)",
                ReplayFails));
            cases.Add(Case(new[] { "KRB.STATUS.ETYPE_NOSUPP" },
                "UnsupportedTicketEncryptionTypeFailsWithSecNoCredentials",
                "A ticket in rc4-hmac (not implemented) fails with KDC_ERR_ETYPE_NOSUPP as SEC_E_NO_CREDENTIALS (GSS_S_NO_CRED, [MS-SMB2] 3.3.5.5.3)",
                () => FailsWith(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), ticketEncryptionTypeOverride: (int)KerberosEncryptionType.Rc4Hmac), NtStatus.SecNoCredentials, null)));
            cases.Add(Case(new[] { "KRB.STATUS.ETYPE_NOSUPP" },
                "DisabledTicketEncryptionTypeFailsWithSecNoCredentials",
                "A ticket in an encryption type left out of KerberosEncryptionTypes fails with SEC_E_NO_CREDENTIALS",
                () => FailsWith(
                    KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes128CtsHmacSha196)),
                    NtStatus.SecNoCredentials,
                    options => options.KerberosEncryptionTypes = new KerberosEncryptionType[] { KerberosEncryptionType.Aes256CtsHmacSha196 })));
            cases.Add(Case(new[] { "KRB.STATUS.NO_KEY" },
                "NoServiceKeyFailsWithSecNoCredentials",
                "A ticket for a principal the acceptor has no key for fails with KRB_AP_ERR_NOKEY as SEC_E_NO_CREDENTIALS",
                () => FailsWith(
                    KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)),
                    NtStatus.SecNoCredentials,
                    options => options.KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(new KerberosKeytabEntry[]
                    {
                        new KerberosKeytabEntry(KerberosTestTickets.Realm, new KerberosPrincipalName(KerberosPrincipalName.NameServiceInstance, new string[] { "cifs", "other.test" }), ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), DateTimeOffset.UtcNow)
                    }))));
            cases.Add(Case(new[] { "KRB.STATUS.NO_KEY" },
                "WrongKeyVersionFailsWithSecNoCredentials",
                "A ticket whose kvno names no key the acceptor holds fails with KRB_AP_ERR_BADKEYVER as SEC_E_NO_CREDENTIALS",
                () => FailsWith(KerberosTestTickets.Issue(KerberosTestTickets.CreateServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196, 9)), NtStatus.SecNoCredentials, null)));
            cases.Add(Case(new[] { "KRB.STATUS.TICKET_TIME" },
                "ExpiredTicketFailsWithLogonFailure",
                "A ticket that ended an hour ago fails with KRB_AP_ERR_TKT_EXPIRED as STATUS_LOGON_FAILURE (RFC 4120 3.2.3)",
                () => FailsWith(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), endTime: DateTimeOffset.UtcNow.AddHours(-1)), NtStatus.LogonFailure, null)));
            cases.Add(Case(new[] { "KRB.STATUS.TICKET_TIME" },
                "NotYetValidTicketFailsWithLogonFailure",
                "A ticket that starts in an hour fails with KRB_AP_ERR_TKT_NYV as STATUS_LOGON_FAILURE (RFC 4120 3.2.3)",
                () => FailsWith(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), startTime: DateTimeOffset.UtcNow.AddHours(1)), NtStatus.LogonFailure, null)));
            cases.Add(Case(new[] { "KRB.STATUS.TICKET_TIME" },
                "InvalidTicketFlagFailsWithLogonFailure",
                "A ticket with the INVALID flag fails with KRB_AP_ERR_TKT_NYV as STATUS_LOGON_FAILURE (RFC 4120 2.2)",
                () => FailsWith(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196), flags: 0x01000000), NtStatus.LogonFailure, null)));
            cases.Add(Case(new[] { "KRB.STATUS.MAPPING_REFUSED" },
                "RefusedPrincipalMappingFailsWithLogonFailure",
                "A principal the host refuses to map fails with STATUS_LOGON_FAILURE",
                () => FailsWith(
                    KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)),
                    NtStatus.LogonFailure,
                    options => options.KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(KerberosTestTickets.CreateKeytab(AllServiceKeys()), context => null))));
            cases.Add(Case(new[] { "KRB.NEGOTIATE_HINT" },
                "NegotiateOffersKerberosHintOnlyWithAcceptor",
                "The NEGOTIATE response carries a NegTokenInit2 listing MS-KRB5, KRB5 and NTLM with an acceptor, and an empty buffer without one ([MS-SPNG] 3.2.5.2, [MS-SMB2] 3.3.5.4)",
                NegotiateHint));
            cases.Add(Case(new[] { "KRB.NEGOTIATE_HINT", "KRB.OPTIONS" },
                "KerberosOnlyServerRefusesNtlm",
                "With AuthenticationMechanism Kerberos the NEGOTIATE hint lists only Kerberos and an NTLM-only NegTokenInit is refused",
                KerberosOnlyRefusesNtlm));
            cases.Add(Case(new[] { "KRB.OPTIONS" },
                "KerberosOptionsValidate",
                "Kerberos options reject a Kerberos-only server without an acceptor, unimplemented, duplicate or empty encryption types, and a clock skew out of range",
                OptionsValidate));
            cases.Add(Case(new[] { "KRB.CLIENT", "KRB.SESSION_KEY" },
                "ClientAuthenticatesWithKerberosOverDirectTcp",
                "OpenCIFS.Client authenticates with a Kerberos ticket over direct TCP (SMB 3.1.1, signed and encrypted), verifies the AP-REP, and reads back a file",
                () => ClientOverTcp(SmbDialect.Smb311)));
            cases.Add(Case(new[] { "KRB.CLIENT", "KRB.SESSION_KEY" },
                "ClientAuthenticatesWithKerberosAtSmb21",
                "At SMB 2.1 the 32-byte AES-256 GSS key is truncated to 16 bytes for signing on both sides ([MS-SMB2] 3.2.5.3.1, 3.3.5.5.3)",
                () => ClientOverTcp(SmbDialect.Smb21)));
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Protocol compliance, Kerberos session setup ([MS-SMB2] 3.3.5.5.3, [MS-KILE], [MS-SPNG], RFC 4120, RFC 4121)",
                cases: cases);
        }

        private static TestCaseDescriptor Case(string[] catalogIds, string caseId, string displayName, Func<Task> body)
        {
            string[] tags = new string[catalogIds.Length];

            for (int index = 0; index < catalogIds.Length; index++)
            {
                tags[index] = "catalog:" + catalogIds[index];
            }

            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                tags: tags,
                executeAsync: async token =>
                {
                    token.ThrowIfCancellationRequested();
                    await body().ConfigureAwait(false);
                });
        }

        private static readonly Dictionary<KerberosEncryptionType, KerberosKey> ServiceKeys = CreateServiceKeys();

        private static Dictionary<KerberosEncryptionType, KerberosKey> CreateServiceKeys()
        {
            Dictionary<KerberosEncryptionType, KerberosKey> keys = new Dictionary<KerberosEncryptionType, KerberosKey>();

            foreach (KerberosEncryptionType type in KerberosTestTickets.AesTypes)
            {
                keys[type] = KerberosTestTickets.CreateServiceKey(type);
            }

            return keys;
        }

        private static KerberosKey ServiceKey(KerberosEncryptionType type)
        {
            return ServiceKeys[type];
        }

        private static IEnumerable<KerberosKey> AllServiceKeys()
        {
            return ServiceKeys.Values;
        }

        private static OpenCifsServerHost CreateHost(Action<OpenCifsServerOptions>? configure)
        {
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(KerberosTestTickets.CreateKeytab(AllServiceKeys()))
            };
            configure?.Invoke(options);
            OpenCifsServerHost host = SecurityTestSupport.CreateHost(options);
            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
            return host;
        }

        private static byte[] SpnegoInit(byte[]? mechanismToken, params string[] mechanisms)
        {
            return SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
            {
                MechanismTypes = mechanisms,
                MechanismToken = mechanismToken
            });
        }

        private static byte[] SpnegoKerberos(KerberosInitiatorContext context)
        {
            return SpnegoInit(context.GetInitialContextToken(), SpnegoMechanismOid.MicrosoftKerberos, SpnegoMechanismOid.Kerberos);
        }

        private static KerberosSessionSetupLeg Send(OpenCifsServerHost host, byte[] securityBuffer, ulong sessionId, ulong messageId)
        {
            Smb2SessionSetupRequest request = new Smb2SessionSetupRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                SecurityBuffer = securityBuffer
            };
            Smb2Header header = SecurityTestSupport.CreateHeader(Smb2Command.SessionSetup, messageId, sessionId);
            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(header, request.ToByteArray()) }));
            host.FinalizeResponsePacket(response);
            Smb2CompoundPacketEntry entry = response.Entries[0];
            bool parsed = entry.Header.Status == NtStatus.Success || entry.Header.Status == NtStatus.MoreProcessingRequired;
            return new KerberosSessionSetupLeg(entry.Header.Status, entry.Header.SessionId, parsed ? Smb2SessionSetupResponse.ReadFrom(entry.Payload) : null);
        }

        private static async Task SpnegoSucceeds(KerberosEncryptionType type)
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(type)));
            KerberosSessionSetupLeg leg = Send(host, SpnegoKerberos(context), 0, 1);
            TestAssertions.Equal(NtStatus.Success, leg.Status, "Kerberos SESSION_SETUP must succeed in one leg.");
            SpnegoNegTokenResp token = SpnegoTokenCodec.DecodeNegTokenResp(leg.Response!.SecurityBuffer);
            TestAssertions.Equal(SpnegoNegState.AcceptCompleted, token.NegotiationState, "negState must be accept-completed.");
            TestAssertions.Equal(SpnegoMechanismOid.MicrosoftKerberos, token.SupportedMechanism, "supportedMech must name the initiator's first Kerberos OID ([MS-SPNG] 3.2.5.1).");
            TestAssertions.True(token.ResponseToken != null, "Mutual authentication was requested, so the response must carry an AP-REP.");
            byte[] sessionKey = context.VerifyApReply(token.ResponseToken!);
            TestAssertions.SequenceEqual(context.Subkey.KeyValue.ToArray(), sessionKey, "With no acceptor subkey the GSS session key is the initiator subkey (RFC 4121 2).");
            TestAssertions.True(host.TryGetSessionIdentity(leg.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
            TestAssertions.Equal(KerberosTestTickets.ClientUser, identity!.UserName, "Default mapping takes the client principal name.");
            TestAssertions.Equal(KerberosTestTickets.Realm, identity.UserDomain, "Default mapping takes the client realm as the domain.");
            TestAssertions.Equal(KerberosTestTickets.ClientUser + "@" + KerberosTestTickets.Realm, identity.Principal, "Principal is name@REALM.");
            TestAssertions.Equal(OpenCifsServerAuthenticationMechanism.SpnegoKerberos, identity.AuthenticationMechanism, "Mechanism must be SpnegoKerberos.");
            TestAssertions.True(identity.HasSessionKey, "A Kerberos session has a session key.");
        }

        private static async Task RawKerberosSucceeds()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes128CtsHmacSha196)));
            KerberosSessionSetupLeg leg = Send(host, context.GetInitialContextToken(), 0, 1);
            TestAssertions.Equal(NtStatus.Success, leg.Status, "A raw Kerberos token must be accepted.");
            TestAssertions.Equal((byte)0x60, leg.Response!.SecurityBuffer[0], "The response must be a bare GSS-API token.");
            context.VerifyApReply(leg.Response.SecurityBuffer);
            TestAssertions.True(host.TryGetSessionIdentity(leg.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
            TestAssertions.Equal(OpenCifsServerAuthenticationMechanism.RawKerberos, identity!.AuthenticationMechanism, "Mechanism must be RawKerberos.");
        }

        private static async Task TwoLegKerberosSucceeds()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosSessionSetupLeg first = Send(host, SpnegoInit(null, SpnegoMechanismOid.Kerberos, SpnegoMechanismOid.Ntlm), 0, 1);
            TestAssertions.Equal(NtStatus.MoreProcessingRequired, first.Status, "Without a mechToken the first leg must return STATUS_MORE_PROCESSING_REQUIRED.");
            SpnegoNegTokenResp selection = SpnegoTokenCodec.DecodeNegTokenResp(first.Response!.SecurityBuffer);
            TestAssertions.Equal(SpnegoNegState.AcceptIncomplete, selection.NegotiationState, "negState must be accept-incomplete.");
            TestAssertions.Equal(SpnegoMechanismOid.Kerberos, selection.SupportedMechanism, "supportedMech must be Kerberos.");
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha384192)));
            byte[] second = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { ResponseToken = context.GetInitialContextToken() });
            KerberosSessionSetupLeg final = Send(host, second, first.SessionId, 2);
            TestAssertions.Equal(NtStatus.Success, final.Status, "The AP-REQ in the second leg must complete the session.");
            context.VerifyApReply(SpnegoTokenCodec.DecodeNegTokenResp(final.Response!.SecurityBuffer).ResponseToken!);
        }

        private static async Task NoMutualHasNoApRep()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)), requestMutualAuthentication: false);
            KerberosSessionSetupLeg leg = Send(host, SpnegoKerberos(context), 0, 1);
            TestAssertions.Equal(NtStatus.Success, leg.Status, "Kerberos SESSION_SETUP must succeed.");
            SpnegoNegTokenResp token = SpnegoTokenCodec.DecodeNegTokenResp(leg.Response!.SecurityBuffer);
            TestAssertions.True(token.ResponseToken == null, "Without a mutual request the server must not send an AP-REP.");
        }

        private static async Task OptimisticTokenIgnoredForNtlm()
        {
            await Task.Yield();
            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions());
            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)));
            KerberosSessionSetupLeg leg = Send(host, SpnegoInit(context.GetInitialContextToken(), SpnegoMechanismOid.Kerberos, SpnegoMechanismOid.Ntlm), 0, 1);
            TestAssertions.Equal(NtStatus.MoreProcessingRequired, leg.Status, "The server without Kerberos must select NTLM and continue.");
            SpnegoNegTokenResp token = SpnegoTokenCodec.DecodeNegTokenResp(leg.Response!.SecurityBuffer);
            TestAssertions.Equal(SpnegoMechanismOid.Ntlm, token.SupportedMechanism, "supportedMech must be NTLM.");
            TestAssertions.True(token.ResponseToken == null, "The Kerberos optimistic token must be ignored, so no NTLM challenge yet.");
        }

        private static async Task MalformedFailsInvalidToken()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            byte[] garbage = KerberosGssToken.Wrap(KerberosGssToken.TokenIdApRequest, new byte[] { 0x6E, 0x03, 0x01, 0x02, 0x03 });
            KerberosSessionSetupLeg leg = Send(host, SpnegoInit(garbage, SpnegoMechanismOid.Kerberos), 0, 1);
            TestAssertions.Equal(NtStatus.SecInvalidToken, leg.Status, "A malformed AP-REQ must fail with SEC_E_INVALID_TOKEN.");
        }

        private static async Task WrongTokenIdFailsInvalidToken()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)));
            byte[] wrongId = KerberosGssToken.Wrap(KerberosGssToken.TokenIdError, context.ApRequest.ToArray());
            KerberosSessionSetupLeg leg = Send(host, SpnegoInit(wrongId, SpnegoMechanismOid.Kerberos), 0, 1);
            TestAssertions.Equal(NtStatus.SecInvalidToken, leg.Status, "A KRB-ERROR token in place of an AP-REQ must fail with SEC_E_INVALID_TOKEN.");
        }

        private static async Task FailsWith(KerberosCredential credential, NtStatus expected, Action<OpenCifsServerOptions>? configure)
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(configure);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(credential);
            KerberosSessionSetupLeg leg = Send(host, SpnegoKerberos(context), 0, 1);
            TestAssertions.Equal(expected, leg.Status, "Unexpected SESSION_SETUP status.");
            TestAssertions.False(host.TryGetSessionIdentity(leg.SessionId, out OpenCifsServerSessionIdentity? _), "A failed session setup must not leave a session.");
        }

        private static async Task ClockSkewFails()
        {
            await Task.Yield();
            OpenCifsServerHost host = CreateHost(null);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(
                KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)),
                clientTime: DateTimeOffset.UtcNow.AddMinutes(-10));
            KerberosSessionSetupLeg leg = Send(host, SpnegoKerberos(context), 0, 1);
            TestAssertions.Equal(NtStatus.LogonFailure, leg.Status, "Clock skew must fail with STATUS_LOGON_FAILURE.");

            OpenCifsServerHost tolerant = CreateHost(options => options.KerberosMaximumClockSkew = TimeSpan.FromMinutes(15));
            KerberosInitiatorContext again = KerberosInitiatorContext.Create(
                KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)),
                clientTime: DateTimeOffset.UtcNow.AddMinutes(-10));
            TestAssertions.Equal(NtStatus.Success, Send(tolerant, SpnegoKerberos(again), 0, 1).Status, "A 15 minute KerberosMaximumClockSkew must accept a 10 minute skew.");
        }

        private static async Task ReplayFails()
        {
            await Task.Yield();
            OpenCifsServerOptions shared = new OpenCifsServerOptions();
            OpenCifsServerHost host = CreateHost(options => options.KerberosReplayCache = shared.KerberosReplayCache);
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)));
            byte[] buffer = SpnegoKerberos(context);
            TestAssertions.Equal(NtStatus.Success, Send(host, buffer, 0, 1).Status, "The first AP-REQ must succeed.");
            TestAssertions.Equal(NtStatus.LogonFailure, Send(host, buffer, 0, 2).Status, "A replay on the same connection must fail with STATUS_LOGON_FAILURE.");
            OpenCifsServerHost other = CreateHost(options => options.KerberosReplayCache = shared.KerberosReplayCache);
            TestAssertions.Equal(NtStatus.LogonFailure, Send(other, buffer, 0, 1).Status, "A replay on another connection sharing the cache must fail with STATUS_LOGON_FAILURE.");
        }

        private static async Task NegotiateHint()
        {
            await Task.Yield();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(KerberosTestTickets.CreateKeytab(AllServiceKeys()))
            };
            Smb2NegotiateResponse response = SecurityNtlmExchange.Negotiate(SecurityTestSupport.CreateHost(options), SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
            SpnegoNegTokenInit hint = SpnegoTokenCodec.DecodeNegTokenInit(response.SecurityBuffer);
            TestAssertions.Equal(
                string.Join(",", SpnegoMechanismOid.MicrosoftKerberos, SpnegoMechanismOid.Kerberos, SpnegoMechanismOid.Ntlm),
                string.Join(",", hint.MechanismTypes),
                "The hint must list MS-KRB5, KRB5 and NTLM in that order.");
            Smb2NegotiateResponse plain = SecurityNtlmExchange.Negotiate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
            TestAssertions.Equal(0, plain.SecurityBuffer.Length, "Without Kerberos the NEGOTIATE security buffer stays empty.");
        }

        private static async Task KerberosOnlyRefusesNtlm()
        {
            await Task.Yield();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                AuthenticationMechanism = OpenCifsAuthenticationMechanism.Kerberos,
                KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(KerberosTestTickets.CreateKeytab(AllServiceKeys()))
            };
            OpenCifsServerHost host = SecurityTestSupport.CreateHost(options);
            Smb2NegotiateResponse response = SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
            TestAssertions.Equal(
                string.Join(",", SpnegoMechanismOid.MicrosoftKerberos, SpnegoMechanismOid.Kerberos),
                string.Join(",", SpnegoTokenCodec.DecodeNegTokenInit(response.SecurityBuffer).MechanismTypes),
                "A Kerberos-only hint lists only the Kerberos OIDs.");
            NtlmNegotiateMessage ntlm = new NtlmNegotiateMessage { Flags = NtlmNegotiateFlags.Unicode | NtlmNegotiateFlags.Ntlm };
            KerberosSessionSetupLeg leg = Send(host, SpnegoInit(ntlm.ToByteArray(), SpnegoMechanismOid.Ntlm), 0, 1);
            TestAssertions.True(leg.Status != NtStatus.Success && leg.Status != NtStatus.MoreProcessingRequired, "A Kerberos-only server must refuse NTLM.");
            KerberosInitiatorContext context = KerberosInitiatorContext.Create(KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196)));
            TestAssertions.Equal(NtStatus.Success, Send(host, SpnegoKerberos(context), 0, 2).Status, "Kerberos must still succeed.");
        }

        private static Task OptionsValidate()
        {
            OpenCifsServerOptions options = new OpenCifsServerOptions { AuthenticationMechanism = OpenCifsAuthenticationMechanism.Kerberos };
            TestAssertions.Throws<ArgumentException>(() => options.Validate(), "Kerberos-only without an acceptor must not validate.");
            OpenCifsServerOptions defaults = new OpenCifsServerOptions();
            TestAssertions.Equal(TimeSpan.FromMinutes(5), defaults.KerberosMaximumClockSkew, "Default skew is 5 minutes.");
            TestAssertions.Equal(4, defaults.KerberosEncryptionTypes.Count, "All four AES types are enabled by default.");
            TestAssertions.Throws<ArgumentException>(() => defaults.KerberosEncryptionTypes = new KerberosEncryptionType[] { KerberosEncryptionType.Rc4Hmac }, "rc4-hmac is not implemented.");
            TestAssertions.Throws<ArgumentException>(() => defaults.KerberosEncryptionTypes = new KerberosEncryptionType[] { KerberosEncryptionType.Aes128CtsHmacSha196, KerberosEncryptionType.Aes128CtsHmacSha196 }, "Duplicates are refused.");
            TestAssertions.Throws<ArgumentException>(() => defaults.KerberosEncryptionTypes = Array.Empty<KerberosEncryptionType>(), "An empty list is refused.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => defaults.KerberosMaximumClockSkew = TimeSpan.Zero, "A zero skew is refused.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => defaults.KerberosMaximumClockSkew = TimeSpan.FromDays(2), "A skew over a day is refused.");
            TestAssertions.Throws<ArgumentNullException>(() => defaults.KerberosReplayCache = null!, "A null replay cache is refused.");
            return Task.CompletedTask;
        }

        private static async Task ClientOverTcp(SmbDialect dialect)
        {
            int port = SecurityTestSupport.AllocatePort();
            using System.Threading.CancellationTokenSource timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(60));
            await using SecurityServerHandle server = await SecurityServerHandle.StartAsync(
                port,
                options => options.KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(KerberosTestTickets.CreateKeytab(AllServiceKeys())),
                timeout.Token).ConfigureAwait(false);
            OpenCIFS.Client.OpenCifsClientOptions clientOptions = new OpenCIFS.Client.OpenCifsClientOptions
            {
                ServerName = "127.0.0.1",
                ServerPort = port,
                MaximumDialect = dialect
            };
            await using OpenCIFS.Client.OpenCifsClientConnection client = new OpenCIFS.Client.OpenCifsClientConnection(clientOptions);
            await client.ConnectAsync(timeout.Token).ConfigureAwait(false);
            OpenCIFS.Client.OpenCifsClientCredential credential = new OpenCIFS.Client.OpenCifsClientCredential
            {
                UserName = KerberosTestTickets.ClientUser,
                UserDomain = KerberosTestTickets.Realm,
                AuthenticationMechanism = OpenCifsAuthenticationMechanism.Kerberos,
                KerberosCredential = KerberosTestTickets.Issue(ServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196))
            };
            OpenCIFS.Client.OpenCifsClientResult result = await client.TryAuthenticateAsync(credential, timeout.Token).ConfigureAwait(false);
            TestAssertions.True(result.IsSuccess, "Kerberos authentication must succeed: " + result.Status + " " + result.Exception + Environment.NewLine + server.Diagnostics);
            TestAssertions.Equal<SmbDialect?>(dialect, client.Session.NegotiatedDialect, "Unexpected dialect.");
            OpenCIFS.Client.OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(SecurityTestSupport.ShareName, timeout.Token).ConfigureAwait(false);
            OpenCIFS.Client.OpenCifsClientOpenHandle file = await client.OpenAsync(tree, "krb.txt", desiredAccess: 0xC0000000, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: timeout.Token).ConfigureAwait(false);
            byte[] expected = System.Text.Encoding.UTF8.GetBytes("Kerberos session payload");
            await client.WriteAsync(file, expected, 0, timeout.Token).ConfigureAwait(false);
            byte[] actual = await client.ReadAsync(file, (uint)expected.Length, 0, cancellationToken: timeout.Token).ConfigureAwait(false);
            TestAssertions.SequenceEqual(expected, actual, "The payload must round-trip on the Kerberos session.");
            await client.CloseAsync(file, cancellationToken: timeout.Token).ConfigureAwait(false);
            await client.ReauthenticateAsync(null, timeout.Token).ConfigureAwait(false);
            await client.TreeDisconnectAsync(tree, timeout.Token).ConfigureAwait(false);
        }
    }
}
