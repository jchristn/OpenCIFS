namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// SESSION_SETUP authentication, guest and anonymous policy, session identity, and SMB 3.1.1 session keys
    /// ([MS-SMB2] 3.3.5.5, [MS-NLMP] 3.2.5.1.2, 3.3.2).
    /// </summary>
    internal static class SecuritySessionSuiteBuilder
    {
        private const string SuiteId = "Security-SessionSetup";
        private const string GuestName = "guest";
        private const string Principal = "principal-42";
        private const ulong FinalSessionSetupMessageId = 2;

        private static readonly SmbCipherAlgorithmId[] AllCiphers = new[]
        {
            SmbCipherAlgorithmId.Aes128Ccm,
            SmbCipherAlgorithmId.Aes128Gcm,
            SmbCipherAlgorithmId.Aes256Ccm,
            SmbCipherAlgorithmId.Aes256Gcm
        };

        private static readonly SigningAlgorithmId[] AllSigning = new[]
        {
            SigningAlgorithmId.HmacSha256,
            SigningAlgorithmId.AesCmac,
            SigningAlgorithmId.AesGmac
        };

        /// <summary>
        /// Build the session-setup suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "SESSION_SETUP authentication, guest and anonymous policy, and SMB 3.1.1 session keys",
                cases: new List<TestCaseDescriptor>
                {
                    Case(
                        "AcceptsRegisteredAccountAndSignsFinalResponseWithSessionPreauthKeys",
                        "Server accepts NTLMv2 for a registered account, derives SMB 3.1.1 keys from the per-session preauth hash, and signs the final SESSION_SETUP response with AES-GMAC",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions());
                            PreauthIntegrityHashAccumulator preauth = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
                            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), preauth);
                            SecuritySessionSetupOutcome outcome = Authenticate(host, preauth, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                            TestAssertions.Equal(Smb2SessionFlags.EncryptData, outcome.Response!.SessionFlags, "Encryption is required for SMB 3.x by default, so SessionFlags must be SMB2_SESSION_FLAG_ENCRYPT_DATA.");
                            TestAssertions.True((outcome.ResponseHeader.Flags & Smb2HeaderFlags.Signed) != 0, "The final SESSION_SETUP response must be signed ([MS-SMB2] 3.3.5.5.3).");

                            SmbSessionKeySet keys = SmbSessionKeyDerivation.DeriveKeys(new SmbKeyDerivationInputs
                            {
                                SessionKey = outcome.ExportedSessionKey!,
                                FullSessionKey = outcome.ExportedSessionKey!,
                                Dialect = SmbDialect.Smb311,
                                CipherAlgorithmId = SmbCipherAlgorithmId.Aes128Gcm,
                                PreauthIntegrityHash = outcome.ExpectedPreauthHash!
                            });
                            byte[] response = (byte[])outcome.FinalResponseBytes.Clone();
                            byte[] signature = response.AsSpan(48, 16).ToArray();
                            Array.Clear(response, 48, 16);
                            IMessageSigner signer = MessageSignerFactory.Create(SigningAlgorithmId.AesGmac);
                            TestAssertions.True(
                                signer.Verify(response, keys.SigningKey, Smb2SigningNonce.BuildSmb311GmacNonce(FinalSessionSetupMessageId, isServerToClient: true), signature),
                                "The final response signature must verify with the AES-GMAC signing key derived from the session preauth hash.");

                            TestAssertions.True(host.TryGetSessionIdentity(outcome.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
                            TestAssertions.Equal(SecurityTestSupport.UserName, identity!.UserName, "Unexpected identity user.");
                            TestAssertions.Equal(SecurityTestSupport.UserDomain, identity.UserDomain, "Unexpected identity domain.");
                            TestAssertions.True(identity.HasSessionKey && !identity.IsGuest && !identity.IsAnonymous, "An authenticated user has a session key and is neither guest nor anonymous.");
                            TestAssertions.Equal(OpenCifsServerAuthenticationMechanism.SpnegoNtlm, identity.AuthenticationMechanism, "Unexpected mechanism.");
                        }),
                    Case(
                        "AcceptsResolverPasswordCredentialAndCarriesPrincipal",
                        "Server accepts a credential from IOpenCifsCredentialResolver, passes it the user, domain, and workstation, and carries the principal into the session identity",
                        () =>
                        {
                            SecurityDelegateCredentialResolver resolver = new SecurityDelegateCredentialResolver(async (request, token) =>
                            {
                                await Task.Yield();
                                return string.Equals(request.UserName, SecurityTestSupport.UserName, StringComparison.Ordinal)
                                    ? OpenCifsServerCredential.FromPassword(SecurityTestSupport.Password, Principal)
                                    : null;
                            });
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { CredentialResolver = resolver });
                            SecuritySessionSetupOutcome outcome = NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                            TestAssertions.True(resolver.Requests.TryDequeue(out OpenCifsServerCredentialRequest? request), "The resolver must be consulted.");
                            TestAssertions.Equal(SecurityTestSupport.UserName, request!.UserName, "Unexpected resolver user.");
                            TestAssertions.Equal(SecurityTestSupport.UserDomain, request.UserDomain, "Unexpected resolver domain.");
                            TestAssertions.Equal(string.Empty, request.Workstation, "Unexpected resolver workstation.");
                            TestAssertions.True(host.TryGetSessionIdentity(outcome.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
                            TestAssertions.Equal(Principal, identity!.Principal, "The resolver principal must reach the session identity.");
                        }),
                    Case(
                        "AcceptsResolverNtHashCredential",
                        "Server accepts a resolver credential given only as the NT one-way function value",
                        () =>
                        {
                            byte[] ntHash = OpenCifsServerCredential.ComputeNtHash(SecurityTestSupport.Password);
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions
                            {
                                CredentialResolver = new SecurityDelegateCredentialResolver((request, token) => Task.FromResult<OpenCifsServerCredential?>(OpenCifsServerCredential.FromNtHash(ntHash)))
                            });
                            TestAssertions.Equal(NtStatus.Success, NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_SUCCESS.");
                        }),
                    Case(
                        "RejectsResolverDeclineWithLogonFailure",
                        "Server answers STATUS_LOGON_FAILURE when the resolver declines the user",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions
                            {
                                CredentialResolver = new SecurityDelegateCredentialResolver((request, token) => Task.FromResult<OpenCifsServerCredential?>(null))
                            });
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.");
                        }),
                    Case(
                        "RejectsWrongPasswordAndUnknownUserWithIdenticalLogonFailure",
                        "Server answers a wrong password and an unknown user with the same STATUS_LOGON_FAILURE response, so the reply does not reveal whether the user exists",
                        () =>
                        {
                            SecuritySessionSetupOutcome wrongPassword = NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), SecurityTestSupport.UserName, "not-the-password", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            SecuritySessionSetupOutcome unknownUser = NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), "mallory", SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.LogonFailure, wrongPassword.Status, "Expected STATUS_LOGON_FAILURE for a wrong password.");
                            TestAssertions.Equal(NtStatus.LogonFailure, unknownUser.Status, "Expected STATUS_LOGON_FAILURE for an unknown user.");
                            TestAssertions.SequenceEqual(wrongPassword.FinalResponseBytes.AsSpan(64), unknownUser.FinalResponseBytes.AsSpan(64), "The two failure response bodies must be identical.");
                            TestAssertions.Equal(wrongPassword.ResponseHeader.Flags, unknownUser.ResponseHeader.Flags, "The two failure response headers must carry the same flags.");
                        }),
                    Case(
                        "RejectsResolverExceptionWithLogonFailureWithoutGuestFallback",
                        "Server answers STATUS_LOGON_FAILURE when the resolver throws, and does not fall back to guest even when unknown users map to guest",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions
                            {
                                CredentialResolver = new SecurityDelegateCredentialResolver((request, token) => throw new InvalidOperationException("directory unavailable")),
                                AllowGuest = true,
                                MapUnknownUsersToGuest = true,
                                RequireSigning = false,
                                RequireEncryptionForSmb3 = false
                            });
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.");
                        }),
                    Case(
                        "RejectsNtlmV1ResponseWithLogonFailure",
                        "Server refuses a 24-byte NTLMv1 NT response for a registered user with STATUS_LOGON_FAILURE",
                        () => TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV1, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.")),
                    Case(
                        "RejectsLmOnlyResponseWithLogonFailure",
                        "Server refuses an LM-only AUTHENTICATE (empty NT response) for a registered user with STATUS_LOGON_FAILURE",
                        () => TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.LmOnly, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.")),
                    Case(
                        "AcceptsGuestWithIsGuestFlagNoSessionKeyAndUnsignedResponse",
                        "Server with AllowGuest accepts the guest user with SMB2_SESSION_FLAG_IS_GUEST, no session key, and an unsigned final response",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(GuestOptions());
                            SecuritySessionSetupOutcome outcome = NegotiateAndAuthenticate(host, GuestName, "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                            TestAssertions.Equal(Smb2SessionFlags.IsGuest, outcome.Response!.SessionFlags, "Expected SMB2_SESSION_FLAG_IS_GUEST only.");
                            TestAssertions.True((outcome.ResponseHeader.Flags & Smb2HeaderFlags.Signed) == 0, "A guest session has no key, so the final response must not be signed.");
                            TestAssertions.SequenceEqual(new byte[16], outcome.FinalResponseBytes.AsSpan(48, 16), "The signature field must be zero.");
                            TestAssertions.True(host.TryGetSessionIdentity(outcome.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
                            TestAssertions.True(identity!.IsGuest && !identity.IsAnonymous && !identity.HasSessionKey, "Expected a keyless guest identity.");
                        }),
                    Case(
                        "RejectsGuestWhenServerRequiresSigningWithAccessDenied",
                        "Server refuses a guest session with STATUS_ACCESS_DENIED when RequireSigning is true ([MS-SMB2] 3.3.5.5.3)",
                        () =>
                        {
                            OpenCifsServerOptions options = GuestOptions();
                            options.RequireSigning = true;
                            TestAssertions.Equal(NtStatus.AccessDenied, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), GuestName, "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_ACCESS_DENIED.");
                        }),
                    Case(
                        "RejectsGuestWhenClientRequiresSigningWithAccessDenied",
                        "Server refuses a guest session with STATUS_ACCESS_DENIED when the client sets SMB2_NEGOTIATE_SIGNING_REQUIRED",
                        () => TestAssertions.Equal(NtStatus.AccessDenied, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(GuestOptions()), GuestName, "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled | Smb2SecurityMode.SigningRequired).Status, "Expected STATUS_ACCESS_DENIED.")),
                    Case(
                        "RejectsGuestWhenSmb3EncryptionIsRequiredWithAccessDenied",
                        "Server refuses a guest session with STATUS_ACCESS_DENIED when SMB 3.x encryption is required",
                        () =>
                        {
                            OpenCifsServerOptions options = GuestOptions();
                            options.RequireEncryptionForSmb3 = true;
                            TestAssertions.Equal(NtStatus.AccessDenied, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), GuestName, "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_ACCESS_DENIED.");
                        }),
                    Case(
                        "RejectsGuestUserNameWithLogonFailureWhenGuestIsDisabled",
                        "Server answers the guest user name with STATUS_LOGON_FAILURE when AllowGuest is false (the default)",
                        () =>
                        {
                            OpenCifsServerOptions options = GuestOptions();
                            options.AllowGuest = false;
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), GuestName, "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.");
                        }),
                    Case(
                        "AcceptsUnknownUserAsGuestOnlyWhenMappingIsEnabled",
                        "Server maps an unknown user to guest only with MapUnknownUsersToGuest, and never maps a known user with a wrong password",
                        () =>
                        {
                            OpenCifsServerOptions options = GuestOptions();
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), "mallory", "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Unknown users are refused without the mapping.");
                            options.MapUnknownUsersToGuest = true;
                            SecuritySessionSetupOutcome mapped = NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), "mallory", "anything", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, mapped.Status, "Expected the unknown user to map to guest.");
                            TestAssertions.Equal(Smb2SessionFlags.IsGuest, mapped.Response!.SessionFlags, "Expected SMB2_SESSION_FLAG_IS_GUEST.");
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), SecurityTestSupport.UserName, "not-the-password", SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "A known user with a wrong password must not become guest.");
                        }),
                    Case(
                        "AcceptsAnonymousWithIsNullFlagWhenAllowed",
                        "Server with AllowAnonymous accepts an anonymous AUTHENTICATE with SMB2_SESSION_FLAG_IS_NULL, no session key, and an unsigned final response",
                        () =>
                        {
                            OpenCifsServerOptions options = GuestOptions();
                            options.AllowGuest = false;
                            options.AllowAnonymous = true;
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(options);
                            SecuritySessionSetupOutcome outcome = NegotiateAndAuthenticate(host, string.Empty, string.Empty, SecurityNtlmResponseKind.Anonymous, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                            TestAssertions.Equal(Smb2SessionFlags.IsNull, outcome.Response!.SessionFlags, "Expected SMB2_SESSION_FLAG_IS_NULL only.");
                            TestAssertions.True((outcome.ResponseHeader.Flags & Smb2HeaderFlags.Signed) == 0, "An anonymous session has no key, so the final response must not be signed.");
                            TestAssertions.True(host.TryGetSessionIdentity(outcome.SessionId, out OpenCifsServerSessionIdentity? identity), "Expected a session identity.");
                            TestAssertions.True(identity!.IsAnonymous && !identity.IsGuest && !identity.HasSessionKey && identity.UserName.Length == 0, "Expected a keyless anonymous identity.");
                        }),
                    Case(
                        "RejectsAnonymousWithLogonFailureByDefault",
                        "Server answers an anonymous AUTHENTICATE with STATUS_LOGON_FAILURE when AllowAnonymous is false (the default), and with STATUS_ACCESS_DENIED when allowed but signing is required",
                        () =>
                        {
                            TestAssertions.Equal(NtStatus.LogonFailure, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(new OpenCifsServerOptions()), string.Empty, string.Empty, SecurityNtlmResponseKind.Anonymous, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_LOGON_FAILURE.");
                            OpenCifsServerOptions options = new OpenCifsServerOptions { AllowAnonymous = true };
                            TestAssertions.Equal(NtStatus.AccessDenied, NegotiateAndAuthenticate(SecurityTestSupport.CreateHost(options), string.Empty, string.Empty, SecurityNtlmResponseKind.Anonymous, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_ACCESS_DENIED.");
                        }),
                    Case(
                        "RejectsSessionSetupWhenEncryptionIsRequiredAndNoCipherIsCommonWithAccessDenied",
                        "Server refuses SESSION_SETUP with STATUS_ACCESS_DENIED when encryption is required and the SMB 3.1.1 negotiation found no common cipher ([MS-SMB2] 3.3.5.5)",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions());
                            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(new[] { (SmbCipherAlgorithmId)0x0099 }, AllSigning), new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512));
                            TestAssertions.Equal(NtStatus.AccessDenied, Authenticate(host, null, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled).Status, "Expected STATUS_ACCESS_DENIED.");
                        }),
                    Case(
                        "AcceptsUnencryptedSessionWhenNoCipherIsCommonAndEncryptionIsOptional",
                        "Server accepts SESSION_SETUP without SMB2_SESSION_FLAG_ENCRYPT_DATA when no cipher is common and encryption is not required",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions { RequireEncryptionForSmb3 = false });
                            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(new[] { (SmbCipherAlgorithmId)0x0099 }, AllSigning), null);
                            SecuritySessionSetupOutcome outcome = Authenticate(host, null, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                            TestAssertions.Equal(Smb2SessionFlags.None, outcome.Response!.SessionFlags, "Expected no session flags.");
                            TestAssertions.True((outcome.ResponseHeader.Flags & Smb2HeaderFlags.Signed) != 0, "The final response must still be signed.");
                        }),
                    Case(
                        "PassesIdentityToAuthenticatedSessionAndTreeConnectCallbacks",
                        "Server passes the same session identity to the authenticated-session and tree-connect callbacks",
                        () =>
                        {
                            OpenCifsServerSessionIdentity? sessionIdentity = null;
                            OpenCifsServerSessionIdentity? treeIdentity = null;
                            string sharePath = Path.Combine(Path.GetTempPath(), "ocifs-sec-" + Guid.NewGuid().ToString("N"));
                            OpenCifsServerOptions options = new OpenCifsServerOptions
                            {
                                RequestCallbacks = new OpenCifsServerRequestCallbacks
                                {
                                    AuthenticatedSessionCallback = context =>
                                    {
                                        sessionIdentity = context.Identity;
                                        return null;
                                    },
                                    TreeConnectCallback = context =>
                                    {
                                        treeIdentity = context.Identity;
                                        return null;
                                    }
                                }
                            };

                            try
                            {
                                OpenCifsServerHost host = SecurityTestSupport.CreateHost(options);
                                host.RegisterShare(new OpenCifsServerFileSystemShare { ShareName = SecurityTestSupport.ShareName, RootPath = sharePath, CreateRootIfMissing = true });
                                SecuritySessionSetupOutcome outcome = NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                                TestAssertions.Equal(NtStatus.Success, outcome.Status, "Expected STATUS_SUCCESS.");
                                OpenCifsServerTreeConnectResult tree = host.HandleTreeConnect(outcome.SessionId, new Smb2TreeConnectRequest { Path = "\\\\" + options.ServerName + "\\" + SecurityTestSupport.ShareName });
                                TestAssertions.Equal(NtStatus.Success, tree.Status, "Expected tree connect to succeed.");
                                TestAssertions.True(sessionIdentity != null && treeIdentity != null, "Both callbacks must receive an identity.");
                                TestAssertions.True(ReferenceEquals(sessionIdentity, treeIdentity), "Both callbacks must receive the same identity instance.");
                                TestAssertions.Equal(outcome.SessionId, treeIdentity!.SessionId, "Unexpected identity session id.");
                                TestAssertions.Equal(SecurityTestSupport.UserName, treeIdentity.UserName, "Unexpected identity user.");
                            }
                            finally
                            {
                                if (Directory.Exists(sharePath))
                                {
                                    Directory.Delete(sharePath, recursive: true);
                                }
                            }
                        }),
                    Case(
                        "RejectsSessionWithCallbackStatus",
                        "Server fails SESSION_SETUP with the status the authenticated-session callback returns and leaves no session identity",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions
                            {
                                RequestCallbacks = new OpenCifsServerRequestCallbacks { AuthenticatedSessionCallback = context => NtStatus.AccessDenied }
                            });
                            SecuritySessionSetupOutcome outcome = NegotiateAndAuthenticate(host, SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityNtlmResponseKind.NtlmV2, Smb2SecurityMode.SigningEnabled);
                            TestAssertions.Equal(NtStatus.AccessDenied, outcome.Status, "Expected the callback status.");
                            TestAssertions.False(host.TryGetSessionIdentity(outcome.SessionId, out OpenCifsServerSessionIdentity? _), "A refused session must have no identity.");
                        }),
                    Case(
                        "AcceptsSmb311PriorityFlagsInRequestHeaders",
                        "Server accepts SMB2_FLAGS_PRIORITY_MASK values in SMB 3.1.1 request headers, as smbclient sends them ([MS-SMB2] 2.2.1.2)",
                        () =>
                        {
                            OpenCifsServerHost host = SecurityTestSupport.CreateHost(new OpenCifsServerOptions());
                            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), null);
                            Smb2Header header = SecurityTestSupport.CreateHeader(Smb2Command.SessionSetup, 1, 0);
                            header.Flags = (Smb2HeaderFlags)0x00000050;
                            Smb2SessionSetupRequest request = Server.Tests.Shared.ServerTestSupport.CreateStandardInitialSessionSetupRequest(SecurityTestSupport.UserName, SecurityTestSupport.UserDomain);
                            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(header, request.ToByteArray()) }));
                            TestAssertions.Equal(NtStatus.MoreProcessingRequired, response.Entries[0].Header.Status, "A priority value of 5 must be accepted and ignored.");
                        }),
                    Case(
                        "CredentialApiComputesNtHashAndRejectsInvalidInput",
                        "Credential API computes the [MS-NLMP] NT one-way function, returns copies, and rejects invalid hashes, passwords, and user names",
                        () =>
                        {
                            TestAssertions.SequenceEqual(Convert.FromHexString("8846F7EAEE8FB117AD06BDD830B7586C"), OpenCifsServerCredential.ComputeNtHash("password"), "NTOWFv1(\"password\") is MD4 of the UTF-16LE password.");
                            OpenCifsServerCredential credential = OpenCifsServerCredential.FromPassword("password", Principal);
                            byte[] copy = credential.GetNtHash();
                            copy[0] ^= 0xFF;
                            TestAssertions.SequenceEqual(OpenCifsServerCredential.ComputeNtHash("password"), credential.GetNtHash(), "GetNtHash must return a copy.");
                            TestAssertions.Equal(Principal, credential.Principal, "Unexpected principal.");
                            TestAssertions.Throws<ArgumentOutOfRangeException>(() => OpenCifsServerCredential.FromNtHash(new byte[15]), "A 15-byte hash must be rejected.");
                            TestAssertions.Throws<ArgumentNullException>(() => OpenCifsServerCredential.FromPassword(null!), "A null password must be rejected.");

                            OpenCifsServerStaticCredentialResolver resolver = new OpenCifsServerStaticCredentialResolver();
                            TestAssertions.Throws<ArgumentNullException>(() => resolver.AddUser(" ", "pw"), "A whitespace user name must be rejected.");
                            resolver.AddUser(SecurityTestSupport.UserName, SecurityTestSupport.Password);
                            TestAssertions.True(resolver.Contains(SecurityTestSupport.UserName), "Expected the user to be registered.");
                            OpenCifsServerCredential? anyDomain = resolver.ResolveAsync(new OpenCifsServerCredentialRequest(SecurityTestSupport.UserName.ToUpperInvariant(), "OTHERDOMAIN", string.Empty)).AsTask().GetAwaiter().GetResult();
                            TestAssertions.True(anyDomain != null, "A user registered without a domain must match any domain, case-insensitively.");
                            TestAssertions.True(resolver.RemoveUser(SecurityTestSupport.UserName), "Expected the user to be removed.");
                            TestAssertions.Equal(0, resolver.Count, "Expected no users.");
                        })
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Action body)
        {
            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: token =>
                {
                    token.ThrowIfCancellationRequested();
                    body();
                    return Task.CompletedTask;
                });
        }

        private static OpenCifsServerOptions GuestOptions()
        {
            return new OpenCifsServerOptions
            {
                AllowGuest = true,
                RequireSigning = false,
                RequireEncryptionForSmb3 = false
            };
        }

        private static SecuritySessionSetupOutcome NegotiateAndAuthenticate(OpenCifsServerHost host, string userName, string password, SecurityNtlmResponseKind kind, Smb2SecurityMode securityMode)
        {
            PreauthIntegrityHashAccumulator preauth = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
            SecurityNtlmExchange.Negotiate(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning), preauth);
            return Authenticate(host, preauth, userName, password, kind, securityMode);
        }

        private static SecuritySessionSetupOutcome Authenticate(OpenCifsServerHost host, PreauthIntegrityHashAccumulator? preauth, string userName, string password, SecurityNtlmResponseKind kind, Smb2SecurityMode securityMode)
        {
            return SecurityNtlmExchange.Authenticate(host, preauth, userName, SecurityTestSupport.UserDomain, password, kind, securityMode);
        }
    }
}
