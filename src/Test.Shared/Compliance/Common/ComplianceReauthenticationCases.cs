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
    using OpenCIFS.Server.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Reauthentication of a Valid session ([MS-SMB2] 3.3.5.5 step 6, 3.3.5.5.2, 3.3.5.5.3): a new GSS exchange runs on
    /// the existing SessionId, the session keeps its keys, opens and tree connects when it succeeds, and is removed when
    /// it fails.
    /// </summary>
    internal static class ComplianceReauthenticationCases
    {
        private const string OtherUserName = "reauth-bob";
        private const string OtherPassword = "OtherPassword456!";
        private const string WrongPassword = "NotThePassword789!";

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

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            cases.Add(ComplianceCase.Create(dialect, "Reauth.SignedSessionKeepsKeysOpensAndTrees", "SESSION_SETUP on a Valid signed session reauthenticates it on the same SessionId: the MORE_PROCESSING_REQUIRED leg keeps the SessionId, the final response is signed with the existing signing key, and the session's open, tree connect and keys stay usable ([MS-SMB2] 3.3.5.5 step 6, 3.3.5.5.2, 3.3.5.5.3 steps 6, 7 and 12, 3.3.4.1.1)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                    TestAssertions.True(tree.Session.SigningRequired, "Setup: the session requires signing.");
                    ComplianceCreateResponse open = await tree.OpenAsync("reauth-signed.txt", token).ConfigureAwait(false);
                    byte[] data = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
                    await tree.WriteAsync(open, 0, data, token).ConfigureAwait(false);

                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First reauthentication leg");
                    TestAssertions.Equal(tree.Session.SessionId, first.Header.SessionId, "[MS-SMB2] 3.3.5.5.3: the MORE_PROCESSING_REQUIRED response carries Session.SessionId.");
                    AssertSignedWithSessionKey(first, "[MS-SMB2] 3.3.4.1.1: the response to a signed reauthentication leg is signed with Session.SigningKey.");

                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, ComplianceServer.Password, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, final, "Final reauthentication leg");
                    TestAssertions.Equal(tree.Session.SessionId, final.Header.SessionId, "[MS-SMB2] 3.3.5.5.3: the final response carries Session.SessionId.");
                    AssertSignedWithSessionKey(final, "[MS-SMB2] 3.3.5.5.3 step 12: the final response is signed with the existing Session.SigningKey, which a reauthentication does not regenerate (steps 6 and 7).");
                    TestAssertions.Equal(tree.Session.SessionFlags, ComplianceSessionSetupResponse.Parse(final.Body).SessionFlags, "The reauthenticated session keeps its SessionFlags.");

                    ComplianceMessage read = await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, (uint)data.Length), token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, read, "READ on the open from before the reauthentication");
                    AssertSignedWithSessionKey(read, "Responses after the reauthentication are signed with the same key.");
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE of the open from before the reauthentication");
                    ComplianceCreateResponse again = await tree.OpenAsync("reauth-signed-2.txt", token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(again, token).ConfigureAwait(false), "CREATE and CLOSE on the tree connect from before the reauthentication");
                }));

            cases.Add(ComplianceCase.Create(dialect, "Reauth.RawNtlm", "A reauthentication with raw NTLM tokens (no SPNEGO) runs on the existing SessionId and keeps the session usable ([MS-SMB2] 3.3.5.5.2, 3.3.5.5.3)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: true, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First raw NTLM reauthentication leg");
                    TestAssertions.Equal(tree.Session.SessionId, first.Header.SessionId, "The raw NTLM leg keeps Session.SessionId.");
                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, ComplianceServer.Password, rawNtlm: true, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, final, "Final raw NTLM reauthentication leg");
                    AssertSignedWithSessionKey(final, "The final response is signed with the existing Session.SigningKey.");
                    ComplianceCreateResponse open = await tree.OpenAsync("reauth-raw.txt", token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE after the raw NTLM reauthentication");
                }));

            cases.Add(ComplianceCase.Create(dialect, "Reauth.InProgressSessionStaysValid", "While a reauthentication of a Valid session is in progress the session stays Valid, so its other requests are processed as usual ([MS-SMB2] 3.3.5.5.2 sets Session.State to InProgress only for an Expired session; 3.3.5.2.9)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                    ComplianceCreateResponse open = await tree.OpenAsync("reauth-progress.txt", token).ConfigureAwait(false);
                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First reauthentication leg");

                    await tree.WriteAsync(open, 0, new byte[] { 9, 8, 7 }, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 3), token).ConfigureAwait(false), "READ while the reauthentication is in progress");
                    ComplianceAssert.Status(NtStatus.Success, await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()), token).ConfigureAwait(false), "ECHO while the reauthentication is in progress");
                    ComplianceCreateResponse during = await tree.OpenAsync("reauth-progress-2.txt", token).ConfigureAwait(false);

                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, ComplianceServer.Password, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, final, "Final reauthentication leg after the other requests");
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE of the open from before the reauthentication");
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(during, token).ConfigureAwait(false), "CLOSE of the open made during the reauthentication");
                }));

            cases.Add(ComplianceCase.Create(dialect, "Reauth.WrongPasswordRemovesSession", "A reauthentication whose authentication fails returns STATUS_LOGON_FAILURE and removes the session: its opens are closed, its tree connects freed, and later requests on it fail with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.5.3, 3.3.5.2.9)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                    ComplianceCreateResponse open = await tree.OpenAsync("reauth-fail.txt", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First reauthentication leg");
                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, WrongPassword, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.LogonFailure, final, "[MS-SMB2] 3.3.5.5.3: the authentication error is returned");

                    if (final.Header.IsSigned)
                    {
                        TestAssertions.True(final.SignatureValid == true, "A signed error response is signed with the key of the session it answers.");
                    }

                    ComplianceAssert.Error(NtStatus.UserSessionDeleted, await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 1), token).ConfigureAwait(false), dialect, "[MS-SMB2] 3.3.5.2.9: READ on the removed session");
                    ComplianceAssert.Error(NtStatus.UserSessionDeleted, await tree.CreateAsync("reauth-fail-2.txt", token).ConfigureAwait(false), dialect, "[MS-SMB2] 3.3.5.2.9: CREATE on the removed session");

                    await using ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    ComplianceMessage reopen = await other.CreateAsync("reauth-fail.txt", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, reopen, "[MS-SMB2] 3.3.5.5.3: the removed session's ShareNone open was closed, so another client opens the file");
                    await other.CloseAsync(ComplianceCreateResponse.Parse(reopen.Body), token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "Reauth.FailureCompletesPendingNotifyWithCleanup", "A failed reauthentication closes the session's opens as in 3.3.4.17, so a CHANGE_NOTIFY pending on one completes with STATUS_NOTIFY_CLEANUP ([MS-SMB2] 3.3.5.5.3, 3.3.5.10)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH", "STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                    ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("reauth-watch", token).ConfigureAwait(false);
                    ulong notifyId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000001U)), token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(notifyId, token, returnInterim: true).ConfigureAwait(false), "Interim response");
                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First reauthentication leg");
                    List<ComplianceMessage> others = new List<ComplianceMessage>();
                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, WrongPassword, rawNtlm: false, token, others).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.LogonFailure, final, "[MS-SMB2] 3.3.5.5.3: the authentication error is returned");
                    ComplianceMessage? cleanup = null;

                    for (int index = 0; index < others.Count; index++)
                    {
                        if (others[index].Header.MessageId == notifyId)
                        {
                            cleanup = others[index];
                        }
                    }

                    cleanup ??= await tree.Connection.ReceiveResponseAsync(notifyId, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.NotifyCleanup, cleanup, "CHANGE_NOTIFY pending when the reauthentication fails");
                }));

            cases.Add(ComplianceCase.Create(dialect, "Reauth.OtherUserKeepsSecurityContext", "A reauthentication with another user's valid credentials succeeds and the session keeps the security context it had: Session.SecurityContext is not NULL, so \"no changes are necessary\" and Session.UserName is unchanged ([MS-SMB2] 3.3.5.5.2, 3.3.5.5.3 step 3)",
                ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                async token =>
                {
                    List<string> treeConnectUsers = new List<string>();
                    OpenCifsServerStaticCredentialResolver resolver = new OpenCifsServerStaticCredentialResolver();
                    resolver.AddUser(OtherUserName, OtherPassword, ComplianceServer.UserDomain);
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(
                        dialect,
                        token,
                        options =>
                        {
                            options.RequireSigning = true;
                            options.CredentialResolver = resolver;
                            options.RequestCallbacks = new OpenCifsServerRequestCallbacks
                            {
                                TreeConnectCallback = context =>
                                {
                                    lock (treeConnectUsers)
                                    {
                                        treeConnectUsers.Add(context.Identity?.UserName ?? string.Empty);
                                    }

                                    return null;
                                }
                            };
                        }).ConfigureAwait(false);
                    ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First reauthentication leg");
                    ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, OtherUserName, OtherPassword, rawNtlm: false, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, final, "Reauthentication with another user's valid credentials");
                    AssertSignedWithSessionKey(final, "The final response is signed with the existing Session.SigningKey.");

                    ComplianceMessage treeConnect = await ComplianceSteps.TreeConnectAsync(tree.Connection, ComplianceServer.ShareName, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, treeConnect, "TREE_CONNECT after the reauthentication");
                    string[] users;

                    lock (treeConnectUsers)
                    {
                        users = treeConnectUsers.ToArray();
                    }

                    TestAssertions.Equal(2, users.Length, "Two TREE_CONNECTs reached the callback.");
                    TestAssertions.Equal(ComplianceServer.UserName, users[1], "[MS-SMB2] 3.3.5.5.3 step 3: the session still acts as the user that established it.");
                }));

            if (ComplianceDialects.IsSmb3(dialect))
            {
                cases.Add(ComplianceCase.Create(dialect, "Reauth.EncryptedSession", "On a session with Session.EncryptData the reauthentication legs are encrypted with the existing keys, the final response keeps SMB2_SESSION_FLAG_ENCRYPT_DATA, and the session stays usable ([MS-SMB2] 3.3.5.5.3 steps 10 and 11, 3.2.4.1.8)",
                    ComplianceCase.Ids("FEAT.SESSION.REAUTH"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        TestAssertions.True(tree.Session.EncryptData, "Setup: the session encrypts.");
                        ComplianceCreateResponse open = await tree.OpenAsync("reauth-encrypted.txt", token).ConfigureAwait(false);
                        ComplianceMessage first = await SendFirstLegAsync(tree, rawNtlm: false, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First encrypted reauthentication leg");
                        TestAssertions.True(first.WasEncrypted, "[MS-SMB2] 3.3.4.1.4: the response to an encrypted leg is encrypted.");
                        ComplianceMessage final = await SendAuthenticateLegAsync(tree, first, ComplianceServer.UserName, ComplianceServer.Password, rawNtlm: false, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, final, "Final encrypted reauthentication leg");
                        TestAssertions.True(final.WasEncrypted, "The final response is encrypted with the existing key.");
                        TestAssertions.True((ComplianceSessionSetupResponse.Parse(final.Body).SessionFlags & 0x0004) != 0, "[MS-SMB2] 3.3.5.5.3 step 10: SMB2_SESSION_FLAG_ENCRYPT_DATA is set.");
                        ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE of the open from before the reauthentication");
                    }));
            }

            return cases;
        }

        private static void AssertSignedWithSessionKey(ComplianceMessage response, string because)
        {
            TestAssertions.True(response.Header.IsSigned, because + " (SMB2_FLAGS_SIGNED is set)");
            TestAssertions.True(response.SignatureValid == true, because + " (the signature verifies with the session's existing signing key)");
        }

        private static byte[] NegotiateBytes()
        {
            NtlmNegotiateMessage negotiateMessage = new NtlmNegotiateMessage
            {
                Flags = ClientNtlmFlags,
                DomainName = ComplianceServer.UserDomain,
                Workstation = string.Empty
            };
            return negotiateMessage.ToByteArray();
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.2.3.1: the first SESSION_SETUP of a reauthentication carries the SessionId of the session,
        /// PreviousSessionId 0, and is signed when the session requires signing (3.2.4.1.1).
        /// </summary>
        private static async Task<ComplianceMessage> SendFirstLegAsync(ComplianceTreeContext tree, bool rawNtlm, CancellationToken token)
        {
            byte[] negotiateBytes = NegotiateBytes();
            byte[] securityBuffer = rawNtlm
                ? negotiateBytes
                : SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
                {
                    MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                    MechanismToken = negotiateBytes
                });
            return await SendLegAsync(tree, securityBuffer, token).ConfigureAwait(false);
        }

        private static async Task<ComplianceMessage> SendAuthenticateLegAsync(ComplianceTreeContext tree, ComplianceMessage challengeResponse, string userName, string password, bool rawNtlm, CancellationToken token, List<ComplianceMessage>? others = null)
        {
            byte[] challengeBuffer = ComplianceSessionSetupResponse.Parse(challengeResponse.Body).SecurityBuffer;
            byte[] challengeBytes = rawNtlm ? challengeBuffer : SpnegoTokenCodec.DecodeNegTokenResp(challengeBuffer).ResponseToken!;
            NtlmChallengeMessage challenge = NtlmChallengeMessage.ReadFrom(challengeBytes);
            NtlmV2ClientChallenge clientChallenge = new NtlmV2ClientChallenge
            {
                Timestamp = ServerTestSupport.TryGetChallengeTimestamp(challenge.TargetInfo, out ulong timestamp) ? timestamp : (ulong)DateTime.UtcNow.ToFileTimeUtc(),
                ClientChallenge = RandomNumberGenerator.GetBytes(8),
                AvPairs = ServerTestSupport.CloneAvPairs(challenge.TargetInfo),
                TrailingBytes = new byte[4]
            };
            NtlmV2ChallengeResponseSet responseSet = NtlmV2Authentication.CreateChallengeResponseSet(password, userName, ComplianceServer.UserDomain, challenge.ServerChallenge, clientChallenge);
            NtlmAuthenticateMessage authenticate = new NtlmAuthenticateMessage
            {
                Flags = challenge.Flags & ClientNtlmFlags,
                DomainName = ComplianceServer.UserDomain,
                UserName = userName,
                Workstation = string.Empty,
                NtChallengeResponse = responseSet.NtChallengeResponse.ToByteArray(),
                LmChallengeResponse = responseSet.LmChallengeResponse,
                IncludeMessageIntegrityCodeField = true
            };
            authenticate.MessageIntegrityCode = NtlmMessageIntegrityCode.Compute(responseSet.SessionBaseKey, NegotiateBytes(), challengeBytes, authenticate.ToByteArray(zeroMessageIntegrityCode: true));
            byte[] authenticateBytes = authenticate.ToByteArray();
            byte[] securityBuffer = rawNtlm
                ? authenticateBytes
                : SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { ResponseToken = authenticateBytes });
            return await SendLegAsync(tree, securityBuffer, token, others).ConfigureAwait(false);
        }

        private static async Task<ComplianceMessage> SendLegAsync(ComplianceTreeContext tree, byte[] securityBuffer, CancellationToken token, List<ComplianceMessage>? others = null)
        {
            ComplianceSession session = tree.Session;
            byte securityMode = session.SigningRequired ? (byte)(ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired) : (byte)ComplianceSteps.SigningEnabled;
            ComplianceRequest request = new ComplianceRequest(Smb2Command.SessionSetup, ComplianceRequests.SessionSetup(0, securityMode, 0, 0, securityBuffer))
            {
                SessionId = session.SessionId,
                Sign = session.SigningRequired && !session.EncryptData,
                Encrypt = session.EncryptData
            };
            ulong messageId = await tree.Connection.SendAsync(request, token).ConfigureAwait(false);
            return await tree.Connection.ReceiveResponseAsync(messageId, token, others: others).ConfigureAwait(false);
        }
    }
}
