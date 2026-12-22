namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// SESSION_SETUP and LOGOFF ([MS-SMB2] 2.2.5 to 2.2.8, 3.3.5.5, 3.3.5.6) and session verification
    /// ([MS-SMB2] 3.3.5.2.9).
    /// </summary>
    internal static class ComplianceSessionCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "SessionSetup.ResponseFields", "SESSION_SETUP: the interim and final responses carry every field ([MS-SMB2] 2.2.6, 3.3.5.5.3)",
                    ComplianceCase.Ids("CMD.SESSION_SETUP"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
                        ComplianceSessionSetupOutcome outcome = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                        ComplianceAssert.ResponseHeader(outcome.First, Smb2Command.SessionSetup, outcome.First.Header.MessageId);
                        ComplianceAssert.Status(NtStatus.MoreProcessingRequired, outcome.First, "The first leg is answered with STATUS_MORE_PROCESSING_REQUIRED");
                        TestAssertions.True(outcome.First.Header.SessionId != 0 && outcome.First.Header.SessionId != ulong.MaxValue, "The interim response carries the new SessionId, not 0 or -1 ([MS-SMB2] 3.3.5.5.1).");
                        ComplianceSessionSetupResponse first = ComplianceSessionSetupResponse.Parse(outcome.First.Body);
                        TestAssertions.Equal((ushort)9, first.StructureSize, "SESSION_SETUP response StructureSize is 9 ([MS-SMB2] 2.2.6).");
                        TestAssertions.Equal((ushort)72, first.SecurityBufferOffset, "SecurityBufferOffset is 0x48, after the fixed part.");
                        TestAssertions.True(first.SecurityBufferLength > 0, "The interim response carries the NTLM CHALLENGE token.");
                        ComplianceAssert.Status(NtStatus.Success, outcome.Final, "The second leg completes the session");
                        TestAssertions.Equal(outcome.First.Header.SessionId, outcome.Final.Header.SessionId, "The final response keeps the SessionId.");
                        ComplianceSessionSetupResponse final = ComplianceSessionSetupResponse.Parse(outcome.Final.Body);
                        TestAssertions.Equal((ushort)9, final.StructureSize, "SESSION_SETUP response StructureSize is 9 ([MS-SMB2] 2.2.6).");
                        TestAssertions.Equal((ushort)0, (ushort)(final.SessionFlags & 0x0003), "SessionFlags has neither IS_GUEST nor IS_NULL for an authenticated user.");

                        if (dialect == SmbDialect.Smb311)
                        {
                            TestAssertions.True(outcome.Final.Header.IsSigned, "The final 3.1.1 SESSION_SETUP response is signed ([MS-SMB2] 3.3.5.5.3).");
                        }

                        if (outcome.Final.Header.IsSigned)
                        {
                            TestAssertions.True(outcome.FinalSignatureValid == true, "The final SESSION_SETUP signature verifies with the session's signing key ([MS-SMB2] 3.1.4.1).");
                        }
                    }),
                ComplianceCase.Create(dialect, "SessionSetup.LogonFailure", "SESSION_SETUP with a wrong password fails with STATUS_LOGON_FAILURE ([MS-SMB2] 3.3.5.5.3)",
                    ComplianceCase.Ids("STATUS.SESSION_SETUP.LOGON_FAILURE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
                        ComplianceSessionSetupOutcome outcome = await ComplianceSteps.SessionSetupAsync(connection, token, password: "wrong-password").ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.LogonFailure, outcome.Final, dialect, "A wrong password");
                    }),
                ComplianceCase.Create(dialect, "SessionSetup.UnknownSession", "SESSION_SETUP naming a SessionId that is not in the session table fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.5)",
                    ComplianceCase.Ids("STATUS.SESSION_SETUP.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken());
                        await ComplianceFixtures.ExpectErrorAsync(connection, new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = 0x0000123400005678UL, Sign = false }, NtStatus.UserSessionDeleted, dialect, "An unknown SessionId", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SessionSetup.StructureSize", "SESSION_SETUP with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.SESSION_SETUP"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken(), structureSize: 24);
                        await ComplianceFixtures.ExpectErrorAsync(connection, new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = 0, Sign = false }, NtStatus.InvalidParameter, dialect, "StructureSize 24 instead of 25", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Logoff.ResponseAndSessionGone", "LOGOFF succeeds with StructureSize 4 and the session is gone afterward ([MS-SMB2] 2.2.8, 3.3.5.6)",
                    ComplianceCase.Ids("CMD.LOGOFF", "STATUS.SESSION.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage logoff = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Logoff, ComplianceRequests.Empty4(), 4, "LOGOFF", token).ConfigureAwait(false);
                        TestAssertions.Equal(tree.Session.SessionId, logoff.Header.SessionId, "The response names the session that was logged off.");
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(logoff.Body, 2, "Reserved"), "LOGOFF response Reserved is 0.");
                        ComplianceMessage after = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create("after.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null)) { TreeId = tree.TreeId, Sign = false }, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.UserSessionDeleted, after, dialect, "A request on the logged-off session ([MS-SMB2] 3.3.5.2.9)");
                    }),
                ComplianceCase.Create(dialect, "Logoff.UnknownSession", "LOGOFF of a session that is not found fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.9, 3.3.5.6)",
                    ComplianceCase.Ids("STATUS.LOGOFF.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.AuthenticatedAsync(server, dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(connection, new ComplianceRequest(Smb2Command.Logoff, ComplianceRequests.Empty4()) { SessionId = 0x00000BAD00000BADUL, Sign = false }, NtStatus.UserSessionDeleted, dialect, "LOGOFF of an unknown SessionId", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Session.UnknownSessionId", "A request naming an unknown SessionId fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.9)",
                    ComplianceCase.Ids("STATUS.SESSION.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName));
                        request.SessionId = tree.Session.SessionId + 1000;
                        request.Sign = false;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.UserSessionDeleted, dialect, "TREE_CONNECT on an unknown SessionId", token).ConfigureAwait(false);
                    })
            };

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "SessionSetup.BindingNotAccepted", "SESSION_SETUP with SMB2_SESSION_FLAG_BINDING fails with STATUS_REQUEST_NOT_ACCEPTED on a server that is not multichannel capable ([MS-SMB2] 3.3.5.5)",
                    ComplianceCase.Ids("FEAT.MULTICHANNEL"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection first = await ComplianceFixtures.AuthenticatedAsync(server, dialect, token).ConfigureAwait(false);
                        await using ComplianceConnection second = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.SessionSetup(0x01, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken());
                        await ComplianceFixtures.ExpectErrorAsync(second, new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = first.CurrentSession!.SessionId, Sign = false }, NtStatus.RequestNotAccepted, dialect, "Binding on a server whose IsMultiChannelCapable is FALSE", token).ConfigureAwait(false);
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "SessionSetup.BindingNotAccepted", "SESSION_SETUP with SMB2_SESSION_FLAG_BINDING on a 2.x connection fails with STATUS_REQUEST_NOT_ACCEPTED ([MS-SMB2] 3.3.5.5)",
                    ComplianceCase.Ids("FEAT.MULTICHANNEL"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection first = await ComplianceFixtures.AuthenticatedAsync(server, dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.SessionSetup(0x01, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken());
                        await ComplianceFixtures.ExpectErrorAsync(first, new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = first.CurrentSession!.SessionId, Sign = false }, NtStatus.RequestNotAccepted, dialect, "Binding on a 2.x connection", token).ConfigureAwait(false);
                    }));
            }

            return cases;
        }
    }
}
