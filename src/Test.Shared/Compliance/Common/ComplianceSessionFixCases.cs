namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Session behaviors the smbtorture conformance runs found out of line with [MS-SMB2]: an unsigned ECHO with
    /// SessionId 0 after LOGOFF (smb2.connect.connect, smb2.session.two_logoff), a durable open kept across LOGOFF
    /// (smb2.durable-open.reopen4), and a SESSION_SETUP naming a session of another connection
    /// (smb2.session.bind_negative_*), which is verified against the GlobalSessionTable.
    /// </summary>
    internal static class ComplianceSessionFixCases
    {
        private const byte SessionSetupFlagBinding = 0x01;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Echo.SessionZeroAfterLogoff", "After LOGOFF empties the connection's session table, an unsigned ECHO with SessionId 0 is answered with STATUS_SUCCESS and the connection stays usable ([MS-SMB2] 3.3.5.17 <406>)",
                    ComplianceCase.Ids("CMD.ECHO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Logoff, ComplianceRequests.Empty4(), 4, "LOGOFF", token).ConfigureAwait(false);

                        for (int attempt = 0; attempt < 2; attempt++)
                        {
                            ComplianceMessage echo = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { SessionId = 0, Sign = false }, token).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, echo, "ECHO with SessionId 0 after LOGOFF (attempt " + (attempt + 1) + ")");
                            ComplianceAssert.StructureSize(4, echo, "ECHO");
                        }
                    }),
                ComplianceCase.Create(dialect, "Durable.ReconnectAfterLogoff", "LOGOFF keeps a durable open for reconnect: a new session on the same connection reclaims it with DHnC ([MS-SMB2] 3.3.5.6, 3.3.5.9.7)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage created = await tree.CreateAsync("logoff-durable.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE with a batch oplock and DHnQ");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Logoff, ComplianceRequests.Empty4(), 4, "LOGOFF", token).ConfigureAwait(false);

                        ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(tree.Connection, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP of a new session");
                        ComplianceMessage treeConnect = await ComplianceSteps.TreeConnectAsync(tree.Connection, ComplianceServer.ShareName, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, treeConnect, "TREE_CONNECT on the new session");
                        uint treeId = treeConnect.Header.TreeId;

                        byte[] reconnectBody = ComplianceRequests.Create(
                            "logoff-durable.txt",
                            ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete,
                            ComplianceRequests.ShareAll,
                            ComplianceRequests.DispositionOpenIf,
                            ComplianceRequests.OptionNonDirectoryFile,
                            ComplianceRequests.AttributeNormal,
                            ComplianceRequests.OplockBatch,
                            ComplianceRequests.ImpersonationImpersonation,
                            new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) });
                        ComplianceMessage reconnect = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, reconnectBody) { TreeId = treeId }, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC reconnect after LOGOFF");
                        ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                        TestAssertions.Equal(open.PersistentFileId, reclaimed.PersistentFileId, "The reconnect reclaims the same open.");
                        ComplianceMessage close = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Close, ComplianceRequests.Close(reclaimed.PersistentFileId, reclaimed.VolatileFileId, 0)) { TreeId = treeId }, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, close, "CLOSE of the reclaimed open");
                    }),
                ComplianceCase.Create(dialect, "SessionSetup.SignedBindingOfAnotherConnection", "A signed SESSION_SETUP with SMB2_SESSION_FLAG_BINDING naming a session of another connection is verified with that session's key (GlobalSessionTable, [MS-SMB2] 3.3.5.2.4) and fails with STATUS_REQUEST_NOT_ACCEPTED on a server that is not multichannel capable, signed with the same key (3.3.5.5 step 4 <291>, 3.3.4.1.1)",
                    ComplianceCase.Ids("FEAT.MULTICHANNEL"),
                    async token =>
                    {
                        await BindFromSecondConnectionAsync(dialect, SessionSetupFlagBinding, NtStatus.RequestNotAccepted, "Signed binding from a second connection", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SessionSetup.SignedSetupOfAnotherConnectionsSession", "A signed SESSION_SETUP without SMB2_SESSION_FLAG_BINDING naming a session of another connection fails with STATUS_USER_SESSION_DELETED (3.3.5.5), signed with that session's key so the client can verify it",
                    ComplianceCase.Ids("STATUS.SESSION.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await BindFromSecondConnectionAsync(dialect, 0, NtStatus.UserSessionDeleted, "Signed SESSION_SETUP of another connection's session", token).ConfigureAwait(false);
                    }),
            };

            return cases;
        }

        private static async Task BindFromSecondConnectionAsync(SmbDialect dialect, byte flags, NtStatus expected, string because, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            await using ComplianceConnection first = await ComplianceFixtures.AuthenticatedAsync(server, dialect, token).ConfigureAwait(false);
            await using ComplianceConnection second = await ComplianceFixtures.NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
            ComplianceSession session = first.CurrentSession!;

            // The client signs with the session's key, as a client binding a channel does before it has a channel key.
            second.AddSession(session);
            byte[] body = ComplianceRequests.SessionSetup(flags, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken());
            ComplianceMessage response = await ComplianceFixtures.ExpectErrorAsync(second, new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = session.SessionId, Sign = true, Encrypt = false }, expected, dialect, because, token).ConfigureAwait(false);
            TestAssertions.True(response.Header.IsSigned, because + ": the response is signed.");
            TestAssertions.True(response.SignatureValid == true, because + ": the response signature verifies with the session's key.");

            // The session itself is untouched.
            ComplianceMessage echo = await first.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, echo, "ECHO on the first connection's session afterward");
        }
    }
}
