namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// FileIds, TreeIds and SessionIds are capabilities of the session, tree connect and connection that received them:
    /// presented anywhere else, guessed, or used after CLOSE, TREE_DISCONNECT or LOGOFF they fail with the status the
    /// command's section of [MS-SMB2] 3.3.5 names, and a durable reconnect or a server-side copy cannot hand one
    /// user's open to another. Opens without write access cannot change the file through any write path.
    /// </summary>
    internal static class HardeningHandleIsolationSuite
    {
        internal const string SuiteId = "Hardening-HandleIsolation";

        private const string OtherUserName = "mallory";
        private const string OtherPassword = "Mallory-Password-1";
        private const uint FsctlSrvEnumerateSnapshots = 0x00144064U;
        private const uint FsctlSrvRequestResumeKey = 0x00140078U;
        private const uint FsctlSrvCopyChunk = 0x001440F2U;
        private const uint FsctlSrvCopyChunkWrite = 0x001480F2U;
        private const uint FsctlSetSparse = 0x000900C4U;
        private const uint FsctlSetZeroData = 0x000980C8U;
        private const uint FsctlSetReparsePoint = 0x000900A4U;
        private const uint FsctlSetObjectId = 0x00090098U;
        private const uint FsctlDeleteReparsePoint = 0x000900ACU;
        private const uint FileNotifyChangeFileName = 0x00000001U;

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "FileIds, TreeIds and SessionIds work only where they were issued",
                cases: new List<TestCaseDescriptor>
                {
                    Case("FileId.OtherSessionSameConnection", "Another session's FileId, with that session's own tree, fails every handle command with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.10 to 3.3.5.21: Session.OpenTable)", OtherSessionAsync),
                    Case("FileId.OtherTreeSameSession", "A FileId opened on one tree connect fails on another tree connect of the same session with STATUS_FILE_CLOSED", OtherTreeAsync),
                    Case("FileId.OtherConnection", "A FileId from another connection fails with STATUS_FILE_CLOSED; that connection's SessionId fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.9)", OtherConnectionAsync),
                    Case("FileId.AfterClose", "After CLOSE, the FileId fails every handle command with STATUS_FILE_CLOSED, including a second CLOSE", AfterCloseAsync),
                    Case("FileId.Guessed", "A persistent FileId off by one with the right volatile FileId, and the reverse, fail with STATUS_FILE_CLOSED; the true pair still works", GuessedAsync),
                    Case("TreeId.OtherSession", "Another session's TreeId fails CREATE and handle commands with STATUS_NETWORK_NAME_DELETED ([MS-SMB2] 3.3.5.2.11)", TreeOtherSessionAsync),
                    Case("TreeId.AfterDisconnect", "After TREE_DISCONNECT the TreeId fails CREATE and every handle command with STATUS_NETWORK_NAME_DELETED", TreeAfterDisconnectAsync),
                    Case("SessionId.AfterLogoff", "After LOGOFF the SessionId fails TREE_CONNECT, CREATE and every handle command with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.9)", AfterLogoffAsync),
                    Case("Durable.V1OtherUser", "DHnC of another user's durable open fails with STATUS_ACCESS_DENIED and leaves the open for its owner ([MS-SMB2] 3.3.5.9.7 step 8)", DurableV1OtherUserAsync),
                    Case("Durable.V2OtherUser", "DH2C of another user's durable open with its CreateGuid fails with STATUS_ACCESS_DENIED, with another CreateGuid STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.12)", DurableV2OtherUserAsync),
                    Case("CopyChunk.ForeignResumeKey", "FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE with a resume key built from another session's FileId copy nothing ([MS-SMB2] 3.3.5.15.6)", CopyChunkAsync),
                    Case("Access.ReadOnlyOpenWritePaths", "An open without write, attribute-write or DELETE access fails WRITE and SET_INFO EndOfFile, Allocation, Basic, Rename and Disposition with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.13, 3.3.5.21.1) and FSCTL_SET_* changes nothing", ReadOnlyOpenAsync),
                    Case("Access.AttributesOnlyOpen", "An open with only FILE_READ_ATTRIBUTES fails READ and WRITE with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.12, 3.3.5.13); LOCK has no access check ([MS-FSA] 2.1.5.8) and is granted", AttributesOnlyAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "hardening", "handles" });
        }

        private static void AddOtherUser(OpenCifsServerOptions options)
        {
            OpenCifsServerStaticCredentialResolver resolver = new OpenCifsServerStaticCredentialResolver();
            resolver.AddUser(OtherUserName, OtherPassword, ComplianceServer.UserDomain);
            options.CredentialResolver = resolver;
        }

        private static Task<ComplianceMessage> SendAsync(ComplianceConnection connection, Smb2Command command, byte[] body, ulong sessionId, uint treeId, CancellationToken token)
        {
            return connection.ExchangeAsync(new ComplianceRequest(command, body) { SessionId = sessionId, TreeId = treeId }, token);
        }

        /// <summary>
        /// Send every handle command [MS-SMB2] 3.3.5 defines with the given FileId, SessionId and TreeId and expect
        /// <paramref name="expected" /> from each. The directory FileId is used for QUERY_DIRECTORY and
        /// CHANGE_NOTIFY.
        /// </summary>
        private static async Task ExpectHandleCommandsAsync(ComplianceConnection connection, ulong sessionId, uint treeId, ulong persistent, ulong volatileId, ulong directoryPersistent, ulong directoryVolatile, NtStatus expected, string context, CancellationToken token, bool includeClose = true)
        {
            List<string> labels = new List<string>();
            List<Smb2Command> commands = new List<Smb2Command>();
            List<byte[]> bodies = new List<byte[]>();

            labels.Add("READ (3.3.5.12)");
            commands.Add(Smb2Command.Read);
            bodies.Add(ComplianceRequests.Read(persistent, volatileId, 0, 16));
            labels.Add("WRITE (3.3.5.13)");
            commands.Add(Smb2Command.Write);
            bodies.Add(ComplianceRequests.Write(persistent, volatileId, 0, Encoding.ASCII.GetBytes("forged")));
            labels.Add("FLUSH (3.3.5.11)");
            commands.Add(Smb2Command.Flush);
            bodies.Add(ComplianceRequests.Flush(persistent, volatileId));
            labels.Add("LOCK (3.3.5.14)");
            commands.Add(Smb2Command.Lock);
            bodies.Add(ComplianceRequests.Lock(persistent, volatileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 1, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately) }));
            labels.Add("IOCTL (3.3.5.15)");
            commands.Add(Smb2Command.Ioctl);
            bodies.Add(ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, persistent, volatileId, Array.Empty<byte>(), 64));
            labels.Add("QUERY_INFO (3.3.5.20)");
            commands.Add(Smb2Command.QueryInfo);
            bodies.Add(ComplianceRequests.QueryInfo(HardeningPathSupport.InfoTypeFile, HardeningPathSupport.FileStandardInformationClass, persistent, volatileId, 1024));
            labels.Add("SET_INFO (3.3.5.21)");
            commands.Add(Smb2Command.SetInfo);
            bodies.Add(ComplianceRequests.SetInfo(HardeningPathSupport.InfoTypeFile, HardeningPathSupport.FileEndOfFileInformationClass, persistent, volatileId, BitConverter.GetBytes(0L)));
            labels.Add("QUERY_DIRECTORY (3.3.5.18)");
            commands.Add(Smb2Command.QueryDirectory);
            bodies.Add(ComplianceRequests.QueryDirectory(directoryPersistent, directoryVolatile, HardeningPathSupport.FileNamesInformationClass, HardeningPathSupport.QueryDirectoryRestartScans, "*", 4096));
            labels.Add("CHANGE_NOTIFY (3.3.5.19)");
            commands.Add(Smb2Command.ChangeNotify);
            bodies.Add(ComplianceRequests.ChangeNotify(directoryPersistent, directoryVolatile, 0, 4096, FileNotifyChangeFileName));

            if (includeClose)
            {
                labels.Add("CLOSE (3.3.5.10)");
                commands.Add(Smb2Command.Close);
                bodies.Add(ComplianceRequests.Close(persistent, volatileId));
                labels.Add("CLOSE of the directory (3.3.5.10)");
                commands.Add(Smb2Command.Close);
                bodies.Add(ComplianceRequests.Close(directoryPersistent, directoryVolatile));
            }

            for (int index = 0; index < commands.Count; index++)
            {
                ComplianceMessage response = await SendAsync(connection, commands[index], bodies[index], sessionId, treeId, token).ConfigureAwait(false);
                ComplianceAssert.Status(expected, response, context + ": " + labels[index]);
            }
        }

        private static async Task<ComplianceCreateResponse> SeedAsync(ComplianceTreeContext tree, string fileName, string directoryName, CancellationToken token)
        {
            await tree.SeedFileAsync(fileName, Encoding.ASCII.GetBytes("victim data"), token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await tree.OpenDirectoryAsync(directoryName, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            return directory;
        }

        private static async Task VictimIntactAsync(ComplianceTreeContext tree, string fileName, CancellationToken token)
        {
            ComplianceCreateResponse open = await tree.OpenAsync(fileName, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            byte[] data = await HardeningPathSupport.ReadAsync(tree, open, 64, token).ConfigureAwait(false);
            TestAssertions.Equal("victim data", Encoding.ASCII.GetString(data), "The victim's file is unchanged.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE of the check open");
        }

        private static async Task OtherSessionAsync(CancellationToken token)
        {
            await using ComplianceTreeContext victim = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(victim, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await victim.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);

            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(victim.Connection, token, OtherUserName, OtherPassword).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP of the other user on the same connection");
            ulong attackerSession = setup.Session!.SessionId;
            ComplianceMessage tree = await SendAsync(victim.Connection, Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName), attackerSession, 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, tree, "TREE_CONNECT of the other session");

            await ExpectHandleCommandsAsync(victim.Connection, attackerSession, tree.Header.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "Other session, own tree", token).ConfigureAwait(false);

            // The same user in a second session gets no further.
            ComplianceSessionSetupOutcome sameUser = await ComplianceSteps.SessionSetupAsync(victim.Connection, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, sameUser.Final, "SESSION_SETUP of a second session of the same user");
            ComplianceMessage sameUserTree = await SendAsync(victim.Connection, Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName), sameUser.Session!.SessionId, 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, sameUserTree, "TREE_CONNECT of the second session");
            await ExpectHandleCommandsAsync(victim.Connection, sameUser.Session.SessionId, sameUserTree.Header.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "Same user, other session", token).ConfigureAwait(false);

            ComplianceMessage stillOpen = await SendAsync(victim.Connection, Smb2Command.Read, ComplianceRequests.Read(file.PersistentFileId, file.VolatileFileId, 0, 16), victim.Session.SessionId, victim.TreeId, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, stillOpen, "The victim's own READ still works");
            await SendAsync(victim.Connection, Smb2Command.Close, ComplianceRequests.Close(file.PersistentFileId, file.VolatileFileId), victim.Session.SessionId, victim.TreeId, token).ConfigureAwait(false);
            await SendAsync(victim.Connection, Smb2Command.Close, ComplianceRequests.Close(directory.PersistentFileId, directory.VolatileFileId), victim.Session.SessionId, victim.TreeId, token).ConfigureAwait(false);
            victim.Connection.AddSession(victim.Session);
            await VictimIntactAsync(victim, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task OtherTreeAsync(CancellationToken token)
        {
            await using ComplianceTreeContext victim = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(victim, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await victim.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceMessage secondTree = await SendAsync(victim.Connection, Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName), victim.Session.SessionId, 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, secondTree, "Second TREE_CONNECT of the session");
            TestAssertions.True(secondTree.Header.TreeId != victim.TreeId, "The second tree connect has its own TreeId.");
            await ExpectHandleCommandsAsync(victim.Connection, victim.Session.SessionId, secondTree.Header.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "Same session, other tree", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(file, token).ConfigureAwait(false), "CLOSE on the open's own tree");
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(directory, token).ConfigureAwait(false), "CLOSE of the directory on its own tree");
            await VictimIntactAsync(victim, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task OtherConnectionAsync(CancellationToken token)
        {
            await using ComplianceTreeContext victim = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(victim, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await victim.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            await using ComplianceTreeContext attacker = await victim.OpenPeerAsync(token, null, OtherUserName, OtherPassword).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(attacker.Connection, attacker.Session.SessionId, attacker.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "Other connection, own session and tree", token).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(attacker.Connection, victim.Session.SessionId, victim.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.UserSessionDeleted, "Other connection, the victim's SessionId and TreeId", token).ConfigureAwait(false);
            ComplianceMessage create = await SendAsync(attacker.Connection, Smb2Command.Create, ComplianceRequests.Create("victim.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile), victim.Session.SessionId, victim.TreeId, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.UserSessionDeleted, create, "CREATE on another connection with the victim's SessionId");
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(file, token).ConfigureAwait(false), "The victim's CLOSE");
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(directory, token).ConfigureAwait(false), "The victim's directory CLOSE");
            await VictimIntactAsync(victim, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task AfterCloseAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(tree, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await tree.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(file, token).ConfigureAwait(false), "CLOSE of the file");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(directory, token).ConfigureAwait(false), "CLOSE of the directory");
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "After CLOSE", token).ConfigureAwait(false);
            await VictimIntactAsync(tree, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task GuessedAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(tree, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await tree.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceCreateResponse other = await tree.OpenAsync("other.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId + 1, file.VolatileFileId, directory.PersistentFileId + 1, directory.VolatileFileId, NtStatus.FileClosed, "Persistent FileId plus one", token, includeClose: false).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId, file.VolatileFileId + 1000, directory.PersistentFileId, directory.VolatileFileId + 1000, NtStatus.FileClosed, "Volatile FileId plus 1000", token, includeClose: false).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, other.PersistentFileId, file.VolatileFileId, other.PersistentFileId, directory.VolatileFileId, NtStatus.FileClosed, "Another open's persistent FileId with this open's volatile FileId", token, includeClose: false).ConfigureAwait(false);
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId, other.VolatileFileId, directory.PersistentFileId, other.VolatileFileId, NtStatus.FileClosed, "This open's persistent FileId with another open's volatile FileId", token, includeClose: false).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(file, token).ConfigureAwait(false), "The true FileId pair still closes the file");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(directory, token).ConfigureAwait(false), "The true FileId pair still closes the directory");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(other, token).ConfigureAwait(false), "CLOSE of the other open");
            await VictimIntactAsync(tree, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task TreeOtherSessionAsync(CancellationToken token)
        {
            await using ComplianceTreeContext victim = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(victim, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await victim.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(victim.Connection, token, OtherUserName, OtherPassword).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP of the other user");
            ulong attackerSession = setup.Session!.SessionId;
            ComplianceMessage create = await SendAsync(victim.Connection, Smb2Command.Create, ComplianceRequests.Create("victim.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile), attackerSession, victim.TreeId, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.NetworkNameDeleted, create, "CREATE with another session's TreeId");
            await ExpectHandleCommandsAsync(victim.Connection, attackerSession, victim.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.NetworkNameDeleted, "Another session's TreeId and FileId", token).ConfigureAwait(false);
            victim.Connection.AddSession(victim.Session);
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(file, token).ConfigureAwait(false), "The victim's CLOSE");
            ComplianceAssert.Status(NtStatus.Success, await victim.CloseAsync(directory, token).ConfigureAwait(false), "The victim's directory CLOSE");
            await VictimIntactAsync(victim, "victim.txt", token).ConfigureAwait(false);
        }

        private static async Task TreeAfterDisconnectAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(tree, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await tree.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.TreeDisconnect, ComplianceRequests.Empty4(), token).ConfigureAwait(false), "TREE_DISCONNECT");
            ComplianceMessage create = await tree.CreateAsync("victim.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.NetworkNameDeleted, create, "CREATE on the disconnected tree");
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.NetworkNameDeleted, "After TREE_DISCONNECT", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.NetworkNameDeleted, await tree.ExchangeAsync(Smb2Command.TreeDisconnect, ComplianceRequests.Empty4(), token).ConfigureAwait(false), "A second TREE_DISCONNECT");
        }

        private static async Task AfterLogoffAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await SeedAsync(tree, "victim.txt", "victimdir", token).ConfigureAwait(false);
            ComplianceCreateResponse file = await tree.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.Logoff, ComplianceRequests.Empty4(), token).ConfigureAwait(false), "LOGOFF");
            ComplianceMessage treeConnect = await SendAsync(tree.Connection, Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName), tree.Session.SessionId, 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.UserSessionDeleted, treeConnect, "TREE_CONNECT after LOGOFF");
            ComplianceMessage create = await tree.CreateAsync("victim.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.UserSessionDeleted, create, "CREATE after LOGOFF");
            await ExpectHandleCommandsAsync(tree.Connection, tree.Session.SessionId, tree.TreeId, file.PersistentFileId, file.VolatileFileId, directory.PersistentFileId, directory.VolatileFileId, NtStatus.UserSessionDeleted, "After LOGOFF", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.UserSessionDeleted, await tree.ExchangeAsync(Smb2Command.Logoff, ComplianceRequests.Empty4(), token).ConfigureAwait(false), "A second LOGOFF");
        }

        private static async Task DurableV1OtherUserAsync(CancellationToken token)
        {
            ComplianceTreeContext owner = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);

            try
            {
                Guid ownerGuid = owner.Connection.ClientGuid;
                ComplianceMessage created = await owner.CreateAsync("durable.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE (DHnQ with a batch oplock)");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.True(open.FindContext("DHnQ") != null, "The durable handle was granted.");
                await owner.Connection.DisposeAsync().ConfigureAwait(false);
                await Task.Delay(200, token).ConfigureAwait(false);

                await using (ComplianceTreeContext attacker = await owner.OpenPeerAsync(token, ownerGuid, OtherUserName, OtherPassword).ConfigureAwait(false))
                {
                    ComplianceMessage reconnect = await attacker.CreateAsync("durable.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.AccessDenied, reconnect, "DHnC by another user");
                }

                await using (ComplianceTreeContext again = await owner.OpenPeerAsync(token, ownerGuid).ConfigureAwait(false))
                {
                    ComplianceMessage reconnect = await again.CreateAsync("durable.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC by the owner after the refused attempt");
                    await again.CloseAsync(ComplianceCreateResponse.Parse(reconnect.Body), token).ConfigureAwait(false);
                }
            }
            finally
            {
                await owner.Server.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task DurableV2OtherUserAsync(CancellationToken token)
        {
            ComplianceTreeContext owner = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);

            try
            {
                Guid ownerGuid = owner.Connection.ClientGuid;
                Guid createGuid = Guid.NewGuid();
                ComplianceMessage created = await owner.CreateAsync("durable2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(createGuid, 60000, 0) }).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE (DH2Q with a batch oplock)");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.True(open.FindContext("DH2Q") != null, "The durable handle was granted.");
                await owner.Connection.DisposeAsync().ConfigureAwait(false);
                await Task.Delay(200, token).ConfigureAwait(false);

                await using (ComplianceTreeContext attacker = await owner.OpenPeerAsync(token, ownerGuid, OtherUserName, OtherPassword).ConfigureAwait(false))
                {
                    ComplianceMessage guessed = await attacker.CreateAsync("durable2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, Guid.NewGuid(), 0) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.ObjectNameNotFound, guessed, "DH2C by another user with another CreateGuid");
                    ComplianceMessage stolen = await attacker.CreateAsync("durable2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.AccessDenied, stolen, "DH2C by another user with the owner's CreateGuid");
                }

                await using (ComplianceTreeContext again = await owner.OpenPeerAsync(token, ownerGuid).ConfigureAwait(false))
                {
                    ComplianceMessage reconnect = await again.CreateAsync("durable2.txt", token, desiredAccess: 0, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, reconnect, "DH2C by the owner after the refused attempts");
                    await again.CloseAsync(ComplianceCreateResponse.Parse(reconnect.Body), token).ConfigureAwait(false);
                }
            }
            finally
            {
                await owner.Server.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static byte[] CopyChunkInput(byte[] resumeKey, uint length)
        {
            // SRV_COPYCHUNK_COPY ([MS-SMB2] 2.2.31.1): SourceKey (24), ChunkCount, Reserved, then SRV_COPYCHUNK entries.
            byte[] input = new byte[32 + 24];
            resumeKey.AsSpan(0, Math.Min(24, resumeKey.Length)).CopyTo(input);
            BitConverter.GetBytes(1U).CopyTo(input, 24);
            BitConverter.GetBytes(0UL).CopyTo(input, 32);
            BitConverter.GetBytes(0UL).CopyTo(input, 40);
            BitConverter.GetBytes(length).CopyTo(input, 48);
            return input;
        }

        private static async Task CopyChunkAsync(CancellationToken token)
        {
            await using ComplianceTreeContext victim = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, AddOtherUser).ConfigureAwait(false);
            await victim.SeedFileAsync("victim.txt", Encoding.ASCII.GetBytes("victim data"), token).ConfigureAwait(false);
            ComplianceCreateResponse source = await victim.OpenAsync("victim.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceMessage victimKey = await victim.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvRequestResumeKey, source.PersistentFileId, source.VolatileFileId, Array.Empty<byte>(), 32), token).ConfigureAwait(false);
            byte[] resumeKey = new byte[24];

            if (victimKey.Status == NtStatus.Success)
            {
                // A server that issues resume keys: the attacker is handed the victim's exact key.
                uint outputOffset = ComplianceReader.U32(victimKey.Body, 32, "OutputOffset");
                ComplianceReader.Slice(victimKey.Body, (int)outputOffset - ComplianceHeader.Size, 24, "ResumeKey").CopyTo(resumeKey, 0);
            }
            else
            {
                // Otherwise the most a client could guess: the victim's FileId as the key.
                BitConverter.GetBytes(source.PersistentFileId).CopyTo(resumeKey, 0);
                BitConverter.GetBytes(source.VolatileFileId).CopyTo(resumeKey, 8);
            }

            await using ComplianceTreeContext attacker = await victim.OpenPeerAsync(token, null, OtherUserName, OtherPassword).ConfigureAwait(false);
            ComplianceCreateResponse target = await attacker.OpenAsync("attacker.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
            uint[] codes = new uint[] { FsctlSrvCopyChunk, FsctlSrvCopyChunkWrite };

            for (int index = 0; index < codes.Length; index++)
            {
                ComplianceMessage copy = await attacker.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(codes[index], target.PersistentFileId, target.VolatileFileId, CopyChunkInput(resumeKey, 11), 12), token).ConfigureAwait(false);
                HardeningPathSupport.NotSuccess(copy, "Server-side copy 0x" + codes[index].ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + " from another session's file fails");
            }

            byte[] data = await HardeningPathSupport.ReadAsync(attacker, target, 64, token).ConfigureAwait(false);
            TestAssertions.Equal(0, data.Length, "Nothing was copied into the attacker's file.");
            await attacker.CloseAsync(target, token).ConfigureAwait(false);
            await victim.CloseAsync(source, token).ConfigureAwait(false);
        }

        private static async Task ReadOnlyOpenAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            await tree.SeedFileAsync("victim.txt", Encoding.ASCII.GetBytes("victim data"), token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("victim.txt", token, ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize, ComplianceRequests.DispositionOpen).ConfigureAwait(false);

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, Encoding.ASCII.GetBytes("forged")), token).ConfigureAwait(false), "WRITE without FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileEndOfFileInformationClass, BitConverter.GetBytes(0L), token).ConfigureAwait(false), "SET_INFO FileEndOfFileInformation without FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileAllocationInformationClass, BitConverter.GetBytes(0L), token).ConfigureAwait(false), "SET_INFO FileAllocationInformation without FILE_WRITE_DATA");
            byte[] basic = new byte[40];
            BitConverter.GetBytes(0x01D0000000000000L).CopyTo(basic, 16);
            ComplianceAssert.Status(NtStatus.AccessDenied, await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileBasicInformationClass, basic, token).ConfigureAwait(false), "SET_INFO FileBasicInformation without FILE_WRITE_ATTRIBUTES");
            ComplianceAssert.Status(NtStatus.AccessDenied, await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileRenameInformationClass, HardeningPathSupport.RenameBuffer("renamed.txt", replaceIfExists: true), token).ConfigureAwait(false), "SET_INFO FileRenameInformation without DELETE");
            ComplianceAssert.Status(NtStatus.AccessDenied, await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileDispositionInformationClass, new byte[] { 1 }, token).ConfigureAwait(false), "SET_INFO FileDispositionInformation without DELETE");
            HardeningPathSupport.NotSuccess(await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileLinkInformationClass, HardeningPathSupport.RenameBuffer("linked.txt", replaceIfExists: true), token).ConfigureAwait(false), "SET_INFO FileLinkInformation fails");

            uint[] setCodes = new uint[] { FsctlSetSparse, FsctlSetZeroData, FsctlSetReparsePoint, FsctlDeleteReparsePoint, FsctlSetObjectId };

            for (int index = 0; index < setCodes.Length; index++)
            {
                byte[] input = setCodes[index] == FsctlSetZeroData ? new byte[16] { 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0 } : new byte[64];
                ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(setCodes[index], open.PersistentFileId, open.VolatileFileId, input, 0), token).ConfigureAwait(false);
                HardeningPathSupport.NotSuccess(response, "FSCTL 0x" + setCodes[index].ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + " on a read-only open fails");
            }

            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            await VictimIntactAsync(tree, "victim.txt", token).ConfigureAwait(false);
            ComplianceMessage renamed = await tree.CreateAsync("renamed.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.ObjectNameNotFound, renamed, "No rename happened");
        }

        private static async Task AttributesOnlyAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            await tree.SeedFileAsync("victim.txt", Encoding.ASCII.GetBytes("victim data"), token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("victim.txt", token, ComplianceRequests.FileReadAttributes, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 16), token).ConfigureAwait(false), "READ without FILE_READ_DATA");
            ComplianceMessage locked = await tree.ExchangeAsync(Smb2Command.Lock, ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 1, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately) }), token).ConfigureAwait(false);
            // [MS-FSA] 2.1.5.8 "Server Requests a Byte-Range Lock" validates only the stream type and the range; it
            // checks no access right, so the lock is granted (and only blocks I/O that the open could not do anyway).
            ComplianceAssert.Status(NtStatus.Success, locked, "LOCK without FILE_READ_DATA or FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, Encoding.ASCII.GetBytes("forged")), token).ConfigureAwait(false), "WRITE without FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            await VictimIntactAsync(tree, "victim.txt", token).ConfigureAwait(false);
        }
    }
}
