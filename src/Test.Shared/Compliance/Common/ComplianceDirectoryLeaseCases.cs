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
    /// SMB 3 directory leases: SMB2_GLOBAL_CAP_DIRECTORY_LEASING ([MS-SMB2] 3.3.5.4), the READ_CACHING and
    /// READ_CACHING|HANDLE_CACHING grants on directory opens ([MS-SMB2] 3.3.5.9.8, 3.3.5.9.11; [MS-FSA] 2.1.5.17), and
    /// their breaks for changes to the directory's entries ([MS-FSA] 2.1.4.12 with PARENT_OBJECT, from 2.1.5.1.1,
    /// 2.1.5.1.2, 2.1.5.5, 2.1.5.15.1, 2.1.5.15.2, 2.1.5.15.5 and 2.1.5.15.12), with the parent lease key exemption of
    /// [MS-FSA] 2.1.4.12.2.
    /// </summary>
    internal static class ComplianceDirectoryLeaseCases
    {
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint LeaseWrite = 0x04;
        private const uint ParentLeaseKeySet = 0x04;
        private const uint AckRequired = 0x01;
        private const byte InfoTypeFile = 0x01;
        private const byte FileBasicInformation = 4;
        private const byte FileRenameInformation = 10;
        private const byte FileAllocationInformation = 19;
        private const byte FileEndOfFileInformation = 20;
        private const uint AttributeHidden = 0x00000002U;
        private const uint AttributeArchive = 0x00000020U;
        private static readonly TimeSpan NoWaitLimit = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan NoBreakWindow = TimeSpan.FromMilliseconds(500);

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect < SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "DirLease.NotBelowSmb30", "A lease request on a directory is granted no lease below SMB 3.0, and SMB2_GLOBAL_CAP_DIRECTORY_LEASING is not advertised ([MS-SMB2] 3.3.5.4, 3.3.5.9.8: directory leasing belongs to the SMB 3.x dialect family)",
                    ComplianceCase.Ids("FEAT.DIRLEASE.NOT_BELOW_30"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        TestAssertions.Equal(0U, tree.Connection.ServerCapabilities & ComplianceSteps.CapDirectoryLeasing, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING is clear below 3.0.");
                        await CreateDirectoryAsync(tree, "dl-below30", token).ConfigureAwait(false);
                        ComplianceMessage created = await tree.CreateAsync("dl-below30", token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(Guid.NewGuid(), LeaseRead | LeaseHandle) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with a lease request");
                        ComplianceCreateResponse response = ComplianceCreateResponse.Parse(created.Body);
                        TestAssertions.Equal((byte)0, response.OplockLevel, "No lease and no oplock on a directory below 3.0.");
                        TestAssertions.True(response.FindContext("RqLs") == null, "No lease response context.");
                        await tree.CloseAsync(response, token).ConfigureAwait(false);
                    }));
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "DirLease.GrantWithoutWriteCaching", "A V2 lease request on a directory is granted without SMB2_LEASE_WRITE_CACHING: RWH and RH get RH, R gets R, in an SMB2_CREATE_RESPONSE_LEASE_V2 with the epoch incremented ([MS-SMB2] 3.3.5.9.11; [MS-FSA] 2.1.5.17)",
                ComplianceCase.Ids("FEAT.DIRLEASE.GRANT"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    TestAssertions.True((tree.Connection.ServerCapabilities & ComplianceSteps.CapDirectoryLeasing) != 0, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING is advertised.");
                    await CreateDirectoryAsync(tree, "dl-grant", token).ConfigureAwait(false);
                    uint[] requested = new uint[] { LeaseRead | LeaseHandle | LeaseWrite, LeaseRead | LeaseHandle, LeaseRead };
                    uint[] expected = new uint[] { LeaseRead | LeaseHandle, LeaseRead | LeaseHandle, LeaseRead };
                    List<ComplianceCreateResponse> opens = new List<ComplianceCreateResponse>();

                    for (int index = 0; index < requested.Length; index++)
                    {
                        Guid key = Guid.NewGuid();
                        ComplianceCreateResponse open = await OpenDirectoryWithLeaseAsync(tree, "dl-grant", key, requested[index], token).ConfigureAwait(false);
                        TestAssertions.Equal(ComplianceRequests.OplockLease, open.OplockLevel, "OplockLevel is SMB2_OPLOCK_LEVEL_LEASE.");
                        ComplianceCreateContext lease = RequireLeaseContext(open);
                        TestAssertions.Equal(52, lease.Data.Length, "The response is an SMB2_CREATE_RESPONSE_LEASE_V2.");
                        TestAssertions.Equal(key, new Guid(lease.Data.AsSpan(0, 16)), "LeaseKey is the requested key.");
                        TestAssertions.Equal(expected[index], ComplianceReader.U32(lease.Data, 16, "LeaseState"), "The granted state is the requested state without write caching.");
                        TestAssertions.Equal((ushort)1, ComplianceReader.U16(lease.Data, 48, "Epoch"), "The epoch is incremented from the request's zero.");
                        opens.Add(open);
                    }

                    for (int index = 0; index < opens.Count; index++)
                    {
                        await tree.CloseAsync(opens[index], token).ConfigureAwait(false);
                    }
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.V1Grant", "A V1 lease request on a directory at 3.x is granted read-handle caching without write caching, in an SMB2_CREATE_RESPONSE_LEASE ([MS-SMB2] 3.3.5.9.8; [MS-FSA] 2.1.5.17)",
                ComplianceCase.Ids("FEAT.DIRLEASE.V1"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-v1", token).ConfigureAwait(false);
                    ComplianceMessage created = await tree.CreateAsync("dl-v1", token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(Guid.NewGuid(), LeaseRead | LeaseHandle | LeaseWrite) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with a V1 lease request");
                    ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                    ComplianceCreateContext lease = RequireLeaseContext(open);
                    TestAssertions.Equal(32, lease.Data.Length, "A V1 request gets an SMB2_CREATE_RESPONSE_LEASE.");
                    TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(lease.Data, 16, "LeaseState"), "Write caching is not granted on a directory.");
                    await tree.CloseAsync(open, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.OplockOnDirectoryIsNone", "An oplock request (level II, exclusive or batch) on a directory is granted no oplock ([MS-FSA] 2.1.5.17: a directory takes only a lease)",
                ComplianceCase.Ids("FEAT.DIRLEASE.NO_OPLOCK"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-oplock", token).ConfigureAwait(false);
                    byte[] levels = new byte[] { ComplianceRequests.OplockLevelII, ComplianceRequests.OplockExclusive, ComplianceRequests.OplockBatch };

                    for (int index = 0; index < levels.Length; index++)
                    {
                        ComplianceMessage created = await tree.CreateAsync("dl-oplock", token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, levels[index]).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with an oplock request");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        TestAssertions.Equal((byte)0, open.OplockLevel, "No oplock is granted on a directory (requested 0x" + levels[index].ToString("X2", System.Globalization.CultureInfo.InvariantCulture) + ").");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.NotWithoutClientCapability", "When the client does not set SMB2_GLOBAL_CAP_DIRECTORY_LEASING the server does not advertise it and grants no lease on a directory ([MS-SMB2] 3.3.5.4)",
                ComplianceCase.Ids("FEAT.DIRLEASE.CLIENT_CAP"),
                async token =>
                {
                    await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                    await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                    ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(
                        connection,
                        new ushort[] { ComplianceDialects.Revision(dialect) },
                        ComplianceSteps.SigningEnabled,
                        ComplianceSteps.DefaultCapabilities(dialect) & ~ComplianceSteps.CapDirectoryLeasing,
                        Guid.NewGuid(),
                        dialect == SmbDialect.Smb311 ? ComplianceSteps.DefaultContexts() : null,
                        token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, negotiate, "NEGOTIATE without SMB2_GLOBAL_CAP_DIRECTORY_LEASING");
                    TestAssertions.Equal(0U, connection.ServerCapabilities & ComplianceSteps.CapDirectoryLeasing, "The capability is not advertised to a client that did not set it.");
                    ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP");
                    ComplianceMessage treeConnect = await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, treeConnect, "TREE_CONNECT");
                    uint treeId = treeConnect.Header.TreeId;
                    ComplianceMessage made = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create("dl-nocap", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionCreate, ComplianceRequests.OptionDirectoryFile)) { TreeId = treeId }, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, made, "CREATE of the directory");
                    ComplianceCreateResponse madeOpen = ComplianceCreateResponse.Parse(made.Body);
                    await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Close, ComplianceRequests.Close(madeOpen.PersistentFileId, madeOpen.VolatileFileId)) { TreeId = treeId }, token).ConfigureAwait(false);
                    byte[] body = ComplianceRequests.Create("dl-nocap", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.AttributeNormal, ComplianceRequests.OplockLease, ComplianceRequests.ImpersonationImpersonation, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle, Guid.Empty) });
                    ComplianceMessage created = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, body) { TreeId = treeId }, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with a V2 lease request");
                    ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                    TestAssertions.Equal((byte)0, open.OplockLevel, "No lease on a directory without directory leasing on the connection.");
                    TestAssertions.True(open.FindContext("RqLs") == null, "No lease response context.");
                    await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId)) { TreeId = treeId }, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.NoDurableHandle", "A durable handle request (DHnQ or DH2Q) with a lease on a directory is ignored: the lease is granted and no durable response context is returned ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10)",
                ComplianceCase.Ids("FEAT.DIRLEASE.NO_DURABLE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-durable", token).ConfigureAwait(false);
                    ComplianceCreateContext[] durableRequests = new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request(), ComplianceRequests.DurableV2Request(Guid.NewGuid(), 0, 0) };

                    for (int index = 0; index < durableRequests.Length; index++)
                    {
                        ComplianceMessage created = await tree.CreateAsync("dl-durable", token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle, Guid.Empty), durableRequests[index] }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with a lease and " + durableRequests[index].Name);
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(RequireLeaseContext(open).Data, 16, "LeaseState"), "The directory lease is granted.");
                        TestAssertions.True(open.FindContext("DHnQ") == null && open.FindContext("DH2Q") == null, "No durable handle response for a directory.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.CreateBreaksWithoutWaiting", "Creating a file or a subdirectory in a directory breaks its read-handle lease to none with SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED and NewEpoch incremented, and the create does not wait for the acknowledgment ([MS-FSA] 2.1.5.1.1, 2.1.4.12 PARENT_OBJECT; [MS-SMB2] 3.3.4.7)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.CREATE", "FEAT.DIRLEASE.BREAK.NO_WAIT"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-create", token).ConfigureAwait(false);
                    string[] children = new string[] { "dl-create\\file.txt", "dl-create\\sub" };
                    uint[] options = new uint[] { ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OptionDirectoryFile };

                    for (int index = 0; index < children.Length; index++)
                    {
                        Guid key = Guid.NewGuid();
                        ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-create", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Create(children[index], ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionCreate, options[index]);
                        ulong messageId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, body), token).ConfigureAwait(false);
                        ComplianceMessage response = await peer.Connection.ReceiveResponseAsync(messageId, token, NoWaitLimit).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE of '" + children[index] + "' completes without waiting for the break acknowledgment");
                        await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                        ComplianceMessage ack = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(key, 0), 36, "Lease Break Acknowledgment to none", token).ConfigureAwait(false);
                        TestAssertions.Equal(0U, ComplianceReader.U32(ack.Body, 24, "LeaseState"), "The lease is now none.");
                        await peer.CloseAsync(ComplianceCreateResponse.Parse(response.Body), token).ConfigureAwait(false);
                        await tree.CloseAsync(dir, token).ConfigureAwait(false);
                    }
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.ReadLeaseBreakNeedsNoAck", "A read-only directory lease breaks to none without SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED, and an acknowledgment then fails with STATUS_UNSUCCESSFUL ([MS-SMB2] 3.3.4.7, 3.3.5.22.2)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.READ"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-read", token).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-read", key, LeaseRead, token).ConfigureAwait(false);
                    ComplianceCreateResponse child = await peer.OpenAsync("dl-read\\file.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, key, LeaseRead, false, 2, token).ConfigureAwait(false);
                    await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(key, 0), NtStatus.Unsuccessful, "Acknowledgment of a break that needed none", token).ConfigureAwait(false);
                    await peer.CloseAsync(child, token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.OpenAndReadDoNotBreak", "Opening an existing file of the directory and reading it does not break the directory lease; closing an open that wrote nothing does not either ([MS-FSA] 2.1.5.1.2, 2.1.5.3, 2.1.5.5)",
                ComplianceCase.Ids("FEAT.DIRLEASE.NO_BREAK"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-quiet", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-quiet\\file.txt", new byte[] { 1, 2, 3 }, token).ConfigureAwait(false);
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-quiet", Guid.NewGuid(), LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    ComplianceCreateResponse child = await peer.OpenAsync("dl-quiet\\file.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    ComplianceMessage read = await peer.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(child.PersistentFileId, child.VolatileFileId, 0, 3), token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, read, "READ");
                    ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(child, token).ConfigureAwait(false), "CLOSE");
                    await ExpectNoBreakAsync(tree.Connection, "Opening, reading and closing a file changes no directory entry", token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.DeleteBreaks", "Deleting a file of the directory breaks the directory lease when the last open closes and the file is deleted, not before ([MS-FSA] 2.1.5.5 Phase 8)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.DELETE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-delete", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-delete\\file.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-delete", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    ComplianceMessage opened = await peer.CreateAsync("dl-delete\\file.txt", token, ComplianceRequests.Delete | ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, opened, "CREATE with FILE_DELETE_ON_CLOSE");
                    await ExpectNoBreakAsync(tree.Connection, "The file is not deleted until its open closes", token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(ComplianceCreateResponse.Parse(opened.Body), token).ConfigureAwait(false), "CLOSE that deletes the file");
                    await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.RenameBreaksSourceThenDestination", "Renaming a file into another directory breaks the source directory's lease and then the destination directory's; a rename within one directory breaks its lease once ([MS-FSA] 2.1.5.15.12)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.RENAME"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-src", token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-dst", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-src\\file.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                    Guid sourceKey = Guid.NewGuid();
                    Guid destinationKey = Guid.NewGuid();
                    ComplianceCreateResponse source = await OpenDirectoryWithLeaseAsync(tree, "dl-src", sourceKey, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    ComplianceCreateResponse destination = await OpenDirectoryWithLeaseAsync(tree, "dl-dst", destinationKey, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    ComplianceCreateResponse file = await peer.OpenAsync("dl-src\\file.txt", token, ComplianceRequests.Delete | ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    await ExpectSetInfoSuccessAsync(peer, file, FileRenameInformation, RenameBuffer("dl-dst\\moved.txt"), "Rename into the other directory", token).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, sourceKey, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, destinationKey, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, sourceKey, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, destinationKey, token).ConfigureAwait(false);

                    // Within one directory: one break.
                    Guid sameKey = Guid.NewGuid();
                    ComplianceCreateResponse same = await OpenDirectoryWithLeaseAsync(tree, "dl-dst", sameKey, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    await ExpectSetInfoSuccessAsync(peer, file, FileRenameInformation, RenameBuffer("dl-dst\\renamed.txt"), "Rename within the directory", token).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, sameKey, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await ExpectNoBreakAsync(tree.Connection, "A rename within one directory breaks its lease once", token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, sameKey, token).ConfigureAwait(false);
                    await peer.CloseAsync(file, token).ConfigureAwait(false);
                    await tree.CloseAsync(same, token).ConfigureAwait(false);
                    await tree.CloseAsync(destination, token).ConfigureAwait(false);
                    await tree.CloseAsync(source, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.SizeChangesBreak", "Setting FileEndOfFileInformation or FileAllocationInformation on a file of the directory breaks the directory lease ([MS-FSA] 2.1.5.15.1, 2.1.5.15.5)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.SIZE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-size", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-size\\file.txt", new byte[] { 1, 2 }, token).ConfigureAwait(false);
                    ComplianceCreateResponse file = await peer.OpenAsync("dl-size\\file.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    byte[] classes = new byte[] { FileEndOfFileInformation, FileAllocationInformation };

                    for (int index = 0; index < classes.Length; index++)
                    {
                        Guid key = Guid.NewGuid();
                        ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-size", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                        await ExpectSetInfoSuccessAsync(peer, file, classes[index], new ComplianceWriter().U64(4096).ToArray(), "SET_INFO class " + classes[index].ToString(System.Globalization.CultureInfo.InvariantCulture), token).ConfigureAwait(false);
                        await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                        await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                        await tree.CloseAsync(dir, token).ConfigureAwait(false);
                    }

                    await peer.CloseAsync(file, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.BasicInformationBreaks", "FileBasicInformation breaks the directory lease when it changes the attributes or sets a time to an explicit value, and not when every field is 0 or a time is -1 ([MS-FSA] 2.1.5.15.2 BreakParentOplock)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.BASIC"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-basic", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-basic\\file.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                    ComplianceCreateResponse file = await peer.OpenAsync("dl-basic\\file.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-basic", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);

                    await ExpectSetInfoSuccessAsync(peer, file, FileBasicInformation, BasicBuffer(0, 0, 0), "FileBasicInformation with every field 0", token).ConfigureAwait(false);
                    await ExpectSetInfoSuccessAsync(peer, file, FileBasicInformation, BasicBuffer(UInt64.MaxValue, 0, 0), "FileBasicInformation with LastWriteTime -1", token).ConfigureAwait(false);
                    await ExpectNoBreakAsync(tree.Connection, "No attribute changes and no explicit time", token).ConfigureAwait(false);

                    await ExpectSetInfoSuccessAsync(peer, file, FileBasicInformation, BasicBuffer(0, 0, AttributeHidden | AttributeArchive), "FileBasicInformation that sets FILE_ATTRIBUTE_HIDDEN", token).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);

                    Guid timeKey = Guid.NewGuid();
                    ComplianceCreateResponse timeDir = await OpenDirectoryWithLeaseAsync(tree, "dl-basic", timeKey, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    await ExpectSetInfoSuccessAsync(peer, file, FileBasicInformation, BasicBuffer((ulong)DateTime.UtcNow.AddDays(-1).ToFileTimeUtc(), 0, 0), "FileBasicInformation with an explicit LastWriteTime", token).ConfigureAwait(false);
                    await ExpectBreakAsync(tree.Connection, timeKey, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, timeKey, token).ConfigureAwait(false);
                    await tree.CloseAsync(timeDir, token).ConfigureAwait(false);
                    await peer.CloseAsync(file, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.OverwriteBreaks", "Opening a file of the directory with FILE_OVERWRITE or FILE_SUPERSEDE breaks the directory lease ([MS-FSA] 2.1.5.1.2: the overwrite changes the entry's size and attributes)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.OVERWRITE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-over", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-over\\file.txt", new byte[] { 1, 2, 3 }, token).ConfigureAwait(false);
                    uint[] dispositions = new uint[] { ComplianceRequests.DispositionOverwrite, ComplianceRequests.DispositionSupersede };

                    for (int index = 0; index < dispositions.Length; index++)
                    {
                        Guid key = Guid.NewGuid();
                        ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-over", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                        ComplianceCreateResponse file = await peer.OpenAsync("dl-over\\file.txt", token, disposition: dispositions[index]).ConfigureAwait(false);
                        await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                        await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                        await peer.CloseAsync(file, token).ConfigureAwait(false);
                        await tree.CloseAsync(dir, token).ConfigureAwait(false);
                    }
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.CloseAfterWriteBreaks", "Writing to a file of the directory breaks the directory lease when the writing open closes and the entry's size and times are updated, not at the write ([MS-FSA] 2.1.5.5 Phase 3, 2.1.4.19; footnote <42>)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.CLOSE_AFTER_WRITE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-write", token).ConfigureAwait(false);
                    await tree.SeedFileAsync("dl-write\\file.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-write", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);
                    ComplianceCreateResponse file = await peer.OpenAsync("dl-write\\file.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    await peer.WriteAsync(file, 0, new byte[] { 9, 9, 9, 9 }, token).ConfigureAwait(false);
                    await ExpectNoBreakAsync(tree.Connection, "The write itself does not change the directory entry", token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(file, token).ConfigureAwait(false), "CLOSE of the open that wrote");
                    await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.ParentLeaseKeyExemptsOwnBreak", "A change made through an open whose V2 lease carries the directory's lease key as ParentLeaseKey (SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET) does not break that directory lease; another parent key does ([MS-FSA] 2.1.4.12.2; [MS-SMB2] 3.3.5.9.11)",
                ComplianceCase.Ids("FEAT.DIRLEASE.PARENT_KEY"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-parent", token).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceCreateResponse dir = await OpenDirectoryWithLeaseAsync(tree, "dl-parent", key, LeaseRead | LeaseHandle, token).ConfigureAwait(false);

                    ComplianceMessage own = await tree.CreateAsync("dl-parent\\own.txt", token, disposition: ComplianceRequests.DispositionCreate, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle | LeaseWrite, key, ParentLeaseKeySet) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, own, "CREATE with the directory's lease key as ParentLeaseKey");
                    ComplianceCreateResponse ownOpen = ComplianceCreateResponse.Parse(own.Body);
                    ComplianceCreateContext ownLease = RequireLeaseContext(ownOpen);
                    TestAssertions.Equal(ParentLeaseKeySet, ComplianceReader.U32(ownLease.Data, 20, "Flags") & ParentLeaseKeySet, "The response sets SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET.");
                    TestAssertions.Equal(key, new Guid(ownLease.Data.AsSpan(32, 16)), "The response carries the ParentLeaseKey.");
                    await ExpectNoBreakAsync(tree.Connection, "The open that carries the directory's lease key does not break it", token).ConfigureAwait(false);

                    ComplianceMessage other = await tree.CreateAsync("dl-parent\\other.txt", token, disposition: ComplianceRequests.DispositionCreate, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle | LeaseWrite, Guid.NewGuid(), ParentLeaseKeySet) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, other, "CREATE with another ParentLeaseKey");
                    await ExpectBreakAsync(tree.Connection, key, LeaseRead | LeaseHandle, true, 2, token).ConfigureAwait(false);
                    await AcknowledgeAsync(tree, key, token).ConfigureAwait(false);
                    await tree.CloseAsync(ComplianceCreateResponse.Parse(other.Body), token).ConfigureAwait(false);
                    await tree.CloseAsync(ownOpen, token).ConfigureAwait(false);
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            cases.Add(ComplianceCase.Create(dialect, "DirLease.SharingConflictBreaksHandleCaching", "An open of the directory that conflicts with the lease holder's share access breaks the lease's handle caching (RH to R, acknowledgment required) and waits; when the holder keeps its open, the open fails with STATUS_SHARING_VIOLATION ([MS-FSA] 2.1.5.1.2, 2.1.4.12 OPEN_BREAK_H)",
                ComplianceCase.Ids("FEAT.DIRLEASE.BREAK.SHARING"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await CreateDirectoryAsync(tree, "dl-share", token).ConfigureAwait(false);
                    Guid key = Guid.NewGuid();
                    ComplianceMessage held = await tree.CreateAsync("dl-share", token, ComplianceRequests.GenericRead, 0x00000003U, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(key, LeaseRead | LeaseHandle, Guid.Empty) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, held, "CREATE of the directory with a lease, sharing read and write only");
                    ComplianceCreateResponse dir = ComplianceCreateResponse.Parse(held.Body);
                    byte[] body = ComplianceRequests.Create("dl-share", ComplianceRequests.Delete, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile);
                    ulong messageId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, body), token).ConfigureAwait(false);
                    ComplianceMessage notification = await ReceiveUnsolicitedAsync(tree.Connection, token).ConfigureAwait(false);
                    TestAssertions.Equal(key, new Guid(notification.Body.AsSpan(8, 16)), "LeaseKey names the directory lease.");
                    TestAssertions.Equal(LeaseRead, ComplianceReader.U32(notification.Body, 28, "NewLeaseState"), "Handle caching is broken; read caching stays.");
                    TestAssertions.Equal(AckRequired, ComplianceReader.U32(notification.Body, 4, "Flags") & AckRequired, "Breaking handle caching needs an acknowledgment.");
                    await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(key, LeaseRead), 36, "Lease Break Acknowledgment to read caching", token).ConfigureAwait(false);
                    ComplianceMessage response = await peer.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.SharingViolation, response, "The holder kept its open, so the conflicting open fails");
                    await tree.CloseAsync(dir, token).ConfigureAwait(false);
                }));

            return cases;
        }

        private static async Task CreateDirectoryAsync(ComplianceTreeContext tree, string name, CancellationToken token)
        {
            ComplianceCreateResponse made = await tree.OpenDirectoryAsync(name, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(made, token).ConfigureAwait(false), "Setup: CLOSE of the new directory");
        }

        private static async Task<ComplianceCreateResponse> OpenDirectoryWithLeaseAsync(ComplianceTreeContext tree, string name, Guid key, uint state, CancellationToken token)
        {
            ComplianceMessage created = await tree.CreateAsync(name, token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(key, state, Guid.Empty) }, ComplianceRequests.AttributeDirectory).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, created, "CREATE of directory '" + name + "' with a V2 lease");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
            ComplianceCreateContext lease = RequireLeaseContext(open);
            TestAssertions.Equal(state & ~LeaseWrite, ComplianceReader.U32(lease.Data, 16, "LeaseState"), "The directory lease is granted.");
            return open;
        }

        private static ComplianceCreateContext RequireLeaseContext(ComplianceCreateResponse open)
        {
            ComplianceCreateContext? lease = open.FindContext("RqLs");
            TestAssertions.True(lease != null, "The CREATE response carries a lease context.");
            return lease!;
        }

        private static async Task ExpectSetInfoSuccessAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, byte informationClass, byte[] buffer, string because, CancellationToken token)
        {
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoTypeFile, informationClass, open.PersistentFileId, open.VolatileFileId, buffer), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, because);
        }

        private static byte[] RenameBuffer(string target)
        {
            ComplianceWriter name = new ComplianceWriter().Utf16(target);
            byte[] nameBytes = name.ToArray();
            return new ComplianceWriter().U8(0).Zeros(7).U64(0).U32((uint)nameBytes.Length).Bytes(nameBytes).ToArray();
        }

        private static byte[] BasicBuffer(ulong lastWriteTime, ulong changeTime, uint attributes)
        {
            return new ComplianceWriter().U64(0).U64(0).U64(lastWriteTime).U64(changeTime).U32(attributes).U32(0).ToArray();
        }

        private static async Task AcknowledgeAsync(ComplianceTreeContext tree, Guid key, CancellationToken token)
        {
            ComplianceMessage ack = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(key, 0), 36, "Lease Break Acknowledgment to none", token).ConfigureAwait(false);
            TestAssertions.Equal(0U, ComplianceReader.U32(ack.Body, 24, "LeaseState"), "The lease is now none.");
        }

        private static async Task ExpectBreakAsync(ComplianceConnection connection, Guid key, uint currentState, bool ackRequired, ushort newEpoch, CancellationToken token)
        {
            ComplianceMessage notification = await ReceiveUnsolicitedAsync(connection, token).ConfigureAwait(false);
            ComplianceAssert.StructureSize(44, notification, "Lease Break Notification");
            TestAssertions.Equal(key, new Guid(notification.Body.AsSpan(8, 16)), "LeaseKey names the directory lease.");
            TestAssertions.Equal(currentState, ComplianceReader.U32(notification.Body, 24, "CurrentLeaseState"), "CurrentLeaseState is the granted state.");
            TestAssertions.Equal(0U, ComplianceReader.U32(notification.Body, 28, "NewLeaseState"), "A change to the directory's entries breaks read caching, so the lease breaks to none ([MS-FSA] 2.1.4.12 PARENT_OBJECT).");
            TestAssertions.Equal(ackRequired ? AckRequired : 0U, ComplianceReader.U32(notification.Body, 4, "Flags") & AckRequired, ackRequired ? "Breaking handle caching needs an acknowledgment." : "Breaking read caching alone needs no acknowledgment.");
            TestAssertions.Equal(newEpoch, ComplianceReader.U16(notification.Body, 2, "NewEpoch"), "NewEpoch is the lease epoch incremented ([MS-SMB2] 3.3.4.7).");
        }

        private static async Task ExpectNoBreakAsync(ComplianceConnection connection, string because, CancellationToken token)
        {
            ComplianceFrame? frame;

            try
            {
                frame = await connection.TryReceiveFrameAsync(token, NoBreakWindow).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return;
            }

            TestAssertions.True(frame == null, because + ": no lease break arrives.");
        }

        private static async Task<ComplianceMessage> ReceiveUnsolicitedAsync(ComplianceConnection connection, CancellationToken token)
        {
            while (true)
            {
                ComplianceFrame frame = await connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    if (frame.Messages[index].Header.MessageId == UnsolicitedMessageId)
                    {
                        return frame.Messages[index];
                    }
                }
            }
        }
    }
}
