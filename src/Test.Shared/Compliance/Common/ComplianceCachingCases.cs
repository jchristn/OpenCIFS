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
    /// Oplocks, leases (v1 and v2), durable handles (v1 and v2) and persistent handles: the CREATE contexts of
    /// [MS-SMB2] 3.3.5.9.6 to 3.3.5.9.12, the breaks of 3.3.4.6 and 3.3.4.7, and the acknowledgments of 3.3.5.22.
    /// </summary>
    internal static class ComplianceCachingCases
    {
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint LeaseWrite = 0x04;
        private const uint DurableFlagPersistent = 0x00000002;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Oplock.Granted", "CREATE with RequestedOplockLevel BATCH on an unopened file is granted an oplock no higher than requested ([MS-SMB2] 2.2.14, 3.3.5.9)",
                    ComplianceCase.Ids("FEAT.OPLOCK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("oplock.txt", token, oplock: ComplianceRequests.OplockBatch).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with a batch oplock");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.True(open.OplockLevel == ComplianceRequests.OplockBatch || open.OplockLevel == ComplianceRequests.OplockExclusive || open.OplockLevel == ComplianceRequests.OplockLevelII || open.OplockLevel == ComplianceRequests.OplockNone, "OplockLevel is a level no higher than requested; got 0x" + open.OplockLevel.ToString("X2") + ".");
                        TestAssertions.Equal(ComplianceRequests.OplockBatch, open.OplockLevel, "A lone open is granted the batch oplock it asked for.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Oplock.BreakAndAcknowledge", "A conflicting open breaks a batch oplock: OPLOCK_BREAK notification, acknowledgment to Level II, and the second CREATE completes ([MS-SMB2] 2.2.23.1, 2.2.24.1, 2.2.25.1, 3.3.4.6, 3.3.5.22.1)",
                    ComplianceCase.Ids("CMD.OPLOCK_BREAK", "FEAT.OPLOCK.BREAK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse first = ComplianceCreateResponse.Parse((await tree.CreateAsync("break.txt", token, oplock: ComplianceRequests.OplockBatch).ConfigureAwait(false)).Body);
                        TestAssertions.Equal(ComplianceRequests.OplockBatch, first.OplockLevel, "Batch oplock granted.");
                        ulong secondId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, ComplianceRequests.Create("break.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, 0)), token).ConfigureAwait(false);
                        ComplianceMessage notification = await ReceiveUnsolicitedAsync(tree.Connection, token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)Smb2Command.OplockBreak, notification.Header.Command, "The notification is an OPLOCK_BREAK.");
                        TestAssertions.Equal(UnsolicitedMessageId, notification.Header.MessageId, "The notification's MessageId is 0xFFFFFFFFFFFFFFFF ([MS-SMB2] 3.3.4.6).");
                        ComplianceAssert.StructureSize(24, notification, "Oplock Break Notification");
                        byte breakTo = notification.Body[2];
                        TestAssertions.True(breakTo == ComplianceRequests.OplockLevelII || breakTo == ComplianceRequests.OplockNone, "The break is to Level II or none; got 0x" + breakTo.ToString("X2") + ".");
                        TestAssertions.Equal(first.PersistentFileId, ComplianceReader.U64(notification.Body, 8, "FileId.Persistent"), "The notification names the open.");
                        ComplianceMessage ack = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(first.PersistentFileId, first.VolatileFileId, breakTo), 24, "Oplock Break Acknowledgment", token).ConfigureAwait(false);
                        TestAssertions.Equal(breakTo, ack.Body[2], "The response's OplockLevel is Open.OplockLevel.");
                        ComplianceMessage second = await peer.Connection.ReceiveResponseAsync(secondId, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, second, "The conflicting CREATE completes after the acknowledgment");
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Oplock.AcknowledgmentErrors", "OPLOCK_BREAK acknowledgment without a break in progress fails with STATUS_INVALID_DEVICE_STATE, for an unknown FileId with STATUS_FILE_CLOSED, and with a wrong StructureSize with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.22.1)",
                    ComplianceCase.Ids("STATUS.OPLOCK_BREAK.INVALID_DEVICE_STATE", "STATUS.OPLOCK_BREAK.FILE_CLOSED", "STATUS.STRUCTURE_SIZE.OPLOCK_BREAK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("ack-errors.txt", token, oplock: ComplianceRequests.OplockBatch).ConfigureAwait(false)).Body);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(open.PersistentFileId, open.VolatileFileId, ComplianceRequests.OplockLevelII), NtStatus.InvalidDeviceState, "An acknowledgment with no break in progress", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(0x71, 0x72, ComplianceRequests.OplockNone), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(open.PersistentFileId, open.VolatileFileId, ComplianceRequests.OplockNone, structureSize: 23), NtStatus.InvalidParameter, "StructureSize 23", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Oplock.InvalidAcknowledgmentLevel", "Acknowledging an exclusive oplock break with a level the break does not allow fails with STATUS_INVALID_OPLOCK_PROTOCOL ([MS-SMB2] 3.3.5.22.1)",
                    ComplianceCase.Ids("STATUS.OPLOCK_BREAK.INVALID_OPLOCK_PROTOCOL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse first = ComplianceCreateResponse.Parse((await tree.CreateAsync("bad-ack.txt", token, oplock: ComplianceRequests.OplockExclusive).ConfigureAwait(false)).Body);
                        TestAssertions.Equal(ComplianceRequests.OplockExclusive, first.OplockLevel, "Exclusive oplock granted.");
                        ulong secondId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, ComplianceRequests.Create("bad-ack.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, 0)), token).ConfigureAwait(false);
                        ComplianceMessage notification = await ReceiveUnsolicitedAsync(tree.Connection, token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)Smb2Command.OplockBreak, notification.Header.Command, "The notification is an OPLOCK_BREAK.");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(first.PersistentFileId, first.VolatileFileId, ComplianceRequests.OplockBatch), NtStatus.InvalidOplockProtocol, "An exclusive oplock acknowledged to BATCH", token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await peer.Connection.ReceiveResponseAsync(secondId, token).ConfigureAwait(false), "The waiting CREATE completes");
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Durable.V1Granted", "SMB2_CREATE_DURABLE_HANDLE_REQUEST with a batch oplock is granted with an SMB2_CREATE_DURABLE_HANDLE_RESPONSE ([MS-SMB2] 2.2.14.2.3, 3.3.5.9.6)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("durable.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "Durable CREATE");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        ComplianceCreateContext? durable = open.FindContext("DHnQ");
                        TestAssertions.True(durable != null, "The response carries SMB2_CREATE_DURABLE_HANDLE_RESPONSE.");
                        TestAssertions.Equal(8, durable!.Data.Length, "SMB2_CREATE_DURABLE_HANDLE_RESPONSE is 8 reserved bytes.");
                        ComplianceMessage plain = await tree.CreateAsync("not-durable.txt", token, oplock: ComplianceRequests.OplockNone, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                        ComplianceCreateResponse plainOpen = ComplianceCreateResponse.Parse(plain.Body);
                        TestAssertions.True(plainOpen.FindContext("DHnQ") == null, "Without a batch oplock or a handle lease the request is ignored ([MS-SMB2] 3.3.5.9.6).");
                        await tree.CloseAsync(plainOpen, token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Durable.V1Reconnect", "After the connection is lost, SMB2_CREATE_DURABLE_HANDLE_RECONNECT on a new connection reclaims the open ([MS-SMB2] 3.3.5.9.7)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("reconnect.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false)).Body);
                            TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);
                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            ComplianceMessage reconnect = await peer.CreateAsync("reconnect.txt", token, desiredAccess: 0, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC reconnect");
                            ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                            TestAssertions.Equal(open.PersistentFileId, reclaimed.PersistentFileId, "The reconnect returns the durable FileId.Persistent.");
                            await peer.CloseAsync(reclaimed, token).ConfigureAwait(false);
                            ComplianceMessage again = await peer.CreateAsync("reconnect.txt", token, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, again, dialect, "A reconnect to an open that is no longer durable ([MS-SMB2] 3.3.5.9.7)");
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    })
            };

            if (dialect == SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "Lease.IgnoredOn2002", "On a 2.0.2 connection a lease request is not granted: no SMB2_CREATE_RESPONSE_LEASE and OplockLevel is not SMB2_OPLOCK_LEVEL_LEASE ([MS-SMB2] 2.2.13.2.8, 3.3.5.9.8)",
                    ComplianceCase.Ids("FEAT.LEASE.NOT_ON_2002"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("no-lease.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(Guid.NewGuid(), LeaseRead | LeaseHandle | LeaseWrite) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with a lease request on 2.0.2");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.True(open.FindContext("RqLs") == null, "No lease response context.");
                        TestAssertions.True(open.OplockLevel != ComplianceRequests.OplockLease, "OplockLevel is not SMB2_OPLOCK_LEVEL_LEASE.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "Lease.Granted", "A lease request is granted with SMB2_CREATE_RESPONSE_LEASE" + (dialect == SmbDialect.Smb21 ? "" : "_V2") + " and OplockLevel SMB2_OPLOCK_LEVEL_LEASE ([MS-SMB2] 2.2.14.2.10, 2.2.14.2.11, 3.3.5.9.8, 3.3.5.9.11)",
                    ComplianceCase.Ids(dialect == SmbDialect.Smb21 ? "FEAT.LEASE.V1" : "FEAT.LEASE.V2"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        Guid leaseKey = Guid.NewGuid();
                        ComplianceCreateContext request = dialect == SmbDialect.Smb21 ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle | LeaseWrite) : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle | LeaseWrite, Guid.Empty, 0, 0);
                        ComplianceMessage response = await tree.CreateAsync("lease.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { request }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with a lease");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.Equal(ComplianceRequests.OplockLease, open.OplockLevel, "OplockLevel is SMB2_OPLOCK_LEVEL_LEASE.");
                        ComplianceCreateContext? lease = open.FindContext("RqLs");
                        TestAssertions.True(lease != null, "The response carries a lease context.");
                        TestAssertions.Equal(dialect == SmbDialect.Smb21 ? 32 : 52, lease!.Data.Length, "The lease response is the size of the request's version.");
                        TestAssertions.Equal(leaseKey, new Guid(lease.Data.AsSpan(0, 16)), "LeaseKey echoes the request.");
                        TestAssertions.Equal(LeaseRead | LeaseHandle | LeaseWrite, ComplianceReader.U32(lease.Data, 16, "LeaseState"), "A lone open is granted read, handle and write caching.");

                        if (dialect != SmbDialect.Smb21)
                        {
                            TestAssertions.True(ComplianceReader.U16(lease.Data, 48, "Epoch") >= 1, "The v2 response carries the lease epoch ([MS-SMB2] 3.3.5.9.11).");
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Lease.BreakAndAcknowledge", "A conflicting open from another client breaks the lease: LEASE_BREAK notification, acknowledgment, and the CREATE completes ([MS-SMB2] 2.2.23.2, 2.2.24.2, 2.2.25.2, 3.3.4.7, 3.3.5.22.2)",
                    ComplianceCase.Ids("FEAT.LEASE.BREAK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        Guid leaseKey = Guid.NewGuid();
                        ComplianceCreateContext request = dialect == SmbDialect.Smb21 ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle | LeaseWrite) : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle | LeaseWrite, Guid.Empty, 0, 0);
                        ComplianceCreateResponse first = ComplianceCreateResponse.Parse((await tree.CreateAsync("lease-break.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { request }).ConfigureAwait(false)).Body);
                        ulong secondId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, ComplianceRequests.Create("lease-break.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, 0)), token).ConfigureAwait(false);
                        ComplianceMessage notification = await ReceiveUnsolicitedAsync(tree.Connection, token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)Smb2Command.OplockBreak, notification.Header.Command, "The notification is an OPLOCK_BREAK command.");
                        ComplianceAssert.StructureSize(44, notification, "Lease Break Notification");
                        TestAssertions.Equal(leaseKey, new Guid(notification.Body.AsSpan(8, 16)), "LeaseKey names the lease.");
                        uint current = ComplianceReader.U32(notification.Body, 24, "CurrentLeaseState");
                        uint newState = ComplianceReader.U32(notification.Body, 28, "NewLeaseState");
                        TestAssertions.Equal(LeaseRead | LeaseHandle | LeaseWrite, current, "CurrentLeaseState is the granted state.");
                        TestAssertions.True((newState & LeaseWrite) == 0, "The break removes write caching.");
                        TestAssertions.Equal(1U, ComplianceReader.U32(notification.Body, 4, "Flags") & 0x01U, "SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED is set for a break from write caching.");

                        if (dialect != SmbDialect.Smb21)
                        {
                            TestAssertions.True(ComplianceReader.U16(notification.Body, 2, "NewEpoch") >= 2, "NewEpoch advances on a v2 lease ([MS-SMB2] 3.3.4.7).");
                        }

                        ComplianceMessage ack = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(leaseKey, newState), 36, "Lease Break Acknowledgment", token).ConfigureAwait(false);
                        TestAssertions.Equal(leaseKey, new Guid(ack.Body.AsSpan(8, 16)), "The response's LeaseKey is Lease.LeaseKey.");
                        TestAssertions.Equal(newState, ComplianceReader.U32(ack.Body, 24, "LeaseState"), "The response's LeaseState is Lease.LeaseState.");
                        ComplianceAssert.Status(NtStatus.Success, await peer.Connection.ReceiveResponseAsync(secondId, token).ConfigureAwait(false), "The conflicting CREATE completes");
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Lease.AcknowledgmentErrors", "A lease acknowledgment for an unknown lease fails with STATUS_OBJECT_NAME_NOT_FOUND and one with no break in progress with STATUS_UNSUCCESSFUL ([MS-SMB2] 3.3.5.22.2)",
                    ComplianceCase.Ids("STATUS.LEASE_BREAK.OBJECT_NAME_NOT_FOUND", "STATUS.LEASE_BREAK.UNSUCCESSFUL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(Guid.NewGuid(), 0), NtStatus.ObjectNameNotFound, "An unknown LeaseKey", token).ConfigureAwait(false);
                        Guid leaseKey = Guid.NewGuid();
                        ComplianceCreateContext request = dialect == SmbDialect.Smb21 ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle) : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle, Guid.Empty, 0, 0);
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("lease-ack.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { request }).ConfigureAwait(false)).Body);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(leaseKey, LeaseRead), NtStatus.Unsuccessful, "No break in progress", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
            }

            if (ComplianceDialects.IsSmb3(dialect))
            {
                cases.Add(ComplianceCase.Create(dialect, "Durable.V2Granted", "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 with a batch oplock is granted with a Timeout of at most 300 seconds; SMB2_DHANDLE_FLAG_PERSISTENT is not granted ([MS-SMB2] 2.2.14.2.12, 3.3.5.9.10)",
                    ComplianceCase.Ids("FEAT.DURABLE.V2", "FEAT.PERSISTENT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("durable2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(Guid.NewGuid(), 600000, DurableFlagPersistent) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "DH2Q CREATE");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        ComplianceCreateContext? durable = open.FindContext("DH2Q");
                        TestAssertions.True(durable != null, "The response carries SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2.");
                        TestAssertions.Equal(8, durable!.Data.Length, "SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2 is 8 bytes.");
                        TestAssertions.True(ComplianceReader.U32(durable.Data, 0, "Timeout") <= 300000, "Timeout is at most 300 seconds when the request asks for more (SHOULD).");
                        TestAssertions.Equal(0U, ComplianceReader.U32(durable.Data, 4, "Flags") & DurableFlagPersistent, "SMB2_DHANDLE_FLAG_PERSISTENT is clear: the share is not continuously available.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Durable.V2WithV1Rejected", "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 with SMB2_CREATE_DURABLE_HANDLE_REQUEST fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9.10)",
                    ComplianceCase.Ids("STATUS.CREATE.DURABLE_CONFLICT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("durable-both.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(Guid.NewGuid(), 0, 0), ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "DH2Q with DHnQ");
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Durable.V2Reconnect", "After the connection is lost, SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 from the same ClientGuid reclaims the open; a different CreateGuid fails with STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.12)",
                    ComplianceCase.Ids("FEAT.DURABLE.V2_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            Guid createGuid = Guid.NewGuid();
                            ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("reconnect2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(createGuid, 60000, 0) }).ConfigureAwait(false)).Body);
                            TestAssertions.True(open.FindContext("DH2Q") != null, "Durable v2 handle granted.");
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);
                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            ComplianceMessage wrong = await peer.CreateAsync("reconnect2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, Guid.NewGuid(), 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, wrong, dialect, "DH2C with a different CreateGuid");
                            ComplianceMessage reconnect = await peer.CreateAsync("reconnect2.txt", token, desiredAccess: 0, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reconnect, "DH2C reconnect");
                            ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                            TestAssertions.Equal(open.PersistentFileId, reclaimed.PersistentFileId, "The reconnect returns the durable FileId.Persistent.");
                            await peer.CloseAsync(reclaimed, token).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "Durable.V2IgnoredBelow30", "On a " + ComplianceDialects.Name(dialect) + " connection SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 is not granted: the CREATE succeeds without SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2 ([MS-SMB2] 2.2.13.2.11, 3.3.5.9.10)",
                    ComplianceCase.Ids("FEAT.DURABLE.V2_NOT_BELOW_30"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("no-dh2q.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(Guid.NewGuid(), 0, 0) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with DH2Q on " + ComplianceDialects.Name(dialect));
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.True(open.FindContext("DH2Q") == null, "No SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
            }

            return cases;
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
