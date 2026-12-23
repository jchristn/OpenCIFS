namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Clients that drop their TCP connection (a reset, no LOGOFF, no CLOSE) in the middle of an operation: inside a
    /// WRITE frame, while a blocking LOCK waits, with a CHANGE_NOTIFY pending, and while the server waits for their
    /// break acknowledgment. [MS-SMB2] 3.3.7.1: when the connection is lost the server closes its opens, which releases
    /// their share modes and byte-range locks ([MS-FSA] 2.1.5.4), and keeps a durable open for reconnection
    /// ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12) until its timeout ([MS-SMB2] 3.3.2.2). Every case then checks that another
    /// client can take what the dropped one held and that the server keeps no connection, open, storage handle,
    /// pending notification or shared-state entry, and reports no exception.
    /// </summary>
    internal static class ServerAbruptDisconnectSuite
    {
        internal const string SuiteId = "Stress-AbruptDisconnect";

        private const uint LockShared = 0x00000001U;

        private const uint LockExclusive = 0x00000002U;

        private const uint LockUnlock = 0x00000004U;

        private const uint LockFailImmediately = 0x00000010U;

        private const uint LeaseFull = 0x00000007U;

        private const ushort OplockBreakCommand = 0x0012;

        private static readonly TimeSpan _ReleaseLimit = TimeSpan.FromSeconds(10);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server state after clients drop their connection mid-operation",
                cases: new List<TestCaseDescriptor>
                {
                    Case("ResetInsideWriteFrameReleasesOpenAndLock", "A reset after half of a WRITE frame releases the open's share mode and byte-range lock", ResetInsideWriteFrameReleasesOpenAndLockAsync),
                    Case("ResetsRightAfterWritesLeaveNothingBehind", "Fifty connections that send a WRITE and reset before its response leave no open, handle or exception", ResetsRightAfterWritesLeaveNothingBehindAsync),
                    Case("ResetOfWaitingLockerDoesNotTakeTheLockLater", "A connection reset while its blocking LOCK waits is never granted the range: a third client locks it once the holder unlocks", ResetOfWaitingLockerDoesNotTakeTheLockLaterAsync),
                    Case("ResetOfLockHolderGrantsTheWaitingLock", "When the holder of a range resets its connection, the blocking LOCK that waited for the range is granted", ResetOfLockHolderGrantsTheWaitingLockAsync),
                    Case("ResetWithPendingChangeNotifyReleasesTheWatch", "A reset with a CHANGE_NOTIFY pending ends the watch, and another client can then delete the directory", ResetWithPendingChangeNotifyReleasesTheWatchAsync),
                    Case("ResetBeforeLeaseBreakAckLetsConflictingOpenProceed", "A lease holder that resets instead of acknowledging the break lets the conflicting CREATE finish at once, not after the acknowledgment timeout", ResetBeforeLeaseBreakAckLetsConflictingOpenProceedAsync),
                    Case("ResetBeforeOplockBreakAckLetsConflictingOpenProceed", "A batch-oplock holder that resets instead of acknowledging the break lets the conflicting CREATE finish at once", ResetBeforeOplockBreakAckLetsConflictingOpenProceedAsync),
                    Case("DurableOpenSurvivesResetWithItsLockAndReconnects", "A durable open survives a reset with its data and byte-range lock, reconnects on a new connection, and releases the lock when closed", DurableOpenSurvivesResetWithItsLockAndReconnectsAsync),
                    Case("DetachedDurableOpenIsReleasedAfterItsTimeout", "A durable open that is never reconnected is closed when its timeout lapses, releasing its share mode", DetachedDurableOpenIsReleasedAfterItsTimeoutAsync),
                    Case("ResetsDuringSetupLeaveNoConnection", "Connections reset after NEGOTIATE, inside SESSION_SETUP, and after TREE_CONNECT leave no connection state behind", ResetsDuringSetupLeaveNoConnectionAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> execute)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: execute);
        }

        private static Task<StressServer> StartAsync(CancellationToken token)
        {
            return StressServer.StartAsync(
                options =>
                {
                    options.RequireSigning = false;
                    options.RequireEncryptionForSmb3 = false;
                    options.BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(30);
                },
                token);
        }

        private static async Task ResetInsideWriteFrameReleasesOpenAndLockAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            RawSmbPeer writer = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await writer.OpenAsync("partial.bin", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await writer.LockAsync(open, 0, 16, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "LOCK");

            // Half of a 64 KiB WRITE frame: the length prefix promises more bytes than ever arrive.
            byte[] body = ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[65536]);
            byte[] message = new byte[ComplianceHeader.Size + body.Length];
            new ComplianceHeader { Command = (ushort)Smb2Command.Write, MessageId = writer.Connection.NextMessageId, TreeId = writer.TreeId, SessionId = writer.Connection.CurrentSession!.SessionId, Credits = 1 }.WriteTo(message);
            Buffer.BlockCopy(body, 0, message, ComplianceHeader.Size, body.Length);
            byte[] frame = new byte[4 + message.Length];
            frame[1] = (byte)(message.Length >> 16);
            frame[2] = (byte)(message.Length >> 8);
            frame[3] = (byte)message.Length;
            Buffer.BlockCopy(message, 0, frame, 4, message.Length);
            await writer.Connection.SendRawAsync(frame.AsSpan(0, frame.Length / 2).ToArray(), token).ConfigureAwait(false);
            writer.Abort();
            await writer.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the writer reset inside a WRITE frame", token).ConfigureAwait(false);

            await using RawSmbPeer other = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse reopened = await other.OpenAsync("partial.bin", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await other.LockAsync(reopened, 0, 16, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "The range the dropped connection locked is free ([MS-FSA] 2.1.5.4)");
            ComplianceAssert.Status(NtStatus.Success, await other.CloseAsync(reopened, token).ConfigureAwait(false), "CLOSE");
            await other.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the second client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task ResetsRightAfterWritesLeaveNothingBehindAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            byte[] data = new byte[60000];
            new Random(7).NextBytes(data);

            for (int index = 0; index < 50; index++)
            {
                RawSmbPeer peer = await RawSmbPeer.ConnectAsync(server, index % 2 == 0 ? SmbDialect.Smb311 : SmbDialect.Smb21, token).ConfigureAwait(false);
                ComplianceCreateResponse open = await peer.OpenAsync("burst-" + index + ".bin", token, oplock: index % 3 == 0 ? ComplianceRequests.OplockBatch : ComplianceRequests.OplockNone).ConfigureAwait(false);

                for (int write = 0; write < 4; write++)
                {
                    await peer.SendAsync(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, (ulong)(write * data.Length), data), token).ConfigureAwait(false);
                }

                peer.Abort();
                await peer.DisposeAsync().ConfigureAwait(false);
            }

            await server.AssertReleasedAsync(_ReleaseLimit, "After fifty connections reset with WRITEs in flight", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task ResetOfWaitingLockerDoesNotTakeTheLockLaterAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            await using RawSmbPeer holder = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse held = await holder.OpenAsync("locked.bin", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await holder.LockAsync(held, 0, 100, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "Holder LOCK");

            RawSmbPeer waiter = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse waiting = await waiter.OpenAsync("locked.bin", token).ConfigureAwait(false);
            ulong lockId = await waiter.SendAsync(Smb2Command.Lock, RawSmbPeer.LockBody(waiting, 0, 100, LockExclusive), token).ConfigureAwait(false);
            ComplianceMessage interim = await waiter.Connection.ReceiveResponseAsync(lockId, token, returnInterim: true).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Pending, interim, "A blocking LOCK on a held range goes async ([MS-SMB2] 3.3.5.14)");
            waiter.Abort();
            await waiter.DisposeAsync().ConfigureAwait(false);
            await WaitForAsync(() => server.HostCount == 1, "the waiter's connection to be gone", token).ConfigureAwait(false);

            ComplianceAssert.Status(NtStatus.Success, await holder.LockAsync(held, 0, 100, LockUnlock, token).ConfigureAwait(false), "Holder UNLOCK");
            await Task.Delay(200, token).ConfigureAwait(false);
            await using RawSmbPeer third = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse thirdOpen = await third.OpenAsync("locked.bin", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await third.LockAsync(thirdOpen, 0, 100, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "The range is free after the unlock: the dropped waiter was not granted it");
            ComplianceAssert.Status(NtStatus.Success, await third.CloseAsync(thirdOpen, token).ConfigureAwait(false), "CLOSE");
            ComplianceAssert.Status(NtStatus.Success, await holder.CloseAsync(held, token).ConfigureAwait(false), "CLOSE");
            await third.DisposeAsync().ConfigureAwait(false);
            await holder.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After every client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task ResetOfLockHolderGrantsTheWaitingLockAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            RawSmbPeer holder = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse held = await holder.OpenAsync("locked.bin", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await holder.LockAsync(held, 0, 100, LockShared | LockFailImmediately, token).ConfigureAwait(false), "Holder shared LOCK");

            await using RawSmbPeer waiter = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse waiting = await waiter.OpenAsync("locked.bin", token).ConfigureAwait(false);
            ulong lockId = await waiter.SendAsync(Smb2Command.Lock, RawSmbPeer.LockBody(waiting, 10, 10, LockExclusive), token).ConfigureAwait(false);
            ComplianceMessage interim = await waiter.Connection.ReceiveResponseAsync(lockId, token, returnInterim: true).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Pending, interim, "A blocking LOCK on a held range goes async ([MS-SMB2] 3.3.5.14)");
            Stopwatch watch = Stopwatch.StartNew();
            holder.Abort();
            await holder.DisposeAsync().ConfigureAwait(false);
            ComplianceMessage granted = await waiter.Connection.ReceiveResponseAsync(lockId, token, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, granted, "The waiting LOCK is granted once the holder's connection is gone");
            TestAssertions.True(watch.Elapsed < TimeSpan.FromSeconds(5), "The waiting LOCK was granted " + watch.Elapsed.TotalMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) + " ms after the reset.");
            ComplianceAssert.Status(NtStatus.Success, await waiter.CloseAsync(waiting, token).ConfigureAwait(false), "CLOSE");
            await waiter.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After every client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task ResetWithPendingChangeNotifyReleasesTheWatchAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            Directory.CreateDirectory(Path.Combine(server.SharePath, "watched"));
            RawSmbPeer watcher = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await watcher.OpenAsync("watched", token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ulong notifyId = await watcher.SendAsync(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(directory.PersistentFileId, directory.VolatileFileId, 0, 4096, 0x00000FFFU), token).ConfigureAwait(false);
            ComplianceMessage interim = await watcher.Connection.ReceiveResponseAsync(notifyId, token, returnInterim: true).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Pending, interim, "CHANGE_NOTIFY goes async ([MS-SMB2] 3.3.5.19)");
            TestAssertions.Equal(1L, server.PendingNotifyCount, "One CHANGE_NOTIFY is pending.");
            watcher.Abort();
            await watcher.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the watcher reset", token).ConfigureAwait(false);

            await using RawSmbPeer other = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse deleting = await other.OpenAsync("watched", token, shareAccess: ComplianceRequests.ShareNone, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await other.CloseAsync(deleting, token).ConfigureAwait(false), "CLOSE with delete-on-close");
            TestAssertions.False(Directory.Exists(Path.Combine(server.SharePath, "watched")), "The directory the dropped watcher held is deleted.");
            await other.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the second client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static Task ResetBeforeLeaseBreakAckLetsConflictingOpenProceedAsync(CancellationToken token)
        {
            return ResetBeforeBreakAckAsync(lease: true, token);
        }

        private static Task ResetBeforeOplockBreakAckLetsConflictingOpenProceedAsync(CancellationToken token)
        {
            return ResetBeforeBreakAckAsync(lease: false, token);
        }

        private static async Task ResetBeforeBreakAckAsync(bool lease, CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            RawSmbPeer holder = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            List<ComplianceCreateContext>? contexts = lease ? new List<ComplianceCreateContext> { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseFull, Guid.Empty) } : null;
            ComplianceCreateResponse held = await holder.OpenAsync("cached.bin", token, oplock: lease ? ComplianceRequests.OplockLease : ComplianceRequests.OplockBatch, contexts: contexts).ConfigureAwait(false);
            TestAssertions.Equal(lease ? ComplianceRequests.OplockLease : ComplianceRequests.OplockBatch, held.OplockLevel, "The holder is granted the caching it asked for.");

            await using RawSmbPeer breaker = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            Stopwatch watch = Stopwatch.StartNew();
            ulong createId = await breaker.SendAsync(Smb2Command.Create, ComplianceRequests.Create("cached.bin", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile), token).ConfigureAwait(false);

            // The holder sees its break notification ([MS-SMB2] 2.2.23) and drops the connection instead of answering.
            await ReceiveBreakAsync(holder, token).ConfigureAwait(false);

            holder.Abort();
            await holder.DisposeAsync().ConfigureAwait(false);
            ComplianceMessage created = await breaker.Connection.ReceiveResponseAsync(createId, token, TimeSpan.FromSeconds(25)).ConfigureAwait(false);
            watch.Stop();
            ComplianceAssert.Status(NtStatus.Success, created, "The conflicting CREATE succeeds once the holder is gone");
            TestAssertions.True(
                watch.Elapsed < TimeSpan.FromSeconds(5),
                "The conflicting CREATE finished " + watch.Elapsed.TotalMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) + " ms after it was sent; with the holder's connection gone ([MS-SMB2] 3.3.7.1) it must not wait for the 30 s acknowledgment timeout.");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
            ComplianceAssert.Status(NtStatus.Success, await breaker.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            await breaker.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After every client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task DurableOpenSurvivesResetWithItsLockAndReconnectsAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            Guid clientGuid = Guid.NewGuid();
            Guid createGuid = Guid.NewGuid();
            byte[] data = new byte[50000];
            new Random(11).NextBytes(data);
            RawSmbPeer first = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token, clientGuid).ConfigureAwait(false);
            ComplianceCreateResponse durable = await first.OpenAsync(
                "durable.bin",
                token,
                oplock: ComplianceRequests.OplockBatch,
                contexts: new List<ComplianceCreateContext> { ComplianceRequests.DurableV2Request(createGuid, 60000, 0) }).ConfigureAwait(false);
            TestAssertions.True(durable.FindContext("DH2Q") != null, "The server grants the durable open ([MS-SMB2] 3.3.5.9.10).");
            ComplianceAssert.Status(NtStatus.Success, await first.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(durable.PersistentFileId, durable.VolatileFileId, 0, data), token).ConfigureAwait(false), "WRITE");
            ComplianceAssert.Status(NtStatus.Success, await first.LockAsync(durable, 0, 8, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "LOCK");
            first.Abort();
            await first.DisposeAsync().ConfigureAwait(false);
            await WaitForAsync(() => server.DetachedDurableOpenCount == 1 && server.HostCount == 0, "the durable open to be detached", token).ConfigureAwait(false);

            RawSmbPeer second = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token, clientGuid).ConfigureAwait(false);
            ComplianceMessage reconnect = await second.CreateAsync(
                "durable.bin",
                token,
                oplock: ComplianceRequests.OplockBatch,
                contexts: new List<ComplianceCreateContext> { ComplianceRequests.DurableV2Reconnect(durable.PersistentFileId, durable.VolatileFileId, createGuid, 0) }).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, reconnect, "The durable open reconnects on a new connection ([MS-SMB2] 3.3.5.9.12)");
            ComplianceCreateResponse reconnected = ComplianceCreateResponse.Parse(reconnect.Body);
            TestAssertions.Equal(0L, server.DetachedDurableOpenCount, "The reconnected open is no longer detached.");
            ComplianceMessage read = await second.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(reconnected.PersistentFileId, reconnected.VolatileFileId, 0, (uint)data.Length), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, read, "READ through the reconnected open");
            int dataOffset = read.Body[2] - ComplianceHeader.Size;
            int dataLength = BitConverter.ToInt32(read.Body, 4);
            TestAssertions.SequenceEqual(data, read.Body.AsSpan(dataOffset, dataLength).ToArray(), "The reconnected open reads what was written before the reset.");

            // The lock moved with the open: another open cannot take the range, and after CLOSE it can.
            await using RawSmbPeer third = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ulong thirdCreateId = await third.SendAsync(Smb2Command.Create, ComplianceRequests.Create("durable.bin", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile), token).ConfigureAwait(false);

            // The reconnected open kept its batch oplock: it is broken for the third open and acknowledged ([MS-SMB2] 3.3.4.6, 3.3.5.22.1).
            ComplianceMessage notification = await ReceiveBreakAsync(second, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await second.ExchangeAsync(Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(reconnected.PersistentFileId, reconnected.VolatileFileId, notification.Body[2]), token).ConfigureAwait(false), "OPLOCK_BREAK acknowledgment");
            ComplianceMessage thirdCreate = await third.Connection.ReceiveResponseAsync(thirdCreateId, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, thirdCreate, "The third open");
            ComplianceCreateResponse thirdOpen = ComplianceCreateResponse.Parse(thirdCreate.Body);
            ComplianceMessage refused = await third.LockAsync(thirdOpen, 0, 8, LockExclusive | LockFailImmediately, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.LockNotGranted, refused, "The reconnected durable open still holds its byte-range lock");
            ComplianceAssert.Status(NtStatus.Success, await second.CloseAsync(reconnected, token).ConfigureAwait(false), "CLOSE of the reconnected open");
            ComplianceAssert.Status(NtStatus.Success, await third.LockAsync(thirdOpen, 0, 8, LockExclusive | LockFailImmediately, token).ConfigureAwait(false), "The range is free once the durable open is closed");
            ComplianceAssert.Status(NtStatus.Success, await third.CloseAsync(thirdOpen, token).ConfigureAwait(false), "CLOSE");
            await second.DisposeAsync().ConfigureAwait(false);
            await third.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After every client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task DetachedDurableOpenIsReleasedAfterItsTimeoutAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            RawSmbPeer first = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse durable = await first.OpenAsync(
                "expiring.bin",
                token,
                shareAccess: ComplianceRequests.ShareNone,
                oplock: ComplianceRequests.OplockBatch,
                contexts: new List<ComplianceCreateContext> { ComplianceRequests.DurableV2Request(Guid.NewGuid(), 1500, 0) }).ConfigureAwait(false);
            TestAssertions.True(durable.FindContext("DH2Q") != null, "The server grants the durable open.");
            first.Abort();
            await first.DisposeAsync().ConfigureAwait(false);
            await WaitForAsync(() => server.DetachedDurableOpenCount == 1, "the durable open to be detached", token).ConfigureAwait(false);

            // No client does anything: the server's own timer must close the open ([MS-SMB2] 3.3.2.2).
            await server.AssertReleasedAsync(TimeSpan.FromSeconds(15), "After the 1.5 s durable timeout lapsed with no reconnect", token).ConfigureAwait(false);
            await using RawSmbPeer other = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse reopened = await other.OpenAsync("expiring.bin", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await other.CloseAsync(reopened, token).ConfigureAwait(false), "CLOSE");
            await other.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the second client closed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task ResetsDuringSetupLeaveNoConnectionAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);

            for (int index = 0; index < 30; index++)
            {
                ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);

                try
                {
                    ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false), "NEGOTIATE");

                    if (index % 3 == 1)
                    {
                        // The first SESSION_SETUP leg, then a reset with the session in progress.
                        byte[] body = ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, ComplianceSteps.FirstLegToken());
                        ComplianceMessage first = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.SessionSetup, body) { SessionId = 0 }, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.MoreProcessingRequired, first, "First SESSION_SETUP leg");
                    }
                    else if (index % 3 == 2)
                    {
                        ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "SESSION_SETUP");
                        ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.TreeConnectAsync(connection, TestEnvironmentDefaults.DefaultShareName, token).ConfigureAwait(false), "TREE_CONNECT");
                    }
                }
                finally
                {
                    connection.Abort();
                    await connection.DisposeAsync().ConfigureAwait(false);
                }
            }

            await server.AssertReleasedAsync(_ReleaseLimit, "After thirty connections reset during setup", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task<ComplianceMessage> ReceiveBreakAsync(RawSmbPeer peer, CancellationToken token)
        {
            while (true)
            {
                ComplianceFrame frame = await peer.Connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                foreach (ComplianceMessage message in frame.Messages)
                {
                    if (message.Header.Command == OplockBreakCommand && message.Header.MessageId == ulong.MaxValue)
                    {
                        return message;
                    }
                }
            }
        }

        private static async Task WaitForAsync(Func<bool> condition, string what, CancellationToken token)
        {
            Stopwatch watch = Stopwatch.StartNew();

            while (!condition())
            {
                if (watch.Elapsed > _ReleaseLimit)
                {
                    throw new TimeoutException("Timed out after " + _ReleaseLimit.TotalSeconds + " s waiting for " + what + ".");
                }

                await Task.Delay(25, token).ConfigureAwait(false);
            }
        }
    }
}
