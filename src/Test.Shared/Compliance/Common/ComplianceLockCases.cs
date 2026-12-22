namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// SMB2 LOCK ([MS-SMB2] 2.2.26, 2.2.27, 3.3.5.14), byte-range conflicts on READ and WRITE ([MS-FSA] 2.1.4.10),
    /// and the asynchronous wait and CANCEL of a blocking lock ([MS-SMB2] 3.3.4.2, 3.3.5.16).
    /// </summary>
    internal static class ComplianceLockCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Lock.LockAndUnlock", "LOCK and unlock a range: StructureSize 4 responses ([MS-SMB2] 2.2.27, 3.3.5.14.1, 3.3.5.14.2)",
                    ComplianceCase.Ids("CMD.LOCK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("lock.txt", token).ConfigureAwait(false);
                        ComplianceMessage locked = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(open, 0, 100, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK", token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(locked.Body, 2, "Reserved"), "Reserved is 0.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(open, 0, 100, ComplianceLockElement.Unlock), 4, "Unlock", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(open, 0, 100, ComplianceLockElement.Shared | ComplianceLockElement.FailImmediately), 4, "Shared LOCK", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.Conflicts", "A conflicting FAIL_IMMEDIATELY lock fails with STATUS_LOCK_NOT_GRANTED; READ and WRITE in another open's exclusive range fail with STATUS_FILE_LOCK_CONFLICT ([MS-SMB2] 3.3.5.14.2, [MS-FSA] 2.1.4.10)",
                    ComplianceCase.Ids("STATUS.LOCK.LOCK_NOT_GRANTED", "STATUS.LOCK.FILE_LOCK_CONFLICT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("conflict.txt", new byte[200], token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("conflict.txt", token).ConfigureAwait(false);
                        ComplianceCreateResponse second = await tree.OpenAsync("conflict.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(first, 0, 100, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, Lock(second, 50, 10, ComplianceLockElement.Shared | ComplianceLockElement.FailImmediately), NtStatus.LockNotGranted, "A shared lock inside another open's exclusive range", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(second.PersistentFileId, second.VolatileFileId, 10, 10), NtStatus.FileLockConflict, "READ inside another open's exclusive range", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(second.PersistentFileId, second.VolatileFileId, 10, new byte[4]), NtStatus.FileLockConflict, "WRITE inside another open's exclusive range", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Read, ComplianceRequests.Read(second.PersistentFileId, second.VolatileFileId, 150, 10), 17, "READ outside the locked range", token).ConfigureAwait(false);
                        await tree.CloseAsync(second, token).ConfigureAwait(false);
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.RangeNotLocked", "Unlocking a range that is not locked fails with STATUS_RANGE_NOT_LOCKED ([MS-SMB2] 3.3.5.14.1, [MS-FSA] 2.1.5.8)",
                    ComplianceCase.Ids("STATUS.LOCK.RANGE_NOT_LOCKED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("unlock.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, Lock(open, 0, 10, ComplianceLockElement.Unlock), NtStatus.RangeNotLocked, "Unlock of an unlocked range", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.InvalidFlags", "Invalid LOCK flag combinations fail with STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.26.1, 3.3.5.14.1, 3.3.5.14.2)",
                    ComplianceCase.Ids("STATUS.LOCK.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("flags.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, Lock(open, 0, 10, ComplianceLockElement.Shared | ComplianceLockElement.Exclusive), NtStatus.InvalidParameter, "SHARED and EXCLUSIVE together", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, Lock(open, 0, 10, ComplianceLockElement.Unlock | ComplianceLockElement.Exclusive), NtStatus.InvalidParameter, "UNLOCK with EXCLUSIVE", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, Lock(open, 0, 10, 0), NtStatus.InvalidParameter, "No lock flags", token).ConfigureAwait(false);
                        byte[] twoLocks = ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, new ComplianceLockElement[]
                        {
                            new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately),
                            new ComplianceLockElement(20, 10, ComplianceLockElement.Unlock)
                        });
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, twoLocks, NtStatus.InvalidParameter, "A lock array that mixes a lock and an unlock", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.ZeroLockCount", "LOCK with LockCount 0 fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.26)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.LOCK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("zero.txt", token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive) }, lockCountOverride: 0);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, body, NtStatus.InvalidParameter, "LockCount 0", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.FileClosed", "LOCK of an unknown FileId fails with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.14)",
                    ComplianceCase.Ids("STATUS.LOCK.FILE_CLOSED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Lock(0x77, 0x99, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately) });
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, body, NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.BlockingLockGoesAsyncAndCancels", "A blocking lock is answered with an interim STATUS_PENDING response and an AsyncId; CANCEL completes it with STATUS_CANCELLED ([MS-SMB2] 3.3.4.2, 3.3.5.16)",
                    ComplianceCase.Ids("FEAT.ASYNC", "CMD.CANCEL", "STATUS.CANCEL.CANCELLED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("blocking.txt", token).ConfigureAwait(false);
                        ComplianceCreateResponse second = await tree.OpenAsync("blocking.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(first, 0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.Lock, Lock(second, 0, 10, ComplianceLockElement.Exclusive)), token).ConfigureAwait(false);
                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "The blocking lock is answered with an interim response");
                        TestAssertions.True(interim.Header.IsAsync, "The interim response has SMB2_FLAGS_ASYNC_COMMAND ([MS-SMB2] 3.3.4.2).");
                        TestAssertions.True(interim.Header.AsyncId != 0, "The interim response carries a nonzero AsyncId.");
                        ComplianceAssert.StructureSize(9, interim, "Interim response");
                        TestAssertions.True(interim.Header.Credits >= 1, "The interim response grants credits ([MS-SMB2] 3.3.4.2).");
                        ComplianceRequest cancel = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        cancel.AsyncId = interim.Header.AsyncId;
                        cancel.MessageId = 0;
                        cancel.CreditCharge = 0;
                        cancel.CreditRequest = 0;
                        await tree.Connection.SendAsync(cancel, token).ConfigureAwait(false);
                        ComplianceMessage final = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.Cancelled, final, dialect, "The canceled lock");
                        TestAssertions.True(final.Header.IsAsync && final.Header.AsyncId == interim.Header.AsyncId, "The final response keeps the AsyncId.");
                        TestAssertions.Equal((ushort)0, final.Header.Credits, "The final response of an async request grants no credits ([MS-SMB2] 3.3.4.4).");
                        await tree.CloseAsync(second, token).ConfigureAwait(false);
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.BlockingLockCompletes", "A blocking lock completes when the conflicting lock is released ([MS-SMB2] 3.3.4.2, 3.3.5.14.2)",
                    ComplianceCase.Ids("FEAT.ASYNC"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("wait.txt", token).ConfigureAwait(false);
                        ComplianceCreateResponse second = await tree.OpenAsync("wait.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(first, 0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.Lock, Lock(second, 0, 10, ComplianceLockElement.Exclusive)), token).ConfigureAwait(false);
                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "Interim response");
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        ulong unlockId = await tree.Connection.SendAsync(tree.Request(Smb2Command.Lock, Lock(first, 0, 10, ComplianceLockElement.Unlock)), token).ConfigureAwait(false);
                        ComplianceMessage final = await tree.Connection.ReceiveResponseAsync(messageId, token, others: others).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, final, "The waiting lock is granted");
                        ComplianceAssert.StructureSize(4, final, "LOCK response");

                        if (!others.Exists(message => message.Header.MessageId == unlockId))
                        {
                            ComplianceAssert.Status(NtStatus.Success, await tree.Connection.ReceiveResponseAsync(unlockId, token).ConfigureAwait(false), "Unlock");
                        }

                        await tree.CloseAsync(second, token).ConfigureAwait(false);
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Lock.CloseReleasesLocks", "Closing an open releases its byte-range locks ([MS-FSA] 2.1.5.4)",
                    ComplianceCase.Ids("FEAT.LOCK.RELEASE_ON_CLOSE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("release.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(first, 0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK", token).ConfigureAwait(false);
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                        ComplianceCreateResponse second = await tree.OpenAsync("release.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, Lock(second, 0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately), 4, "LOCK after the holder closed", token).ConfigureAwait(false);
                        await tree.CloseAsync(second, token).ConfigureAwait(false);
                    })
            };
        }

        private static byte[] Lock(ComplianceCreateResponse open, ulong offset, ulong length, uint flags)
        {
            return ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(offset, length, flags) });
        }
    }
}
