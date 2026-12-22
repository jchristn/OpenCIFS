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
    /// SMB2_WRITEFLAG_WRITE_THROUGH ([MS-SMB2] 3.3.5.13) and lock sequence verification for durable opens
    /// ([MS-SMB2] 3.3.5.14).
    /// </summary>
    internal static class ComplianceWriteThroughLockSequenceCases
    {
        private const uint WriteThrough = 0x00000001U;
        private const uint WriteUnbuffered = 0x00000002U;
        private const uint NoIntermediateBuffering = 0x00000008U;
        private const uint Access = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect == SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "WriteThrough.FlagNotValidOn202", "On SMB 2.0.2 SMB2_WRITEFLAG_WRITE_THROUGH is not a valid flag and the check that needs FILE_NO_INTERMEDIATE_BUFFERING does not apply: the WRITE succeeds ([MS-SMB2] 2.2.21, 3.3.5.13)",
                    ComplianceCase.Ids("STATUS.WRITE.WRITE_THROUGH_WITHOUT_BUFFERING"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("wt-202.bin", token, Access, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[16], WriteThrough), 17, "WRITE with SMB2_WRITEFLAG_WRITE_THROUGH", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "WriteThrough.RequiresNoIntermediateBuffering", "SMB2_WRITEFLAG_WRITE_THROUGH on an open created without FILE_NO_INTERMEDIATE_BUFFERING fails with STATUS_INVALID_PARAMETER; with it the WRITE succeeds" + (dialect >= SmbDialect.Smb302 ? ", as does WRITE_THROUGH with SMB2_WRITEFLAG_WRITE_UNBUFFERED" : string.Empty) + " ([MS-SMB2] 3.3.5.13)",
                ComplianceCase.Ids("STATUS.WRITE.WRITE_THROUGH_WITHOUT_BUFFERING"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    ComplianceCreateResponse plain = await tree.OpenAsync("wt-plain.bin", token, Access, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                    await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(plain.PersistentFileId, plain.VolatileFileId, 0, new byte[16], WriteThrough), NtStatus.InvalidParameter, "WRITE_THROUGH without FILE_NO_INTERMEDIATE_BUFFERING", token).ConfigureAwait(false);
                    await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(plain.PersistentFileId, plain.VolatileFileId, 0, new byte[16]), 17, "WRITE without flags", token).ConfigureAwait(false);

                    if (dialect >= SmbDialect.Smb302)
                    {
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(plain.PersistentFileId, plain.VolatileFileId, 0, new byte[16], WriteThrough | WriteUnbuffered), 17, "WRITE_THROUGH with WRITE_UNBUFFERED", token).ConfigureAwait(false);
                    }

                    await tree.CloseAsync(plain, token).ConfigureAwait(false);
                    ComplianceCreateResponse unbuffered = await tree.OpenAsync("wt-unbuffered.bin", token, Access, ComplianceRequests.DispositionOverwriteIf, ComplianceRequests.OptionNonDirectoryFile | NoIntermediateBuffering).ConfigureAwait(false);
                    await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(unbuffered.PersistentFileId, unbuffered.VolatileFileId, 0, new byte[16], WriteThrough), 17, "WRITE_THROUGH on a FILE_NO_INTERMEDIATE_BUFFERING open", token).ConfigureAwait(false);
                    await tree.CloseAsync(unbuffered, token).ConfigureAwait(false);
                }));
            cases.Add(ComplianceCase.Create(dialect, "LockSequence.DurableOpenReplay", "On a durable open a LOCK whose LockSequenceIndex entry holds the same LockSequenceNumber succeeds without being processed; another number resets the entry and the LOCK is processed; index 0 and non-durable opens are not tracked ([MS-SMB2] 3.3.5.14)",
                ComplianceCase.Ids("FEAT.LOCK.SEQUENCE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    ComplianceCreateContext durable = ComplianceDialects.IsSmb3(dialect) ? ComplianceRequests.DurableV2Request(Guid.NewGuid(), 60000, 0) : ComplianceRequests.DurableV1Request();
                    ComplianceMessage created = await tree.CreateAsync("lock-seq.bin", token, Access, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOverwriteIf, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OplockBatch, new ComplianceCreateContext[] { durable }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE");
                    ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                    TestAssertions.True(open.FindContext("DHnQ") != null || open.FindContext("DH2Q") != null, "Durable handle granted.");
                    await ExpectLockAsync(tree, open, LockSequence(1, 1), NtStatus.Success, "First LOCK at index 1, number 1", token).ConfigureAwait(false);
                    await ExpectLockAsync(tree, open, LockSequence(1, 1), NtStatus.Success, "Replay at index 1, number 1 succeeds without processing", token).ConfigureAwait(false);
                    await ExpectLockAsync(tree, open, LockSequence(1, 2), NtStatus.LockNotGranted, "Index 1, number 2 is processed and conflicts", token).ConfigureAwait(false);
                    await ExpectLockAsync(tree, open, LockSequence(1, 1), NtStatus.LockNotGranted, "After the reset, number 1 is processed again", token).ConfigureAwait(false);
                    await ExpectLockAsync(tree, open, LockSequence(0, 1), NtStatus.LockNotGranted, "Index 0 is not tracked", token).ConfigureAwait(false);
                    await tree.CloseAsync(open, token).ConfigureAwait(false);

                    ComplianceCreateResponse plain = await tree.OpenAsync("lock-seq-plain.bin", token, Access, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                    await ExpectLockAsync(tree, plain, LockSequence(2, 3), NtStatus.Success, "LOCK on an open that is not durable", token).ConfigureAwait(false);
                    await ExpectLockAsync(tree, plain, LockSequence(2, 3), NtStatus.LockNotGranted, "The same sequence on an open that is not durable is processed (no resiliency or multichannel is offered)", token).ConfigureAwait(false);
                    await tree.CloseAsync(plain, token).ConfigureAwait(false);
                }));
            return cases;
        }

        private static uint LockSequence(uint index, uint number)
        {
            return (index << 4) | (number & 0xF);
        }

        private static async Task ExpectLockAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, uint lockSequence, NtStatus expected, string because, CancellationToken token)
        {
            byte[] body = ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, lockSequence, new ComplianceLockElement[] { new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately) });

            if (expected == NtStatus.Success)
            {
                await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, body, 4, because, token).ConfigureAwait(false);
            }
            else
            {
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Lock, body, expected, because, token).ConfigureAwait(false);
            }
        }
    }
}
