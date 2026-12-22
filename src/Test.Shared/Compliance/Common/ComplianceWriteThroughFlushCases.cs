namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Write-through reaches stable storage: [MS-FSA] 2.1.5.1 sets Open.Mode from CreateOptions
    /// (FILE_WRITE_THROUGH, FILE_NO_INTERMEDIATE_BUFFERING), and [MS-FSA] 2.1.5.4 flushes a write on such an open
    /// ("If Open.Mode.FILE_WRITE_THROUGH is TRUE, the cache write will also trigger a flush of the cache for that range
    /// to the disk"; an unbuffered write is written to disk). [MS-SMB2] 3.3.5.13 asks the same for
    /// SMB2_WRITEFLAG_WRITE_THROUGH that passes its checks (SHOULD&lt;368&gt;). The flush is seen as a FlushAsync call
    /// through the file-system seam.
    /// </summary>
    internal static class ComplianceWriteThroughFlushCases
    {
        private const uint FlagWriteThrough = 0x00000001U;
        private const uint FlagWriteUnbuffered = 0x00000002U;
        private const uint FileWriteThrough = 0x00000002U;
        private const uint FileNoIntermediateBuffering = 0x00000008U;
        private const uint Access = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            cases.Add(ComplianceCase.Create(dialect, "WriteThrough.OpenModeFlushesEveryWrite", "Every WRITE on an open created with FILE_WRITE_THROUGH, or with FILE_NO_INTERMEDIATE_BUFFERING, is flushed to stable storage without SMB2_WRITEFLAG_WRITE_THROUGH; a plain open's WRITE is not ([MS-FSA] 2.1.5.1, 2.1.5.4; [MS-SMB2] 2.2.13)",
                ComplianceCase.Ids("FEAT.WRITE.WRITE_THROUGH_FLUSH", "CMD.WRITE"),
                async token =>
                {
                    ComplianceFlushCountingFileSystem? seam = null;
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => seam = new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                    await ExpectFlushesAsync(tree, seam!, "wt-plain.bin", ComplianceRequests.OptionNonDirectoryFile, 0, 0, "plain open", token).ConfigureAwait(false);
                    await ExpectFlushesAsync(tree, seam!, "wt-open.bin", ComplianceRequests.OptionNonDirectoryFile | FileWriteThrough, 0, 3, "FILE_WRITE_THROUGH open", token).ConfigureAwait(false);
                    await ExpectFlushesAsync(tree, seam!, "wt-unbuffered.bin", ComplianceRequests.OptionNonDirectoryFile | FileNoIntermediateBuffering, 0, 3, "FILE_NO_INTERMEDIATE_BUFFERING open", token).ConfigureAwait(false);
                }));

            if (dialect != SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "WriteThrough.AcceptedFlagFlushes", "SMB2_WRITEFLAG_WRITE_THROUGH that passes the 3.3.5.13 checks (an open with FILE_NO_INTERMEDIATE_BUFFERING" + (dialect >= SmbDialect.Smb302 ? ", or with SMB2_WRITEFLAG_WRITE_UNBUFFERED" : string.Empty) + ") is flushed to stable storage ([MS-SMB2] 3.3.5.13 SHOULD<368>; [MS-FSA] 2.1.5.4)",
                    ComplianceCase.Ids("FEAT.WRITE.WRITE_THROUGH_FLUSH", "CMD.WRITE"),
                    async token =>
                    {
                        ComplianceFlushCountingFileSystem? seam = null;
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => seam = new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        await ExpectFlushesAsync(tree, seam!, "wt-flag.bin", ComplianceRequests.OptionNonDirectoryFile | FileNoIntermediateBuffering, FlagWriteThrough, 3, "WRITE_THROUGH on a FILE_NO_INTERMEDIATE_BUFFERING open", token).ConfigureAwait(false);

                        if (dialect >= SmbDialect.Smb302)
                        {
                            await ExpectFlushesAsync(tree, seam!, "wt-flag-unbuffered.bin", ComplianceRequests.OptionNonDirectoryFile, FlagWriteThrough | FlagWriteUnbuffered, 3, "WRITE_THROUGH with WRITE_UNBUFFERED on a plain open", token).ConfigureAwait(false);
                        }
                    }));
                cases.Add(ComplianceCase.Create(dialect, "WriteThrough.InteropOptOutFlushes", "With AllowWriteThroughWithoutNoIntermediateBuffering set, SMB2_WRITEFLAG_WRITE_THROUGH on an open without FILE_NO_INTERMEDIATE_BUFFERING succeeds and is flushed to stable storage (the server's documented interop opt-out from the [MS-SMB2] 3.3.5.13 rejection)",
                    ComplianceCase.Ids("FEAT.WRITE.WRITE_THROUGH_FLUSH", "STATUS.WRITE.WRITE_THROUGH_WITHOUT_BUFFERING"),
                    async token =>
                    {
                        ComplianceFlushCountingFileSystem? seam = null;
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.AllowWriteThroughWithoutNoIntermediateBuffering = true, wrapFileSystem: inner => seam = new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        await ExpectFlushesAsync(tree, seam!, "wt-optout.bin", ComplianceRequests.OptionNonDirectoryFile, FlagWriteThrough, 3, "WRITE_THROUGH on a plain open with the opt-out", token).ConfigureAwait(false);
                    }));
            }

            return cases;
        }

        private static async Task ExpectFlushesAsync(ComplianceTreeContext tree, ComplianceFlushCountingFileSystem seam, string name, uint createOptions, uint writeFlags, int expectedFlushes, string because, CancellationToken token)
        {
            ComplianceCreateResponse open = await tree.OpenAsync(name, token, Access, ComplianceRequests.DispositionOverwriteIf, createOptions).ConfigureAwait(false);
            int writesBefore = seam.WriteCount;
            int flushesBefore = seam.FlushCount;

            for (int index = 0; index < 3; index++)
            {
                await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, (ulong)(index * 512), new byte[512], writeFlags), 17, "WRITE " + index + " on the " + because, token).ConfigureAwait(false);
            }

            TestAssertions.Equal(3, seam.WriteCount - writesBefore, "Three writes reached the file system for the " + because + ".");
            TestAssertions.Equal(expectedFlushes, seam.FlushCount - flushesBefore, "Flushes through the seam for three writes on the " + because + ".");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
        }
    }
}
