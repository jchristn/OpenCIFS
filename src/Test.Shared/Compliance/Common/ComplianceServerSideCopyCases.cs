namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Server-side copy: FSCTL_SRV_REQUEST_RESUME_KEY ([MS-SMB2] 3.3.5.15.5) and FSCTL_SRV_COPYCHUNK and
    /// FSCTL_SRV_COPYCHUNK_WRITE ([MS-SMB2] 3.3.5.15.6, 3.3.5.15.6.1, 3.3.5.15.6.2), through the in-memory store's
    /// IOpenCifsFileSystemServerSideCopy and through the read-and-write fallback of a store without it.
    /// </summary>
    internal static class ComplianceServerSideCopyCases
    {
        private const uint FsctlSrvRequestResumeKey = 0x00140078U;
        private const uint FsctlSrvCopyChunk = 0x001440F2U;
        private const uint FsctlSrvCopyChunkWrite = 0x001480F2U;
        private const int IoctlOutputOffsetPosition = 32;
        private const int IoctlOutputCountPosition = 36;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "ServerSideCopy.ResumeKey", "FSCTL_SRV_REQUEST_RESUME_KEY returns a 24-byte key unique to the open in an OutputCount of 32, the same key each time; a MaxOutputResponse below 32 fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.15.5, 2.2.32.3)",
                    ComplianceCase.Ids("FSCTL.SRV_REQUEST_RESUME_KEY", "COPYCHUNK.RESUME_KEY.UNIQUE", "COPYCHUNK.RESUME_KEY.MAX_OUTPUT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("key-a.txt", token).ConfigureAwait(false);
                        ComplianceCreateResponse second = await tree.OpenAsync("key-b.txt", token).ConfigureAwait(false);
                        byte[] key = await ResumeKeyAsync(tree, first, token).ConfigureAwait(false);
                        byte[] again = await ResumeKeyAsync(tree, first, token).ConfigureAwait(false);
                        byte[] other = await ResumeKeyAsync(tree, second, token).ConfigureAwait(false);
                        TestAssertions.True(key.AsSpan().SequenceEqual(again), "Open.ResumeKey is the same for every request on the open.");
                        TestAssertions.False(key.AsSpan().SequenceEqual(other), "Every open has its own resume key ([MS-SMB2] 3.3.5.15.5).");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvRequestResumeKey, first.PersistentFileId, first.VolatileFileId, Array.Empty<byte>(), 31), NtStatus.InvalidParameter, "FSCTL_SRV_REQUEST_RESUME_KEY with MaxOutputResponse 31", token).ConfigureAwait(false);
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                        await tree.CloseAsync(second, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.Copy", "FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE copy each chunk in order and return ChunksWritten, ChunkBytesWritten 0 and TotalBytesWritten in an OutputCount of 12 ([MS-SMB2] 3.3.5.15.6, 2.2.32.1)",
                    ComplianceCase.Ids("FSCTL.SRV_COPYCHUNK", "FSCTL.SRV_COPYCHUNK_WRITE", "COPYCHUNK.SUCCESS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await CopyAndVerifyAsync(tree, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.Fallback", "A store without IOpenCifsFileSystemServerSideCopy copies through reads and writes with the same result, including overlapping ranges of one file ([MS-SMB2] 3.3.5.15.6)",
                    ComplianceCase.Ids("COPYCHUNK.FALLBACK", "COPYCHUNK.SAME_FILE"),
                    async token =>
                    {
                        await using ComplianceTreeContext plain = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        await CopyAndVerifyAsync(plain, token).ConfigureAwait(false);
                        await OverlapAsync(plain, token).ConfigureAwait(false);
                        await using ComplianceTreeContext memory = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await OverlapAsync(memory, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.Access", "A server-side copy fails with STATUS_ACCESS_DENIED when the source lacks FILE_READ_DATA (FILE_EXECUTE grants it, 3.3.5.9), the destination lacks FILE_WRITE_DATA and FILE_APPEND_DATA, or, for FSCTL_SRV_COPYCHUNK only, the destination lacks FILE_READ_DATA ([MS-SMB2] 3.3.5.15.6)",
                    ComplianceCase.Ids("COPYCHUNK.ACCESS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("access-src.txt", Pattern(4096, 3), token).ConfigureAwait(false);
                        ComplianceCreateResponse noRead = await tree.OpenAsync("access-src.txt", token, ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse execute = await tree.OpenAsync("access-src.txt", token, ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize | 0x00000020U, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse source = await tree.OpenAsync("access-src.txt", token, ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse full = await tree.OpenAsync("access-dst.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        ComplianceCreateResponse writeOnly = await tree.OpenAsync("access-dst.txt", token, ComplianceRequests.FileWriteData | ComplianceRequests.FileAppendData | ComplianceRequests.Synchronize, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse readOnly = await tree.OpenAsync("access-dst.txt", token, ComplianceRequests.FileReadData | ComplianceRequests.Synchronize, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        byte[] noReadKey = await ResumeKeyAsync(tree, noRead, token).ConfigureAwait(false);
                        byte[] sourceKey = await ResumeKeyAsync(tree, source, token).ConfigureAwait(false);
                        byte[] chunk = CopyInput(sourceKey, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 4096 });

                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, full.PersistentFileId, full.VolatileFileId, CopyInput(noReadKey, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 4096 }), 12), NtStatus.AccessDenied, "Source open without FILE_READ_DATA or FILE_EXECUTE", token).ConfigureAwait(false);
                        ComplianceMessage executeCopy = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, full.PersistentFileId, full.VolatileFileId, CopyInput(await ResumeKeyAsync(tree, execute, token).ConfigureAwait(false), new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 4096 }), 12), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, executeCopy, "[MS-SMB2] 3.3.5.9: a source opened with FILE_EXECUTE has FILE_READ_DATA in Open.GrantedAccess");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunkWrite, readOnly.PersistentFileId, readOnly.VolatileFileId, chunk, 12), NtStatus.AccessDenied, "Destination open without FILE_WRITE_DATA or FILE_APPEND_DATA", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, writeOnly.PersistentFileId, writeOnly.VolatileFileId, chunk, 12), NtStatus.AccessDenied, "FSCTL_SRV_COPYCHUNK to a destination without FILE_READ_DATA", token).ConfigureAwait(false);
                        ComplianceCreateResponse writeExecute = await tree.OpenAsync("access-dst.txt", token, ComplianceRequests.FileWriteData | ComplianceRequests.FileAppendData | ComplianceRequests.Synchronize | 0x00000020U, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, writeExecute.PersistentFileId, writeExecute.VolatileFileId, chunk, 12), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.9: a destination opened with FILE_EXECUTE has FILE_READ_DATA in Open.GrantedAccess");
                        await tree.CloseAsync(writeExecute, token).ConfigureAwait(false);
                        ComplianceMessage copyWrite = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunkWrite, writeOnly.PersistentFileId, writeOnly.VolatileFileId, chunk, 12), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, copyWrite, "FSCTL_SRV_COPYCHUNK_WRITE needs no FILE_READ_DATA on the destination");
                        ExpectCounts(copyWrite, 1, 0, 4096, "FSCTL_SRV_COPYCHUNK_WRITE");

                        await tree.CloseAsync(noRead, token).ConfigureAwait(false);
                        await tree.CloseAsync(execute, token).ConfigureAwait(false);
                        await tree.CloseAsync(source, token).ConfigureAwait(false);
                        await tree.CloseAsync(full, token).ConfigureAwait(false);
                        await tree.CloseAsync(writeOnly, token).ConfigureAwait(false);
                        await tree.CloseAsync(readOnly, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.InvalidParameter", "A copy whose input is short, whose ChunkCount, chunk Length or total exceeds the server's limits, whose chunk Length is 0 or whose TargetOffset is negative fails with STATUS_INVALID_PARAMETER and a SRV_COPYCHUNK_RESPONSE carrying ServerSideCopyMaxNumberofChunks, ServerSideCopyMaxChunkSize and ServerSideCopyMaxDataSize; a MaxOutputResponse below 12 fails with a plain STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.15.6, 3.3.5.15.6.2)",
                    ComplianceCase.Ids("COPYCHUNK.INVALID_PARAMETER", "COPYCHUNK.MAX_OUTPUT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options =>
                        {
                            options.ServerSideCopyMaximumChunkCount = 4;
                            options.ServerSideCopyMaximumChunkSize = 8192;
                            options.ServerSideCopyMaximumDataSize = 16384;
                        }).ConfigureAwait(false);
                        await tree.SeedFileAsync("limits-src.txt", Pattern(4096, 1), token).ConfigureAwait(false);
                        ComplianceCreateResponse source = await tree.OpenAsync("limits-src.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse destination = await tree.OpenAsync("limits-dst.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] key = await ResumeKeyAsync(tree, source, token).ConfigureAwait(false);
                        List<byte[]> invalid = new List<byte[]>();
                        invalid.Add(CopyInput(key, new ulong[] { 0, 0, 0, 0, 0 }, new ulong[] { 0, 0, 0, 0, 0 }, new uint[] { 1, 1, 1, 1, 1 }));
                        invalid.Add(CopyInput(key, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 8193 }));
                        invalid.Add(CopyInput(key, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 0 }));
                        invalid.Add(CopyInput(key, new ulong[] { 0, 0, 0 }, new ulong[] { 0, 0, 0 }, new uint[] { 8192, 8192, 1 }));
                        invalid.Add(CopyInput(key, new ulong[] { 0 }, new ulong[] { 0x8000000000000000UL }, new uint[] { 16 }));
                        byte[] truncated = CopyInput(key, new ulong[] { 0, 0 }, new ulong[] { 0, 0 }, new uint[] { 16, 16 });
                        invalid.Add(truncated.AsSpan(0, truncated.Length - 4).ToArray());

                        for (int index = 0; index < invalid.Count; index++)
                        {
                            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, invalid[index], 12), token).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.InvalidParameter, response, "Invalid copy request " + index);
                            ComplianceAssert.StructureSize(49, response, "The invalid parameter response is an IOCTL response ([MS-SMB2] 3.3.5.15.6.2)");
                            ExpectCounts(response, 4, 8192, 16384, "Invalid copy request " + index);
                        }

                        byte[] valid = CopyInput(key, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 16 });
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, valid, 11), NtStatus.InvalidParameter, "MaxOutputResponse below SRV_COPYCHUNK_RESPONSE", token).ConfigureAwait(false);
                        byte[] data = await ReadAllAsync(tree, destination, token).ConfigureAwait(false);
                        TestAssertions.Equal(0, data.Length, "No rejected request copied anything.");
                        await tree.CloseAsync(source, token).ConfigureAwait(false);
                        await tree.CloseAsync(destination, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.SourceKey", "A SourceKey no open has fails with STATUS_OBJECT_NAME_NOT_FOUND, and so does the key of an open in another session ([MS-SMB2] 3.3.5.15.6)",
                    ComplianceCase.Ids("COPYCHUNK.UNKNOWN_KEY", "COPYCHUNK.OTHER_SESSION"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("key-src.txt", Pattern(4096, 2), token).ConfigureAwait(false);
                        ComplianceCreateResponse source = await tree.OpenAsync("key-src.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse destination = await tree.OpenAsync("key-dst.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] unknown = new byte[24];
                        new Random(7).NextBytes(unknown);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, CopyInput(unknown, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 16 }), 12), NtStatus.ObjectNameNotFound, "Unknown SourceKey", token).ConfigureAwait(false);
                        byte[] key = await ResumeKeyAsync(tree, source, token).ConfigureAwait(false);
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse peerDestination = await peer.OpenAsync("key-peer.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(peer, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, peerDestination.PersistentFileId, peerDestination.VolatileFileId, CopyInput(key, new ulong[] { 0 }, new ulong[] { 0 }, new uint[] { 16 }), 12), NtStatus.ObjectNameNotFound, "SourceKey of an open in another session", token).ConfigureAwait(false);
                        TestAssertions.Equal(0, (await ReadAllAsync(peer, peerDestination, token).ConfigureAwait(false)).Length, "Nothing was copied across sessions.");
                        await peer.CloseAsync(peerDestination, token).ConfigureAwait(false);
                        await tree.CloseAsync(source, token).ConfigureAwait(false);
                        await tree.CloseAsync(destination, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ServerSideCopy.Failure", "A chunk whose source range passes the end of the source fails the copy with the chunks written so far; a byte-range lock that conflicts with a chunk fails it before anything is copied; both responses carry SRV_COPYCHUNK_RESPONSE ([MS-SMB2] 3.3.5.15.6, 3.3.5.15.6.1)",
                    ComplianceCase.Ids("COPYCHUNK.FAILURE_RESPONSE", "COPYCHUNK.LOCK_CONFLICT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("fail-src.txt", Pattern(8192, 4), token).ConfigureAwait(false);
                        ComplianceCreateResponse source = await tree.OpenAsync("fail-src.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceCreateResponse destination = await tree.OpenAsync("fail-dst.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] key = await ResumeKeyAsync(tree, source, token).ConfigureAwait(false);
                        ComplianceMessage exceed = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, CopyInput(key, new ulong[] { 0, 4096 }, new ulong[] { 0, 4096 }, new uint[] { 4096, 8192 }), 12), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.InvalidViewSize, exceed, "A chunk that passes the end of the source");
                        ComplianceAssert.StructureSize(49, exceed, "The copy failure response is an IOCTL response ([MS-SMB2] 3.3.5.15.6.1)");
                        ExpectCounts(exceed, 1, 0, 4096, "Copy failure after one chunk");
                        TestAssertions.Equal(4096, (await ReadAllAsync(tree, destination, token).ConfigureAwait(false)).Length, "The first chunk was written.");

                        ComplianceCreateResponse locker = await tree.OpenAsync("fail-src.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceMessage locked = await tree.ExchangeAsync(Smb2Command.Lock, ComplianceRequests.Lock(locker.PersistentFileId, locker.VolatileFileId, 0, new List<ComplianceLockElement> { new ComplianceLockElement(6000, 100, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately) }), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, locked, "Setup: exclusive lock on the source");
                        ComplianceMessage conflict = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, CopyInput(key, new ulong[] { 0, 4096 }, new ulong[] { 8192, 12288 }, new uint[] { 4096, 4096 }), 12), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.FileLockConflict, conflict, "A chunk whose source range another open has locked");
                        ExpectCounts(conflict, 0, 0, 0, "Lock conflict");
                        TestAssertions.Equal(4096, (await ReadAllAsync(tree, destination, token).ConfigureAwait(false)).Length, "No chunk was copied when one of them conflicts with a lock.");
                        await tree.CloseAsync(locker, token).ConfigureAwait(false);
                        await tree.CloseAsync(source, token).ConfigureAwait(false);
                        await tree.CloseAsync(destination, token).ConfigureAwait(false);
                    })
            };
        }

        private static async Task CopyAndVerifyAsync(ComplianceTreeContext tree, CancellationToken token)
        {
            byte[] content = Pattern(8192, 9);
            await tree.SeedFileAsync("copy-src.txt", content, token).ConfigureAwait(false);
            ComplianceCreateResponse source = await tree.OpenAsync("copy-src.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceCreateResponse destination = await tree.OpenAsync("copy-dst.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
            byte[] key = await ResumeKeyAsync(tree, source, token).ConfigureAwait(false);

            // The second chunk lands before the first, and the third appends at the end of the file.
            byte[] input = CopyInput(key, new ulong[] { 4096, 0, 0 }, new ulong[] { 4096, 0, UInt64.MaxValue }, new uint[] { 4096, 4096, 1000 });
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, destination.PersistentFileId, destination.VolatileFileId, input, 12), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "FSCTL_SRV_COPYCHUNK");
            ComplianceAssert.StructureSize(49, response, "IOCTL response");
            TestAssertions.Equal(12U, ComplianceReader.U32(response.Body, IoctlOutputCountPosition, "OutputCount"), "OutputCount is 12 ([MS-SMB2] 3.3.5.15.6).");
            ExpectCounts(response, 3, 0, 9192, "FSCTL_SRV_COPYCHUNK");
            byte[] copied = await ReadAllAsync(tree, destination, token).ConfigureAwait(false);
            TestAssertions.Equal(9192, copied.Length, "The destination holds every chunk.");
            TestAssertions.True(copied.AsSpan(0, 8192).SequenceEqual(content), "The chunks hold the source data at their TargetOffsets.");
            TestAssertions.True(copied.AsSpan(8192, 1000).SequenceEqual(content.AsSpan(0, 1000)), "A TargetOffset of 0xFFFFFFFFFFFFFFFF appends at the end of the file.");
            await tree.CloseAsync(source, token).ConfigureAwait(false);
            await tree.CloseAsync(destination, token).ConfigureAwait(false);
        }

        private static async Task OverlapAsync(ComplianceTreeContext tree, CancellationToken token)
        {
            byte[] content = Pattern(4096, 5);
            await tree.SeedFileAsync("overlap.txt", content, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("overlap.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            byte[] key = await ResumeKeyAsync(tree, open, token).ConfigureAwait(false);
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, open.PersistentFileId, open.VolatileFileId, CopyInput(key, new ulong[] { 0 }, new ulong[] { 1000 }, new uint[] { 3000 }), 12), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "FSCTL_SRV_COPYCHUNK within one file, overlapping ranges");
            ExpectCounts(response, 1, 0, 3000, "Overlapping copy");
            byte[] result = await ReadAllAsync(tree, open, token).ConfigureAwait(false);
            TestAssertions.True(result.AsSpan(0, 1000).SequenceEqual(content.AsSpan(0, 1000)), "The bytes before the target are unchanged.");
            TestAssertions.True(result.AsSpan(1000, 3000).SequenceEqual(content.AsSpan(0, 3000)), "An overlapping copy writes the source data as it was before the copy.");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
        }

        private static async Task<byte[]> ResumeKeyAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvRequestResumeKey, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 32), 49, "FSCTL_SRV_REQUEST_RESUME_KEY", token).ConfigureAwait(false);
            TestAssertions.Equal(32U, ComplianceReader.U32(response.Body, IoctlOutputCountPosition, "OutputCount"), "OutputCount is 32 ([MS-SMB2] 3.3.5.15.5).");
            uint outputOffset = ComplianceReader.U32(response.Body, IoctlOutputOffsetPosition, "OutputOffset");
            TestAssertions.Equal(0U, outputOffset % 8, "OutputOffset is a multiple of 8 ([MS-SMB2] 3.3.5.15.5).");
            return ComplianceReader.Slice(response.Body, (int)outputOffset - ComplianceHeader.Size, 24, "ResumeKey");
        }

        private static void ExpectCounts(ComplianceMessage response, uint chunksWritten, uint chunkBytesWritten, uint totalBytesWritten, string because)
        {
            TestAssertions.Equal(12U, ComplianceReader.U32(response.Body, IoctlOutputCountPosition, "OutputCount"), because + ": OutputCount is 12.");
            int output = (int)ComplianceReader.U32(response.Body, IoctlOutputOffsetPosition, "OutputOffset") - ComplianceHeader.Size;
            TestAssertions.Equal(chunksWritten, ComplianceReader.U32(response.Body, output, "ChunksWritten"), because + ": ChunksWritten.");
            TestAssertions.Equal(chunkBytesWritten, ComplianceReader.U32(response.Body, output + 4, "ChunkBytesWritten"), because + ": ChunkBytesWritten.");
            TestAssertions.Equal(totalBytesWritten, ComplianceReader.U32(response.Body, output + 8, "TotalBytesWritten"), because + ": TotalBytesWritten.");
        }

        private static async Task<byte[]> ReadAllAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 65536), token).ConfigureAwait(false);

            if (response.Status == NtStatus.EndOfFile)
            {
                return Array.Empty<byte>();
            }

            ComplianceAssert.Status(NtStatus.Success, response, "READ");
            byte dataOffset = ComplianceReader.U8(response.Body, 2, "DataOffset");
            uint dataLength = ComplianceReader.U32(response.Body, 4, "DataLength");
            return ComplianceReader.Slice(response.Body, dataOffset - ComplianceHeader.Size, (int)dataLength, "Data");
        }

        /// <summary>
        /// SRV_COPYCHUNK_COPY ([MS-SMB2] 2.2.31.1) with one SRV_COPYCHUNK ([MS-SMB2] 2.2.31.1.1) per entry.
        /// </summary>
        private static byte[] CopyInput(byte[] sourceKey, ulong[] sourceOffsets, ulong[] targetOffsets, uint[] lengths)
        {
            byte[] input = new byte[32 + (24 * lengths.Length)];
            sourceKey.AsSpan(0, 24).CopyTo(input);
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(24, 4), (uint)lengths.Length);

            for (int index = 0; index < lengths.Length; index++)
            {
                int entry = 32 + (24 * index);
                BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(entry, 8), sourceOffsets[index]);
                BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(entry + 8, 8), targetOffsets[index]);
                BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(entry + 16, 4), lengths[index]);
            }

            return input;
        }

        private static byte[] Pattern(int length, int seed)
        {
            byte[] data = new byte[length];

            for (int index = 0; index < length; index++)
            {
                data[index] = (byte)((index * 31) + seed);
            }

            return data;
        }
    }
}
