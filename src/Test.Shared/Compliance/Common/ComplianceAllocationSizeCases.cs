namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// AllocationSize is block-aligned to the volume's cluster size ([MS-FSA] 2.1.5.4, 2.1.5.15.1, 2.1.5.15.4) in every
    /// place the server reports it: the CREATE response, QUERY_INFO, QUERY_DIRECTORY and the CLOSE post-query.
    /// </summary>
    internal static class ComplianceAllocationSizeCases
    {
        private const byte InfoFile = 0x01;
        private const byte InfoFileSystem = 0x02;
        private const byte FileStandardInformation = 5;
        private const byte FileAllocationInformation = 19;
        private const byte FileEndOfFileInformation = 20;
        private const byte FileDirectoryInformation = 1;
        private const byte FileFsSizeInformation = 3;
        private const ushort ClosePostQueryAttributes = 0x0001;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "AllocationSize.WriteRoundsToCluster", "After a WRITE that extends a file to 5000 bytes, AllocationSize is BlockAlign(5000, 4096) = 8192 in QUERY_INFO, QUERY_DIRECTORY, the CLOSE post-query and a new CREATE response ([MS-FSA] 2.1.5.4)",
                    ComplianceCase.Ids("CMD.WRITE", "CMD.QUERY_INFO", "CMD.QUERY_DIRECTORY", "CMD.CLOSE", "CMD.CREATE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.CloseAsync(await tree.OpenDirectoryAsync("alloc", token).ConfigureAwait(false), token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("alloc\\data.bin", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[5000]), 17, "WRITE of 5000 bytes", token).ConfigureAwait(false);
                        AssertStandard(await QueryStandardAsync(tree, open, token).ConfigureAwait(false), 8192UL, 5000UL, "after the WRITE");
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("alloc", token).ConfigureAwait(false);
                        ComplianceMessage listing = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, FileDirectoryInformation, 0, "data.bin", 4096), 9, "QUERY_DIRECTORY FileDirectoryInformation", token).ConfigureAwait(false);
                        TestAssertions.Equal(5000UL, ComplianceReader.U64(listing.Body, 8 + 40, "EndOfFile"), "FileDirectoryInformation.EndOfFile is the file size.");
                        TestAssertions.Equal(8192UL, ComplianceReader.U64(listing.Body, 8 + 48, "AllocationSize"), "FileDirectoryInformation.AllocationSize is block-aligned to the cluster size.");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                        ComplianceMessage closed = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId, ClosePostQueryAttributes), 60, "CLOSE with SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB", token).ConfigureAwait(false);
                        TestAssertions.Equal(8192UL, ComplianceReader.U64(closed.Body, 40, "AllocationSize"), "The CLOSE post-query AllocationSize is block-aligned ([MS-SMB2] 3.3.5.10).");
                        TestAssertions.Equal(5000UL, ComplianceReader.U64(closed.Body, 48, "EndOfFile"), "The CLOSE post-query EndOfFile is the file size.");
                        ComplianceCreateResponse reopened = await tree.OpenAsync("alloc\\data.bin", token).ConfigureAwait(false);
                        TestAssertions.Equal(8192UL, reopened.AllocationSize, "The CREATE response AllocationSize is block-aligned ([MS-SMB2] 3.3.5.9).");
                        TestAssertions.Equal(5000UL, reopened.EndOfFile, "The CREATE response EndOfFile is the file size.");
                        await tree.CloseAsync(reopened, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "AllocationSize.SetInformationRounds", "FileAllocationInformation of 1 byte gives AllocationSize 4096 and FileEndOfFileInformation of 4097 bytes gives 8192; truncating to 0 gives 0 ([MS-FSA] 2.1.5.15.1, 2.1.5.15.4)",
                    ComplianceCase.Ids("CMD.SET_INFO", "CMD.QUERY_INFO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("alloc-set.bin", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        TestAssertions.Equal(0UL, open.AllocationSize, "A new empty file has AllocationSize 0.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, FileAllocationInformation, open.PersistentFileId, open.VolatileFileId, U64(1)), 2, "FileAllocationInformation of 1 byte", token).ConfigureAwait(false);
                        AssertStandard(await QueryStandardAsync(tree, open, token).ConfigureAwait(false), 4096UL, 0UL, "after FileAllocationInformation of 1 byte");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, FileEndOfFileInformation, open.PersistentFileId, open.VolatileFileId, U64(4097)), 2, "FileEndOfFileInformation of 4097 bytes", token).ConfigureAwait(false);
                        AssertStandard(await QueryStandardAsync(tree, open, token).ConfigureAwait(false), 8192UL, 4097UL, "after FileEndOfFileInformation of 4097 bytes");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, FileEndOfFileInformation, open.PersistentFileId, open.VolatileFileId, U64(0)), 2, "FileEndOfFileInformation of 0", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, FileAllocationInformation, open.PersistentFileId, open.VolatileFileId, U64(0)), 2, "FileAllocationInformation of 0", token).ConfigureAwait(false);
                        AssertStandard(await QueryStandardAsync(tree, open, token).ConfigureAwait(false), 0UL, 0UL, "after truncation to 0");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "AllocationSize.FileSystemClusterSize", "With a file system whose cluster size is 65536, a 1-byte file reports AllocationSize 65536 and FileFsSizeInformation reports 65536 bytes per allocation unit ([MS-FSA] 2.1.5.4, [MS-FSCC] 2.5.8)",
                    ComplianceCase.Ids("CMD.QUERY_INFO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, null, ConfigureLargeClusters).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("alloc-large.bin", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[1]), 17, "WRITE of 1 byte", token).ConfigureAwait(false);
                        AssertStandard(await QueryStandardAsync(tree, open, token).ConfigureAwait(false), 65536UL, 1UL, "on a 64 KiB-cluster volume");
                        ComplianceMessage size = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, FileFsSizeInformation, open.PersistentFileId, open.VolatileFileId, 4096), 9, "FileFsSizeInformation", token).ConfigureAwait(false);
                        uint sectorsPerUnit = ComplianceReader.U32(size.Body, 8 + 16, "SectorsPerAllocationUnit");
                        uint bytesPerSector = ComplianceReader.U32(size.Body, 8 + 20, "BytesPerSector");
                        TestAssertions.Equal(65536UL, (ulong)sectorsPerUnit * bytesPerSector, "FileFsSizeInformation reports the same cluster size.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    })
            };
        }

        private static void ConfigureLargeClusters(OpenCifsServerInMemoryFileSystem fileSystem)
        {
            fileSystem.Capabilities.ClusterSize = 65536;
        }

        private static async Task<ComplianceMessage> QueryStandardAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            return await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, FileStandardInformation, open.PersistentFileId, open.VolatileFileId, 4096), 9, "QUERY_INFO FileStandardInformation", token).ConfigureAwait(false);
        }

        private static void AssertStandard(ComplianceMessage standard, ulong allocationSize, ulong endOfFile, string when)
        {
            TestAssertions.Equal(allocationSize, ComplianceReader.U64(standard.Body, 8, "AllocationSize"), "FileStandardInformation.AllocationSize " + when + ".");
            TestAssertions.Equal(endOfFile, ComplianceReader.U64(standard.Body, 16, "EndOfFile"), "FileStandardInformation.EndOfFile " + when + ".");
        }

        private static byte[] U64(ulong value)
        {
            byte[] buffer = new byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(buffer, value);
            return buffer;
        }
    }
}
