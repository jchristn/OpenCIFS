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
    /// SMB2 CREATE ([MS-SMB2] 2.2.13, 2.2.14, 3.3.5.9) with the object store rules of [MS-FSA] 2.1.5.1, and the
    /// create contexts that do not depend on caching (MxAc, QFid, AlSi, TWrp, ExtA, SecD).
    /// </summary>
    internal static class ComplianceCreateCases
    {
        private const int NameOffsetField = 44;
        private const int NameLengthField = 46;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Create.ResponseFields", "CREATE of a new file: every response field ([MS-SMB2] 2.2.14, 3.3.5.9)",
                    ComplianceCase.Ids("CMD.CREATE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        DateTime before = DateTime.UtcNow.AddMinutes(-5);
                        ComplianceMessage response = await tree.CreateAsync("fields.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE");
                        ComplianceAssert.ResponseHeader(response, Smb2Command.Create, response.Header.MessageId);
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.Equal((ushort)89, open.StructureSize, "CREATE response StructureSize is 89 ([MS-SMB2] 2.2.14).");
                        TestAssertions.Equal(ComplianceRequests.OplockNone, open.OplockLevel, "OplockLevel is NONE when none was requested.");
                        TestAssertions.Equal(2U, open.CreateAction, "CreateAction is FILE_CREATED (2).");
                        TestAssertions.True(DateTime.FromFileTimeUtc((long)open.CreationTime) > before, "CreationTime is the creation time of the new file.");
                        TestAssertions.True(open.LastWriteTime >= open.CreationTime && open.ChangeTime >= open.CreationTime, "LastWriteTime and ChangeTime are not before CreationTime.");
                        TestAssertions.Equal(0UL, open.EndOfFile, "EndOfFile of a new file is 0.");
                        TestAssertions.Equal(0U, open.FileAttributes & ComplianceRequests.AttributeDirectory, "A file has no FILE_ATTRIBUTE_DIRECTORY.");
                        TestAssertions.True(open.FileAttributes != 0, "FileAttributes is not zero (FILE_ATTRIBUTE_NORMAL or ARCHIVE) ([MS-FSCC] 2.6).");
                        TestAssertions.True(open.VolatileFileId != ulong.MaxValue && open.PersistentFileId != ulong.MaxValue, "-1 is reserved as an invalid FileId ([MS-SMB2] 3.3.5.9).");
                        TestAssertions.Equal(0U, open.CreateContextsOffset, "CreateContextsOffset is 0 when no context is returned.");
                        TestAssertions.Equal(0U, open.CreateContextsLength, "CreateContextsLength is 0 when no context is returned.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 60, "Reserved2"), "Reserved2 is 0.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.Dispositions", "CREATE dispositions report FILE_OPENED, FILE_OVERWRITTEN and FILE_SUPERSEDED ([MS-SMB2] 2.2.14, [MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("FEAT.CREATE.DISPOSITIONS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("disp.txt", new byte[] { 1, 2, 3 }, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "disp.txt", ComplianceRequests.DispositionOpen, 1U, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "disp.txt", ComplianceRequests.DispositionOpenIf, 1U, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "disp.txt", ComplianceRequests.DispositionOverwrite, 3U, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "disp.txt", ComplianceRequests.DispositionOverwriteIf, 3U, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "disp.txt", ComplianceRequests.DispositionSupersede, 0U, token).ConfigureAwait(false);
                        await ExpectActionAsync(tree, "new-overwrite-if.txt", ComplianceRequests.DispositionOverwriteIf, 2U, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.ObjectNameNotFound", "FILE_OPEN of a file that does not exist fails with STATUS_OBJECT_NAME_NOT_FOUND ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.OBJECT_NAME_NOT_FOUND"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await tree.CreateAsync("missing.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), dialect, "FILE_OPEN of a missing file");
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await tree.CreateAsync("missing.txt", token, disposition: ComplianceRequests.DispositionOverwrite).ConfigureAwait(false), dialect, "FILE_OVERWRITE of a missing file");
                    }),
                ComplianceCase.Create(dialect, "Create.ObjectPathNotFound", "CREATE under a directory that does not exist fails with STATUS_OBJECT_PATH_NOT_FOUND ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.OBJECT_PATH_NOT_FOUND"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectPathNotFound, await tree.CreateAsync("no-dir\\file.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false), dialect, "A missing parent directory");
                    }),
                ComplianceCase.Create(dialect, "Create.ObjectNameCollision", "FILE_CREATE of an existing file fails with STATUS_OBJECT_NAME_COLLISION ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.OBJECT_NAME_COLLISION"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("exists.txt", Array.Empty<byte>(), token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameCollision, await tree.CreateAsync("exists.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false), dialect, "FILE_CREATE of an existing file");
                    }),
                ComplianceCase.Create(dialect, "Create.DirectoryAndFileTypeMismatch", "FILE_DIRECTORY_FILE on a file fails with STATUS_NOT_A_DIRECTORY, FILE_NON_DIRECTORY_FILE on a directory with STATUS_FILE_IS_A_DIRECTORY ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.NOT_A_DIRECTORY", "STATUS.CREATE.FILE_IS_A_DIRECTORY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("plain.txt", Array.Empty<byte>(), token).ConfigureAwait(false);
                        ComplianceCreateResponse directory = await tree.OpenDirectoryAsync("folder", token).ConfigureAwait(false);
                        await tree.CloseAsync(directory, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.NotADirectory, await tree.CreateAsync("plain.txt", token, desiredAccess: ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), dialect, "FILE_DIRECTORY_FILE on a file");
                        ComplianceAssert.Error(NtStatus.FileIsADirectory, await tree.CreateAsync("folder", token, desiredAccess: ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionNonDirectoryFile).ConfigureAwait(false), dialect, "FILE_NON_DIRECTORY_FILE on a directory");
                    }),
                ComplianceCase.Create(dialect, "Create.SharingViolation", "A second open that conflicts with the first's ShareAccess fails with STATUS_SHARING_VIOLATION ([MS-FSA] 2.1.5.1.2)",
                    ComplianceCase.Ids("STATUS.CREATE.SHARING_VIOLATION"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse first = await tree.OpenAsync("exclusive.txt", token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.SharingViolation, await tree.CreateAsync("exclusive.txt", token, desiredAccess: ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), dialect, "An open conflicting with ShareAccess 0");
                        await tree.CloseAsync(first, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.InvalidParameters", "CREATE with an invalid disposition, conflicting options or DELETE_ON_CLOSE without DELETE fails as [MS-FSA] 2.1.5.1 specifies",
                    ComplianceCase.Ids("STATUS.CREATE.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, await tree.CreateAsync("bad-disposition.txt", token, disposition: 6).ConfigureAwait(false), dialect, "CreateDisposition 6");
                        ComplianceAssert.Error(NtStatus.InvalidParameter, await tree.CreateAsync("both.txt", token, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionNonDirectoryFile).ConfigureAwait(false), dialect, "FILE_DIRECTORY_FILE with FILE_NON_DIRECTORY_FILE");
                        ComplianceAssert.Error(NtStatus.InvalidParameter, await tree.CreateAsync("doc.txt", token, desiredAccess: ComplianceRequests.GenericRead, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false), dialect, "FILE_DELETE_ON_CLOSE without DELETE access");
                    }),
                ComplianceCase.Create(dialect, "Create.AccessDeniedMask", "CREATE with DesiredAccess 0 fails with STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.AccessDenied, await tree.CreateAsync("zero-access.txt", token, desiredAccess: 0).ConfigureAwait(false), dialect, "DesiredAccess 0");
                    }),
                ComplianceCase.Create(dialect, "Create.NameLengthOdd", "CREATE with an odd NameLength fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9)",
                    ComplianceCase.Ids("STATUS.CREATE.NAME_LENGTH"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Create("odd.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null);
                        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(NameLengthField, 2), 7);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Create, body, NtStatus.InvalidParameter, "NameLength 7", token).ConfigureAwait(false);
                        byte[] beyond = ComplianceRequests.Create("beyond.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null);
                        BinaryPrimitives.WriteUInt16LittleEndian(beyond.AsSpan(NameLengthField, 2), 400);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Create, beyond, NtStatus.InvalidParameter, "NameLength past the end of the request", token).ConfigureAwait(false);
                        byte[] before = ComplianceRequests.Create("before.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null);
                        BinaryPrimitives.WriteUInt16LittleEndian(before.AsSpan(NameOffsetField, 2), 64 + 8);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Create, before, NtStatus.InvalidParameter, "NameOffset before the Buffer field", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.StructureSize", "CREATE with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.CREATE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Create("ss.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null);
                        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0, 2), 56);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Create, body, NtStatus.InvalidParameter, "StructureSize 56 instead of 57", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.ContextNameTooShort", "A create context whose NameLength is less than 4 fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9)",
                    ComplianceCase.Ids("STATUS.CREATE.CONTEXT_INVALID"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateContext shortName = new ComplianceCreateContext("Ab", new byte[8]);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, await tree.CreateAsync("ctx.txt", token, contexts: new ComplianceCreateContext[] { shortName }).ConfigureAwait(false), dialect, "A 2-byte context name");
                    }),
                ComplianceCase.Create(dialect, "Create.MaximalAccessContext", "SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST returns QueryStatus 0 and the maximal access ([MS-SMB2] 2.2.14.2.5, 3.3.5.9.5)",
                    ComplianceCase.Ids("FEAT.CREATE.MXAC"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("mxac.txt", token, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("MxAc", Array.Empty<byte>()) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with MxAc");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        ComplianceCreateContext? mxac = open.FindContext("MxAc");
                        TestAssertions.True(mxac != null, "The response carries an MxAc context.");
                        TestAssertions.Equal(8, mxac!.Data.Length, "SMB2_CREATE_QUERY_MAXIMAL_ACCESS_RESPONSE is 8 bytes.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(mxac.Data, 0, "QueryStatus"), "QueryStatus is STATUS_SUCCESS.");
                        TestAssertions.True((ComplianceReader.U32(mxac.Data, 4, "MaximalAccess") & 0x001F01FFU) == 0x001F01FFU, "MaximalAccess is FILE_ALL_ACCESS for the owner.");
                        TestAssertions.True(open.CreateContextsOffset % 8 == 0, "The create contexts start 8-byte aligned.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.QueryOnDiskIdContext", "SMB2_CREATE_QUERY_ON_DISK_ID returns a 32-byte identifier ([MS-SMB2] 2.2.14.2.9, 3.3.5.9.9)",
                    ComplianceCase.Ids("FEAT.CREATE.QFID"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("qfid.txt", token, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("QFid", Array.Empty<byte>()) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with QFid");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        ComplianceCreateContext? qfid = open.FindContext("QFid");
                        TestAssertions.True(qfid != null, "The response carries a QFid context.");
                        TestAssertions.Equal(32, qfid!.Data.Length, "SMB2_CREATE_QUERY_ON_DISK_ID response data is 32 bytes (DiskFileId, VolumeId, Reserved).");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.AllocationSizeContext", "SMB2_CREATE_ALLOCATION_SIZE is honored without error ([MS-SMB2] 2.2.13.2.6, 3.3.5.9.3)",
                    ComplianceCase.Ids("FEAT.CREATE.ALSI"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] size = new byte[8];
                        BinaryPrimitives.WriteUInt64LittleEndian(size, 4096);
                        ComplianceMessage response = await tree.CreateAsync("alsi.txt", token, disposition: ComplianceRequests.DispositionCreate, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("AlSi", size) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "CREATE with AlSi");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        TestAssertions.Equal(0UL, open.EndOfFile, "AllocationSize does not change EndOfFile.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Create.TimewarpUnknownSnapshot", "SMB2_CREATE_TIMEWARP_TOKEN naming a snapshot that does not exist fails with STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.4)",
                    ComplianceCase.Ids("FEAT.CREATE.TWRP"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("twrp.txt", Array.Empty<byte>(), token).ConfigureAwait(false);
                        byte[] timestamp = new byte[8];
                        BinaryPrimitives.WriteInt64LittleEndian(timestamp, new DateTime(2001, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc());
                        ComplianceMessage response = await tree.CreateAsync("twrp.txt", token, desiredAccess: ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("TWrp", timestamp) }).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, response, dialect, "A previous-version timestamp with no snapshot");
                    }),
                ComplianceCase.Create(dialect, "Create.DeleteOnClose", "FILE_DELETE_ON_CLOSE removes the file when the last handle closes ([MS-FSA] 2.1.5.4)",
                    ComplianceCase.Ids("FEAT.CREATE.DELETE_ON_CLOSE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("doc-delete.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionCreate, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await tree.CreateAsync("doc-delete.txt", token, desiredAccess: ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), dialect, "The file is gone after the delete-on-close handle closed");
                    }),
                ComplianceCase.Create(dialect, "Create.DirectoryNotEmpty", "Deleting a non-empty directory through delete-on-close fails with STATUS_DIRECTORY_NOT_EMPTY ([MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("STATUS.CREATE.DIRECTORY_NOT_EMPTY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse directory = await tree.OpenDirectoryAsync("full-dir", token).ConfigureAwait(false);
                        await tree.CloseAsync(directory, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("full-dir\\child.txt", Array.Empty<byte>(), token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.CreateAsync("full-dir", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.DirectoryNotEmpty, response, dialect, "DELETE_ON_CLOSE on a directory with a child");
                    })
            };
        }

        private static async Task ExpectActionAsync(ComplianceTreeContext tree, string name, uint disposition, uint expectedAction, CancellationToken token)
        {
            ComplianceMessage response = await tree.CreateAsync(name, token, disposition: disposition).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "CREATE '" + name + "' disposition " + disposition);
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
            TestAssertions.Equal(expectedAction, open.CreateAction, "CreateAction for disposition " + disposition + " ([MS-SMB2] 2.2.14).");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
        }
    }
}
