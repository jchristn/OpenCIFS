namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// QUERY_INFO ([MS-SMB2] 2.2.37, 2.2.38, 3.3.5.20) and SET_INFO ([MS-SMB2] 2.2.39, 2.2.40, 3.3.5.21) for every
    /// information class [MS-SMB2] lists, with the [MS-FSA] 2.1.5.12, 2.1.5.13, 2.1.5.15 and 2.1.5.16 outcomes.
    /// </summary>
    internal static class ComplianceInfoCases
    {
        private const byte InfoFile = 0x01;
        private const byte InfoFileSystem = 0x02;
        private const byte InfoSecurity = 0x03;
        private const byte InfoQuota = 0x04;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "QueryInfo.FileClasses", "QUERY_INFO SMB2_0_INFO_FILE: every class [MS-SMB2] 2.2.37 lists returns its fixed part, or the status the object store gives ([MS-SMB2] 3.3.5.20.1, [MS-FSA] 2.1.5.12)",
                    ComplianceCase.Ids("CMD.QUERY_INFO", "INFO.FILE.Q.4", "INFO.FILE.Q.5", "INFO.FILE.Q.6", "INFO.FILE.Q.7", "INFO.FILE.Q.8", "INFO.FILE.Q.14", "INFO.FILE.Q.15", "INFO.FILE.Q.16", "INFO.FILE.Q.17", "INFO.FILE.Q.18", "INFO.FILE.Q.21", "INFO.FILE.Q.22", "INFO.FILE.Q.23", "INFO.FILE.Q.24", "INFO.FILE.Q.25", "INFO.FILE.Q.28", "INFO.FILE.Q.34", "INFO.FILE.Q.35", "INFO.FILE.Q.48", "INFO.FILE.Q.59"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("info.txt", new byte[37], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("info.txt", token).ConfigureAwait(false);
                        int[][] successes = new int[][]
                        {
                            new int[] { 4, 40 }, new int[] { 5, 24 }, new int[] { 6, 8 }, new int[] { 7, 4 }, new int[] { 8, 4 },
                            new int[] { 14, 8 }, new int[] { 16, 4 }, new int[] { 17, 4 }, new int[] { 18, 100 }, new int[] { 22, 24 },
                            new int[] { 28, 16 }, new int[] { 34, 56 }, new int[] { 35, 8 }
                        };

                        for (int index = 0; index < successes.Length; index++)
                        {
                            byte infoClass = (byte)successes[index][0];
                            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, infoClass, open.PersistentFileId, open.VolatileFileId, 4096), 9, "QUERY_INFO class " + infoClass, token).ConfigureAwait(false);
                            TestAssertions.Equal((ushort)0x48, ComplianceReader.U16(response.Body, 2, "OutputBufferOffset"), "OutputBufferOffset is 0x48 for class " + infoClass + ".");
                            uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");
                            TestAssertions.True(length >= successes[index][1], "Class " + infoClass + " returns at least its fixed part of " + successes[index][1] + " bytes; got " + length + ".");
                            TestAssertions.True(8 + length <= response.Body.Length, "OutputBufferLength is within the response for class " + infoClass + ".");
                        }

                        ComplianceMessage standard = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 5, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.Equal(37UL, ComplianceReader.U64(standard.Body, 16, "EndOfFile"), "FileStandardInformation.EndOfFile is the file size.");
                        TestAssertions.Equal(1U, ComplianceReader.U32(standard.Body, 24, "NumberOfLinks"), "NumberOfLinks is 1.");
                        ComplianceMessage stream = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 22, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        uint streamNameLength = ComplianceReader.U32(stream.Body, 12, "StreamNameLength");
                        TestAssertions.Equal("::$DATA", Encoding.Unicode.GetString(stream.Body, 32, (int)streamNameLength), "FileStreamInformation lists the unnamed data stream.");
                        TestAssertions.Equal(37UL, ComplianceReader.U64(stream.Body, 16, "StreamSize"), "StreamSize is the file size.");
                        ComplianceMessage all = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 18, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.Equal(37UL, ComplianceReader.U64(all.Body, 8 + 48, "StandardInformation.EndOfFile"), "FileAllInformation carries FileStandardInformation.");

                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 21, open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.ObjectNameNotFound, "FileAlternateNameInformation for a file without a short name ([MS-FSA] 2.1.5.12.4)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 15, open.PersistentFileId, open.VolatileFileId, 4096, input: Array.Empty<byte>()), NtStatus.NotSupported, "FileFullEaInformation on a store without extended attributes", token).ConfigureAwait(false);
                        byte[] pipeClasses = new byte[] { 23, 24, 25 };

                        for (int index = 0; index < pipeClasses.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, pipeClasses[index], open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.NotSupported, "Pipe class " + pipeClasses[index] + " on a file open, which the store cannot supply", token).ConfigureAwait(false);
                        }

                        if (dialect == SmbDialect.Smb2002 || dialect == SmbDialect.Smb21 || dialect == SmbDialect.Smb302)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 48, open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.NotSupported, "FileNormalizedNameInformation on 2.0.2, 2.1 or 3.0.2 ([MS-SMB2] 3.3.5.20.1)", token).ConfigureAwait(false);
                        }
                        else
                        {
                            ComplianceMessage normalized = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 48, open.PersistentFileId, open.VolatileFileId, 4096), 9, "FileNormalizedNameInformation", token).ConfigureAwait(false);
                            uint nameLength = ComplianceReader.U32(normalized.Body, 8, "FileNameLength");
                            TestAssertions.Equal("info.txt", Encoding.Unicode.GetString(normalized.Body, 12, (int)nameLength), "The normalized name is relative to the share ([MS-FSCC] 2.1.5).");
                        }

                        if (dialect == SmbDialect.Smb2002 || dialect == SmbDialect.Smb21)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 59, open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.NotSupported, "FileIdInformation below SMB 3.x ([MS-SMB2] 3.3.5.20.1)", token).ConfigureAwait(false);
                        }
                        else
                        {
                            ComplianceMessage fileId = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 59, open.PersistentFileId, open.VolatileFileId, 4096), 9, "FileIdInformation", token).ConfigureAwait(false);
                            TestAssertions.Equal(24U, ComplianceReader.U32(fileId.Body, 4, "OutputBufferLength"), "FILE_ID_INFORMATION is 24 bytes ([MS-FSCC] 2.4.26).");
                        }
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.FileClassNotListed", "QUERY_INFO with a class [MS-SMB2] 2.2.37 does not list fails with STATUS_INVALID_INFO_CLASS or STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.20.1, <416>, <417>)",
                    ComplianceCase.Ids("STATUS.QUERY_INFO.INVALID_INFO_CLASS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("unlisted.txt", token).ConfigureAwait(false);
                        byte[] undocumented = new byte[] { 0, 82, 120, 250 };

                        for (int index = 0; index < undocumented.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, undocumented[index], open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.InvalidInfoClass, "Undocumented class " + undocumented[index], token).ConfigureAwait(false);
                        }

                        byte[] setOnly = new byte[] { 1, 10, 13, 19, 20, 39 };

                        for (int index = 0; index < setOnly.Length; index++)
                        {
                            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, setOnly[index], open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                            TestAssertions.True(response.Status == NtStatus.InvalidInfoClass || response.Status == NtStatus.NotSupported, "Documented class " + setOnly[index] + " that QUERY_INFO does not list fails with STATUS_INVALID_INFO_CLASS or STATUS_NOT_SUPPORTED; got " + response.Status + ".");
                            ComplianceAssert.StructureSize(9, response, "Error response for class " + setOnly[index]);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.InfoLengthMismatch", "QUERY_INFO with an OutputBufferLength below the fixed part fails with STATUS_INFO_LENGTH_MISMATCH and the error data [MS-SMB2] 3.3.5.20.1 gives for the dialect",
                    ComplianceCase.Ids("STATUS.QUERY_INFO.INFO_LENGTH_MISMATCH"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("short.txt", token).ConfigureAwait(false);
                        uint[] lengths = new uint[] { 0, 39 };

                        for (int index = 0; index < lengths.Length; index++)
                        {
                            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, lengths[index]), token).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.InfoLengthMismatch, response, "FileBasicInformation with OutputBufferLength " + lengths[index]);
                            ComplianceAssert.StructureSize(9, response, "Error response");
                            uint byteCount = ComplianceReader.U32(response.Body, 4, "ByteCount");

                            if (dialect == SmbDialect.Smb311)
                            {
                                TestAssertions.Equal(8U, byteCount, "On 3.1.1 ByteCount is 8: one error context with ErrorDataLength 0 and ErrorId 0.");
                                TestAssertions.Equal((byte)1, response.Body[2], "ErrorContextCount is 1.");
                                TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 8, "ErrorDataLength"), "ErrorDataLength is 0.");
                                TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 12, "ErrorId"), "ErrorId is 0.");
                            }
                            else
                            {
                                TestAssertions.Equal(0U, byteCount, "Below 3.1.1 ByteCount is 0.");
                            }
                        }

                        ComplianceMessage fs = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 3, open.PersistentFileId, open.VolatileFileId, 10), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.InfoLengthMismatch, fs, "FileFsSizeInformation with OutputBufferLength 10 ([MS-SMB2] 3.3.5.20.2)");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.AccessDenied", "QUERY_INFO FileBasicInformation without FILE_READ_ATTRIBUTES fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.20.1)",
                    ComplianceCase.Ids("STATUS.QUERY_INFO.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("no-attributes.txt", new byte[1], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("no-attributes.txt", token, desiredAccess: ComplianceRequests.FileReadData).ConfigureAwait(false);
                        byte[] classes = new byte[] { 4, 18, 34, 35 };

                        for (int index = 0; index < classes.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, classes[index], open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.AccessDenied, "Class " + classes[index] + " without FILE_READ_ATTRIBUTES", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.FileSystemClasses", "QUERY_INFO SMB2_0_INFO_FILESYSTEM: every class [MS-SMB2] 2.2.37 lists ([MS-SMB2] 3.3.5.20.2, [MS-FSA] 2.1.5.13)",
                    ComplianceCase.Ids("INFO.FS.Q.1", "INFO.FS.Q.3", "INFO.FS.Q.4", "INFO.FS.Q.5", "INFO.FS.Q.6", "INFO.FS.Q.7", "INFO.FS.Q.8", "INFO.FS.Q.11", "STATUS.QUERY_INFO.FS_INVALID_INFO_CLASS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse root = await tree.OpenAsync(string.Empty, token, desiredAccess: ComplianceRequests.GenericRead, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                        int[][] successes = new int[][]
                        {
                            new int[] { 1, 18 }, new int[] { 3, 24 }, new int[] { 4, 8 }, new int[] { 5, 12 }, new int[] { 7, 32 }, new int[] { 11, 28 }
                        };

                        for (int index = 0; index < successes.Length; index++)
                        {
                            byte infoClass = (byte)successes[index][0];
                            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, infoClass, root.PersistentFileId, root.VolatileFileId, 4096), 9, "QUERY_INFO FS class " + infoClass, token).ConfigureAwait(false);
                            uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");
                            TestAssertions.True(length >= successes[index][1], "FS class " + infoClass + " returns at least " + successes[index][1] + " bytes; got " + length + ".");
                        }

                        ComplianceMessage attributes = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 5, root.PersistentFileId, root.VolatileFileId, 4096), token).ConfigureAwait(false);
                        uint fileSystemAttributes = ComplianceReader.U32(attributes.Body, 8, "FileSystemAttributes");
                        TestAssertions.Equal(0U, fileSystemAttributes & 0x03200600U, "FileFsAttributeInformation clears USN_JOURNAL, OPEN_BY_FILE_ID, TRANSACTIONS, RETURNS_CLEANUP_RESULT_INFO and POSIX_UNLINK_RENAME ([MS-SMB2] 3.3.5.20.2).");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 6, root.PersistentFileId, root.VolatileFileId, 4096), NtStatus.InvalidParameter, "FileFsControlInformation on a store without quotas ([MS-FSA] 2.1.5.13.6)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 8, root.PersistentFileId, root.VolatileFileId, 4096), NtStatus.InvalidParameter, "FileFsObjectIdInformation on a store without object ids ([MS-FSA] 2.1.5.13.8)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 0, root.PersistentFileId, root.VolatileFileId, 4096), NtStatus.InvalidInfoClass, "Undocumented FS class 0", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 200, root.PersistentFileId, root.VolatileFileId, 4096), NtStatus.InvalidInfoClass, "Undocumented FS class 200", token).ConfigureAwait(false);
                        await tree.CloseAsync(root, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.SecurityAndQuota", "QUERY_INFO SMB2_0_INFO_SECURITY returns the descriptor of a store that implements security; SMB2_0_INFO_QUOTA is declined with STATUS_NOT_SUPPORTED; a quota request whose InputBufferLength is not SMB2_QUERY_QUOTA_INFO fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.20, 3.3.5.20.3, 3.3.5.20.4)",
                    ComplianceCase.Ids("INFO.SECURITY.QUERY", "INFO.QUOTA.QUERY", "STATUS.QUERY_INFO.QUOTA_INPUT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("security.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.ReadControl).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, 4096, additionalInformation: 0x00000007U), 9, "Security descriptor query on the in-memory store, which implements security", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoQuota, 0, open.PersistentFileId, open.VolatileFileId, 4096, input: Array.Empty<byte>()), NtStatus.InvalidParameter, "Quota query without SMB2_QUERY_QUOTA_INFO", token).ConfigureAwait(false);
                        byte[] quotaInfo = new byte[16];
                        quotaInfo[0] = 1;
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoQuota, 0, open.PersistentFileId, open.VolatileFileId, 4096, input: quotaInfo), NtStatus.NotSupported, "Quota query on a store without quotas", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryInfo.Errors", "QUERY_INFO for an unknown FileId fails with STATUS_FILE_CLOSED, above MaxTransactSize or with a bad StructureSize with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.20, 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.QUERY_INFO.FILE_CLOSED", "STATUS.QUERY_INFO.MAX_TRANSACT", "STATUS.STRUCTURE_SIZE.QUERY_INFO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, 0x41, 0x42, 4096), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("qi-errors.txt", token).ConfigureAwait(false);
                        uint length = tree.Connection.MaxTransactSize + 1;
                        ComplianceRequest request = tree.Request(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, length));
                        request.CreditCharge = dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)((length + 65535) / 65536);
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.InvalidParameter, dialect, "OutputBufferLength = MaxTransactSize + 1", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, 4096, structureSize: 40), NtStatus.InvalidParameter, "StructureSize 40", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SetInfo.FileClasses", "SET_INFO SMB2_0_INFO_FILE: basic, end of file, allocation, position, mode, disposition and rename take effect; the response is StructureSize 2 ([MS-SMB2] 2.2.40, 3.3.5.21.1, [MS-FSA] 2.1.5.15)",
                    ComplianceCase.Ids("CMD.SET_INFO", "INFO.FILE.S.4", "INFO.FILE.S.10", "INFO.FILE.S.13", "INFO.FILE.S.14", "INFO.FILE.S.16", "INFO.FILE.S.19", "INFO.FILE.S.20"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("set.txt", token, desiredAccess: ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] basic = new byte[40];
                        ulong writeTime = 133000000000000000UL;
                        BinaryPrimitives.WriteUInt64LittleEndian(basic.AsSpan(16, 8), writeTime);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, basic), 2, "FileBasicInformation", token).ConfigureAwait(false);
                        ComplianceMessage basicBack = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.Equal(writeTime, ComplianceReader.U64(basicBack.Body, 8 + 16, "LastWriteTime"), "LastWriteTime is the value set.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 20, open.PersistentFileId, open.VolatileFileId, U64(4321)), 2, "FileEndOfFileInformation", token).ConfigureAwait(false);
                        ComplianceMessage standard = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 5, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.Equal(4321UL, ComplianceReader.U64(standard.Body, 16, "EndOfFile"), "EndOfFile is the value set.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 19, open.PersistentFileId, open.VolatileFileId, U64(100)), 2, "FileAllocationInformation", token).ConfigureAwait(false);
                        ComplianceMessage truncated = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 5, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.Equal(100UL, ComplianceReader.U64(truncated.Body, 16, "EndOfFile"), "An AllocationSize below EndOfFile truncates the file ([MS-FSA] 2.1.5.15.1).");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 14, open.PersistentFileId, open.VolatileFileId, U64(10)), 2, "FilePositionInformation", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 16, open.PersistentFileId, open.VolatileFileId, new byte[4]), 2, "FileModeInformation", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, open.PersistentFileId, open.VolatileFileId, Rename("set-renamed.txt", false)), 2, "FileRenameInformation", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 13, open.PersistentFileId, open.VolatileFileId, new byte[] { 1 }), 2, "FileDispositionInformation", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        ComplianceMessage gone = await tree.CreateAsync("set-renamed.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, gone, dialect, "The renamed file was deleted on close");
                    }),
                ComplianceCase.Create(dialect, "SetInfo.Rename", "SET_INFO FileRenameInformation: an existing target without ReplaceIfExists fails with STATUS_OBJECT_NAME_COLLISION, a nonzero RootDirectory with STATUS_INVALID_PARAMETER, a short buffer with STATUS_INFO_LENGTH_MISMATCH, and without DELETE access with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.21.1)",
                    ComplianceCase.Ids("STATUS.SET_INFO.RENAME"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("rename-target.txt", new byte[1], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("rename-source.txt", token, desiredAccess: ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, open.PersistentFileId, open.VolatileFileId, Rename("rename-target.txt", false)), NtStatus.ObjectNameCollision, "Rename onto an existing file without ReplaceIfExists", token).ConfigureAwait(false);
                        byte[] rooted = Rename("rename-other.txt", false);
                        BinaryPrimitives.WriteUInt64LittleEndian(rooted.AsSpan(8, 8), 0x1234);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, open.PersistentFileId, open.VolatileFileId, rooted), NtStatus.InvalidParameter, "A nonzero RootDirectory", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, open.PersistentFileId, open.VolatileFileId, new byte[10]), NtStatus.InfoLengthMismatch, "A buffer shorter than FILE_RENAME_INFORMATION_TYPE_2", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, open.PersistentFileId, open.VolatileFileId, Rename("rename-target.txt", true)), 2, "Rename with ReplaceIfExists", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        ComplianceCreateResponse noDelete = await tree.OpenAsync("rename-target.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.FileWriteAttributes).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 10, noDelete.PersistentFileId, noDelete.VolatileFileId, Rename("rename-again.txt", false)), NtStatus.AccessDenied, "Rename without DELETE", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 13, noDelete.PersistentFileId, noDelete.VolatileFileId, new byte[] { 1 }), NtStatus.AccessDenied, "FileDispositionInformation without DELETE", token).ConfigureAwait(false);
                        await tree.CloseAsync(noDelete, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SetInfo.AccessDenied", "SET_INFO without the access [MS-SMB2] 3.3.5.21.1 names fails with STATUS_ACCESS_DENIED: FileBasicInformation needs FILE_WRITE_ATTRIBUTES; allocation, end of file and valid data length need FILE_WRITE_DATA",
                    ComplianceCase.Ids("STATUS.SET_INFO.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("set-denied.txt", new byte[8], token).ConfigureAwait(false);
                        ComplianceCreateResponse readOnly = await tree.OpenAsync("set-denied.txt", token, desiredAccess: ComplianceRequests.GenericRead).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 4, readOnly.PersistentFileId, readOnly.VolatileFileId, new byte[40]), NtStatus.AccessDenied, "FileBasicInformation without FILE_WRITE_ATTRIBUTES", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 19, readOnly.PersistentFileId, readOnly.VolatileFileId, U64(1)), NtStatus.AccessDenied, "FileAllocationInformation without FILE_WRITE_DATA", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 20, readOnly.PersistentFileId, readOnly.VolatileFileId, U64(1)), NtStatus.AccessDenied, "FileEndOfFileInformation without FILE_WRITE_DATA", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 39, readOnly.PersistentFileId, readOnly.VolatileFileId, U64(1)), NtStatus.AccessDenied, "FileValidDataLengthInformation without FILE_WRITE_DATA", token).ConfigureAwait(false);
                        await tree.CloseAsync(readOnly, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SetInfo.ClassesNotListed", "SET_INFO with an undocumented or query-only class fails with STATUS_INVALID_INFO_CLASS; listed classes the store lacks fail with STATUS_NOT_SUPPORTED or the object store status ([MS-SMB2] 3.3.5.21.1, 3.3.5.21.2)",
                    ComplianceCase.Ids("STATUS.SET_INFO.INVALID_INFO_CLASS", "INFO.FILE.S.11", "INFO.FILE.S.15", "INFO.FILE.S.23", "INFO.FILE.S.39", "INFO.FILE.S.40", "INFO.FS.S.6", "INFO.FS.S.8", "INFO.SECURITY.SET", "INFO.QUOTA.SET"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("set-classes.txt", token, desiredAccess: ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] queryOnly = new byte[] { 0, 5, 6, 18, 34, 200 };

                        for (int index = 0; index < queryOnly.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, queryOnly[index], open.PersistentFileId, open.VolatileFileId, new byte[64]), NtStatus.InvalidInfoClass, "SET_INFO class " + queryOnly[index], token).ConfigureAwait(false);
                        }

                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 11, open.PersistentFileId, open.VolatileFileId, Rename("set-classes-link.txt", false)), NtStatus.NotSupported, "FileLinkInformation on a store without hard links", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, open.PersistentFileId, open.VolatileFileId, new byte[12]), NtStatus.EaListInconsistent, "FileFullEaInformation with an entry that has no name, on a store that supports security ([MS-SMB2] 3.3.5.21.1)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 23, open.PersistentFileId, open.VolatileFileId, new byte[8]), NtStatus.NotSupported, "FilePipeInformation on a file open", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 39, open.PersistentFileId, open.VolatileFileId, U64(0)), NtStatus.NotSupported, "FileValidDataLengthInformation on a store without a valid data length", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 40, open.PersistentFileId, open.VolatileFileId, Rename("SHORT~1.TXT", false)), NtStatus.NotSupported, "FileShortNameInformation on a store without short names", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFileSystem, 1, open.PersistentFileId, open.VolatileFileId, new byte[24]), NtStatus.InvalidInfoClass, "Query-only FS class 1", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFileSystem, 2, open.PersistentFileId, open.VolatileFileId, new byte[24]), NtStatus.NotSupported, "LOCAL FS class 2", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFileSystem, 6, open.PersistentFileId, open.VolatileFileId, new byte[48]), NtStatus.InvalidParameter, "FileFsControlInformation on a store without quotas ([MS-FSA] 2.1.5.16.6)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFileSystem, 8, open.PersistentFileId, open.VolatileFileId, new byte[64]), NtStatus.InvalidParameter, "FileFsObjectIdInformation on a store without object ids ([MS-FSA] 2.1.5.16.8)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, new byte[20], additionalInformation: 0x00000004U), NtStatus.InvalidSecurityDescr, "Security descriptor set with Revision 0 ([MS-DTYP] 2.4.6)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoQuota, 0, open.PersistentFileId, open.VolatileFileId, new byte[40]), NtStatus.NotSupported, "Quota set on a store without quotas", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SetInfo.Errors", "SET_INFO for an unknown FileId fails with STATUS_FILE_CLOSED, with BufferLength 0 or a bad StructureSize with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.21, 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.SET_INFO.FILE_CLOSED", "STATUS.SET_INFO.INVALID_PARAMETER", "STATUS.STRUCTURE_SIZE.SET_INFO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 20, 0x51, 0x52, U64(1)), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("si-errors.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 20, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>()), NtStatus.InvalidParameter, "BufferLength 0", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 20, open.PersistentFileId, open.VolatileFileId, U64(1), structureSize: 32), NtStatus.InvalidParameter, "StructureSize 32", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    })
            };

            return cases;
        }

        private static byte[] U64(ulong value)
        {
            byte[] buffer = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(buffer, value);
            return buffer;
        }

        /// <summary>
        /// FILE_RENAME_INFORMATION_TYPE_2 ([MS-FSCC] 2.4.42.2).
        /// </summary>
        private static byte[] Rename(string target, bool replaceIfExists)
        {
            byte[] name = Encoding.Unicode.GetBytes(target);
            byte[] buffer = new byte[20 + name.Length];
            buffer[0] = replaceIfExists ? (byte)1 : (byte)0;
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(16, 4), (uint)name.Length);
            name.CopyTo(buffer, 20);
            return buffer;
        }
    }
}
