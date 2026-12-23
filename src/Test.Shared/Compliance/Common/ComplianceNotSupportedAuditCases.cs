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
    /// The statuses for requests the server or its object store does not support, each against the section for the
    /// command and class: QUERY_INFO and SET_INFO classes ([MS-SMB2] 3.3.5.20.1, 3.3.5.21.1, [MS-FSCC] 2.4) and FSCTLs
    /// ([MS-SMB2] 3.3.5.15, 3.3.5.15.8, [MS-FSA] 2.1.5.10).
    /// </summary>
    internal static class ComplianceNotSupportedAuditCases
    {
        private const byte InfoFile = 0x01;
        private const uint FsctlCreateOrGetObjectId = 0x000900C0U;
        private const uint FsctlSetSparse = 0x000900C4U;
        private const uint FsctlSetZeroData = 0x000980C8U;
        private const uint FsctlQueryAllocatedRanges = 0x000940CFU;
        private const uint FsctlGetReparsePoint = 0x000900A8U;
        private const uint FsctlSetReparsePoint = 0x000900A4U;
        private const uint FsctlFileLevelTrim = 0x00098208U;
        private const uint FsctlDuplicateExtentsToFile = 0x00098344U;
        private const uint FsctlSrvReadHash = 0x001441BBU;
        private const uint FsctlLmrRequestResiliency = 0x001401D4U;
        private const uint FsctlPipePeek = 0x0011400CU;
        private const uint WriteEa = 0x00000010U;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "NotSupportedAudit.QueryInfoClasses", "QUERY_INFO SMB2_0_INFO_FILE: a class [MS-FSCC] 2.4 documents for query that [MS-SMB2] 2.2.37 does not list fails with STATUS_NOT_SUPPORTED; a set-only, LOCAL or undocumented class fails with STATUS_INVALID_INFO_CLASS ([MS-SMB2] 3.3.5.20.1, [MS-FSCC] 2.4)",
                    ComplianceCase.Ids("AUDIT.QUERY_INFO.DOCUMENTED_UNLISTED", "AUDIT.QUERY_INFO.USAGE_MISMATCH"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("audit-query.txt", token).ConfigureAwait(false);
                        byte[] documented = new byte[] { 1, 2, 3, 12, 32, 37, 38, 60, 78, 79, 80, 81 };

                        for (int index = 0; index < documented.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, documented[index], open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.NotSupported, "Class " + documented[index] + ", documented for query and not in 2.2.37 (SHOULD)", token).ConfigureAwait(false);
                        }

                        byte[] mismatch = new byte[] { 10, 11, 13, 19, 20, 26, 27, 29, 33, 36, 39, 40, 44, 46, 50, 54, 64, 65, 68, 70, 71 };

                        for (int index = 0; index < mismatch.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, mismatch[index], open.PersistentFileId, open.VolatileFileId, 4096), NtStatus.InvalidInfoClass, "Class " + mismatch[index] + ", not a query class", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "NotSupportedAudit.QueryFullEa", "QUERY_INFO FileFullEaInformation with an EA name list in the input buffer and SL_RESTART_SCAN reaches the object store, which keeps no extended attributes: STATUS_NOT_SUPPORTED, not STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.37, 3.3.5.20.1)",
                    ComplianceCase.Ids("AUDIT.QUERY_INFO.FULL_EA"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("audit-ea.txt", token).ConfigureAwait(false);
                        byte[] getEa = new byte[12];
                        getEa[4] = 5;
                        Encoding.ASCII.GetBytes("NAME1").CopyTo(getEa, 5);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 15, open.PersistentFileId, open.VolatileFileId, 4096, flags: 0x00000001U, input: getEa), NtStatus.NotSupported, "FileFullEaInformation with an EA list", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "NotSupportedAudit.SetInfoClasses", "SET_INFO: FileLinkInformation and FileShortNameInformation, which the store does not support, fail with STATUS_NOT_SUPPORTED after the access check 3.3.5.21.1 names; FileFullEaInformation needs FILE_WRITE_EA, a malformed EA list on a store that supports security is STATUS_EA_LIST_INCONSISTENT, and a valid one is STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.21.1, [MS-FSCC] 2.4.15)",
                    ComplianceCase.Ids("AUDIT.SET_INFO.LINK", "AUDIT.SET_INFO.SHORT_NAME", "AUDIT.SET_INFO.FULL_EA"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse full = await tree.OpenAsync("audit-set.txt", token, desiredAccess: ComplianceRequests.GenericAll).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 11, full.PersistentFileId, full.VolatileFileId, LinkInformation("audit-link.txt")), NtStatus.NotSupported, "FileLinkInformation on a store without hard links", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 40, full.PersistentFileId, full.VolatileFileId, LinkInformation("AUDIT~1.TXT")), NtStatus.NotSupported, "FileShortNameInformation on a store without short names", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, full.PersistentFileId, full.VolatileFileId, FullEa("NAME1", new byte[] { 1, 2, 3 })), NtStatus.NotSupported, "A valid FileFullEaInformation list on a store without extended attributes", token).ConfigureAwait(false);
                        byte[] noTerminator = FullEa("NAME1", new byte[] { 1, 2, 3 });
                        noTerminator[8 + 5] = (byte)'X';
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, full.PersistentFileId, full.VolatileFileId, noTerminator), NtStatus.EaListInconsistent, "An EA name without its terminating NUL", token).ConfigureAwait(false);
                        byte[] overrun = FullEa("NAME1", new byte[] { 1, 2, 3 });
                        BinaryPrimitives.WriteUInt16LittleEndian(overrun.AsSpan(6, 2), 200);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, full.PersistentFileId, full.VolatileFileId, overrun), NtStatus.EaListInconsistent, "An EaValueLength past the buffer", token).ConfigureAwait(false);
                        await tree.CloseAsync(full, token).ConfigureAwait(false);

                        ComplianceCreateResponse limited = await tree.OpenAsync("audit-set.txt", token, desiredAccess: ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 40, limited.PersistentFileId, limited.VolatileFileId, LinkInformation("AUDIT~1.TXT")), NtStatus.AccessDenied, "FileShortNameInformation without DELETE", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, limited.PersistentFileId, limited.VolatileFileId, noTerminator), NtStatus.AccessDenied, "FileFullEaInformation without FILE_WRITE_EA comes before the buffer check", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 23, limited.PersistentFileId, limited.VolatileFileId, new byte[8]), NtStatus.AccessDenied, "FilePipeInformation without FILE_WRITE_ATTRIBUTES", token).ConfigureAwait(false);
                        await tree.CloseAsync(limited, token).ConfigureAwait(false);

                        await using ComplianceTreeContext plain = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        ComplianceCreateResponse plainOpen = await plain.OpenAsync("audit-plain.txt", token, desiredAccess: ComplianceRequests.GenericAll | WriteEa).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(plain, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 15, plainOpen.PersistentFileId, plainOpen.VolatileFileId, noTerminator), NtStatus.NotSupported, "A malformed EA list on a store without security: the EA_LIST_INCONSISTENT check applies only to a store that supports security", token).ConfigureAwait(false);
                        await plain.CloseAsync(plainOpen, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "NotSupportedAudit.Fsctls", "IOCTL: a file system FSCTL ([MS-FSCC] 2.3) the object store does not implement fails with STATUS_INVALID_DEVICE_REQUEST; a server, network or pipe FSCTL the server does not support, and an undefined CtlCode, fail with STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.15, 3.3.5.15.8, [MS-FSA] 2.1.5.10)",
                    ComplianceCase.Ids("AUDIT.IOCTL.FILE_SYSTEM_FSCTL", "AUDIT.IOCTL.SERVER_FSCTL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("audit-fsctl.txt", token, desiredAccess: ComplianceRequests.GenericAll).ConfigureAwait(false);
                        uint[] fileSystem = new uint[] { FsctlCreateOrGetObjectId, FsctlSetSparse, FsctlSetZeroData, FsctlQueryAllocatedRanges, FsctlGetReparsePoint, FsctlSetReparsePoint };

                        for (int index = 0; index < fileSystem.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(fileSystem[index], open.PersistentFileId, open.VolatileFileId, new byte[32], 1024), NtStatus.InvalidDeviceRequest, "File system FSCTL 0x" + fileSystem[index].ToString("X8") + " the store does not implement ([MS-FSA] 2.1.5.10)", token).ConfigureAwait(false);
                        }

                        uint[] notAllowed = new uint[] { FsctlSrvReadHash, FsctlPipePeek, 0x00FF0000U, 0x00090001U | 0x00FF0000U };

                        for (int index = 0; index < notAllowed.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(notAllowed[index], open.PersistentFileId, open.VolatileFileId, new byte[32], 1024), NtStatus.NotSupported, "FSCTL 0x" + notAllowed[index].ToString("X8") + " the server does not support ([MS-SMB2] 3.3.5.15)", token).ConfigureAwait(false);
                        }

                        if (dialect != SmbDialect.Smb2002)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlLmrRequestResiliency, open.PersistentFileId, open.VolatileFileId, new byte[8], 0), NtStatus.NotSupported, "FSCTL_LMR_REQUEST_RESILIENCY on a server that does not support it (SHOULD, [MS-SMB2] 3.3.5.15.9)", token).ConfigureAwait(false);
                        }

                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlCreateOrGetObjectId, open.PersistentFileId, open.VolatileFileId, new byte[32], 1024, flags: 0), NtStatus.NotSupported, "An IOCTL (Flags 0) request ([MS-SMB2] 3.3.5.15.8)", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "NotSupportedAudit.PassThroughChecks", "The checks the server makes before passing FSCTL_FILE_LEVEL_TRIM, FSCTL_DUPLICATE_EXTENTS_TO_FILE and FSCTL_MARK_HANDLE to the object store: a short input is STATUS_INVALID_PARAMETER, an unknown source handle STATUS_INVALID_HANDLE, a nonzero trim Key STATUS_INVALID_PARAMETER, and FSCTL_MARK_HANDLE below 3.1.1 or with an undefined HandleInfo STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.15.14, 3.3.5.15.17, 3.3.5.15.19)",
                    ComplianceCase.Ids("AUDIT.IOCTL.PASS_THROUGH_CHECKS", "FSCTL.DUPLICATE_EXTENTS_TO_FILE", "FSCTL.DUPLICATE_EXTENTS_TO_FILE_EX"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("audit-pass.txt", token, desiredAccess: ComplianceRequests.GenericAll).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDuplicateExtentsToFile, open.PersistentFileId, open.VolatileFileId, new byte[39], 0), NtStatus.InvalidParameter, "FSCTL_DUPLICATE_EXTENTS_TO_FILE with InputCount below SMB2_DUPLICATE_EXTENTS_DATA", token).ConfigureAwait(false);
                        byte[] duplicate = new byte[40];
                        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(0, 8), 0x1234UL);
                        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(8, 8), 0x5678UL);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDuplicateExtentsToFile, open.PersistentFileId, open.VolatileFileId, duplicate, 0), NtStatus.InvalidHandle, "FSCTL_DUPLICATE_EXTENTS_TO_FILE whose SourceFileID is not an open of the session", token).ConfigureAwait(false);
                        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(0, 8), open.PersistentFileId);
                        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(8, 8), open.VolatileFileId);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDuplicateExtentsToFile, open.PersistentFileId, open.VolatileFileId, duplicate, 0), NtStatus.InvalidDeviceRequest, "FSCTL_DUPLICATE_EXTENTS_TO_FILE passed to a store without block cloning ([MS-FSA] 2.1.5.10.4)", token).ConfigureAwait(false);

                        if (dialect != SmbDialect.Smb2002 && dialect != SmbDialect.Smb21)
                        {
                            byte[] trim = new byte[24];
                            BinaryPrimitives.WriteUInt32LittleEndian(trim.AsSpan(0, 4), 1);
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlFileLevelTrim, open.PersistentFileId, open.VolatileFileId, trim, 8), NtStatus.InvalidParameter, "FSCTL_FILE_LEVEL_TRIM with a nonzero Key", token).ConfigureAwait(false);
                            trim[0] = 0;
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlFileLevelTrim, open.PersistentFileId, open.VolatileFileId, trim, 8), NtStatus.InvalidDeviceRequest, "FSCTL_FILE_LEVEL_TRIM passed to a store without trim ([MS-FSA] 2.1.5.10)", token).ConfigureAwait(false);
                        }

                        byte[] mark = new byte[24];
                        BinaryPrimitives.WriteUInt32LittleEndian(mark.AsSpan(16, 4), 0x00000080U);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(0x000900FCU, open.PersistentFileId, open.VolatileFileId, new byte[16], 0), NtStatus.InvalidParameter, "FSCTL_MARK_HANDLE with InputCount below MARK_HANDLE_INFO", token).ConfigureAwait(false);

                        if (dialect == SmbDialect.Smb311)
                        {
                            byte[] badMark = new byte[24];
                            BinaryPrimitives.WriteUInt32LittleEndian(badMark.AsSpan(16, 4), 0x00000180U);
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(0x000900FCU, open.PersistentFileId, open.VolatileFileId, badMark, 0), NtStatus.NotSupported, "FSCTL_MARK_HANDLE with both HandleInfo flags", token).ConfigureAwait(false);
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(0x000900FCU, open.PersistentFileId, open.VolatileFileId, mark, 0), NtStatus.InvalidDeviceRequest, "FSCTL_MARK_HANDLE passed to a store without redundant copies ([MS-FSA] 2.1.5.10)", token).ConfigureAwait(false);
                        }
                        else
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(0x000900FCU, open.PersistentFileId, open.VolatileFileId, mark, 0), NtStatus.NotSupported, "FSCTL_MARK_HANDLE below 3.1.1", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    })
            };
        }

        /// <summary>
        /// FILE_LINK_INFORMATION and FILE_SHORT_NAME layout: ReplaceIfExists, Reserved, RootDirectory, FileNameLength,
        /// FileName ([MS-FSCC] 2.4.28.2, 2.4.43).
        /// </summary>
        private static byte[] LinkInformation(string name)
        {
            byte[] encoded = Encoding.Unicode.GetBytes(name);
            byte[] buffer = new byte[20 + encoded.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(16, 4), (uint)encoded.Length);
            encoded.CopyTo(buffer, 20);
            return buffer;
        }

        /// <summary>
        /// One FILE_FULL_EA_INFORMATION entry ([MS-FSCC] 2.4.15).
        /// </summary>
        private static byte[] FullEa(string name, byte[] value)
        {
            byte[] encodedName = Encoding.ASCII.GetBytes(name);
            byte[] entry = new byte[8 + encodedName.Length + 1 + value.Length];
            entry[5] = (byte)encodedName.Length;
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(6, 2), (ushort)value.Length);
            encodedName.CopyTo(entry, 8);
            value.CopyTo(entry, 8 + encodedName.Length + 1);
            return entry;
        }
    }
}
