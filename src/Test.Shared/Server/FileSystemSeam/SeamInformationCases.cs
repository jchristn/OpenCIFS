namespace OpenCIFS.Server.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// QUERY_INFO and SET_INFO over the seam ([MS-SMB2] 3.3.5.20, 3.3.5.21, [MS-FSCC] 2.4 and 2.5, [MS-FSA] 2.1.5.15).
    /// </summary>
    internal static class SeamInformationCases
    {
        private const ulong KeepTimestamp = 0UL;
        private const ulong FreezeTimestamp = 0xFFFFFFFFFFFFFFFFUL;
        private const ulong ResumeTimestamp = 0xFFFFFFFFFFFFFFFEUL;

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "BasicInformationHonorsTimestampSpecialValues",
                    displayName: "FileBasicInformation keeps a timestamp for 0, freezes it for -1 and sets explicit values ([MS-FSCC] 2.4.7)",
                    executeAsync: async token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamTimestamps_");
                        Smb2CreateResponse open = context.Open("times.txt", Smb2CreateDisposition.Create);
                        const ulong explicitTime = 132000000000000000UL;
                        TestAssertions.Equal(NtStatus.Success, SetTimes(context, open, explicitTime, KeepTimestamp, explicitTime), "Explicit timestamps are accepted.");
                        FileBasicInformation afterSet = context.GetBasic(open);
                        TestAssertions.Equal(explicitTime, afterSet.CreationTime, "CreationTime is set.");
                        TestAssertions.Equal(explicitTime, afterSet.LastWriteTime, "LastWriteTime is set.");

                        TestAssertions.Equal(NtStatus.Success, SetTimes(context, open, KeepTimestamp, KeepTimestamp, FreezeTimestamp), "-1 is accepted.");
                        await Task.Delay(20, token).ConfigureAwait(false);
                        TestAssertions.Equal(NtStatus.Success, context.Write(open, 0, new byte[] { 1, 2, 3 }), "Expected the write to succeed.");
                        FileBasicInformation frozen = context.GetBasic(open);
                        TestAssertions.Equal(explicitTime, frozen.LastWriteTime, "-1 stops writes on this handle from updating LastWriteTime.");
                        TestAssertions.Equal(explicitTime, frozen.CreationTime, "0 leaves CreationTime unchanged.");

                        TestAssertions.Equal(NtStatus.Success, SetTimes(context, open, KeepTimestamp, KeepTimestamp, ResumeTimestamp), "-2 is accepted.");
                        TestAssertions.Equal(NtStatus.Success, context.Write(open, 3, new byte[] { 4 }), "Expected the write to succeed.");
                        TestAssertions.True(context.GetBasic(open).LastWriteTime > explicitTime, "-2 resumes LastWriteTime updates on writes.");

                        TestAssertions.Equal(NtStatus.InvalidParameter, SetTimes(context, open, 0xFFFFFFFFFFFFFFFDUL, KeepTimestamp, KeepTimestamp), "Other negative values are STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.15.2).");
                        context.Close(open);
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "EndOfFileAndAllocationInformationResizeTheFile",
                    displayName: "FileEndOfFileInformation extends with zeros; a smaller FileAllocationInformation truncates EndOfFile ([MS-FSA] 2.1.5.15.1)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamSize_");
                        Smb2CreateResponse open = context.Open("size.bin", Smb2CreateDisposition.Create);
                        context.Write(open, 0, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
                        TestAssertions.Equal(NtStatus.Success, context.SetFile(open, FileInformationClass.EndOfFileInformation, new FileEndOfFileInformation { EndOfFile = 16 }.ToByteArray()), "Extending EndOfFile succeeds.");
                        FileStandardInformation extended = context.GetStandard(open);
                        TestAssertions.Equal(16UL, extended.EndOfFile, "EndOfFile is extended.");
                        TestAssertions.True(extended.AllocationSize >= extended.EndOfFile, "AllocationSize covers EndOfFile.");
                        TestAssertions.SequenceEqual(new byte[] { 10, 0, 0 }, context.Read(open, 9, 3), "The extension reads as zeros.");

                        TestAssertions.Equal(NtStatus.Success, context.SetFile(open, FileInformationClass.AllocationInformation, new FileAllocationInformation { AllocationSize = 4 }.ToByteArray()), "Shrinking the allocation succeeds.");
                        TestAssertions.Equal(4UL, context.GetStandard(open).EndOfFile, "A smaller allocation truncates EndOfFile.");
                        TestAssertions.SequenceEqual(new byte[] { 1, 2, 3, 4 }, context.Read(open, 0, 16), "The data before the new end is kept.");
                        TestAssertions.Equal(NtStatus.Success, context.SetFile(open, FileInformationClass.AllocationInformation, new FileAllocationInformation { AllocationSize = 1048576 }.ToByteArray()), "Growing the allocation succeeds.");
                        TestAssertions.Equal(4UL, context.GetStandard(open).EndOfFile, "A larger allocation leaves EndOfFile unchanged.");
                        context.Close(open);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "QueryInfoReportsAttributeTagInternalAndNetworkOpen",
                    displayName: "FileAttributeTagInformation, FileInternalInformation and FileNetworkOpenInformation agree with the open",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamQueryInfo_");
                        context.CreateDirectory("dir");
                        Smb2CreateResponse file = context.Open("a.txt", Smb2CreateDisposition.Create);
                        context.Write(file, 0, new byte[] { 1, 2 });
                        FileAttributeTagInformation tag = FileAttributeTagInformation.ReadFrom(context.QueryFileBuffer(file, FileInformationClass.AttributeTagInformation));
                        TestAssertions.Equal(0U, tag.ReparseTag, "Files on the seam have no reparse tag.");
                        TestAssertions.True((tag.FileAttributes & ProtocolFileAttributes.Directory) == 0, "A data file is not a directory.");
                        FileNetworkOpenInformation networkOpen = FileNetworkOpenInformation.ReadFrom(context.QueryFileBuffer(file, FileInformationClass.NetworkOpenInformation));
                        TestAssertions.Equal(2UL, networkOpen.EndOfFile, "FileNetworkOpenInformation reports EndOfFile.");
                        Smb2CreateResponse directory = context.OpenDirectory("dir");
                        TestAssertions.True(context.GetFileId(file) != context.GetFileId(directory), "Different files have different file IDs.");
                        TestAssertions.True(context.GetStandard(directory).Directory, "FileStandardInformation marks a directory.");
                        TestAssertions.Equal(NtStatus.InfoLengthMismatch, context.QueryFile(file, FileInformationClass.BasicInformation, 8).Status, "A buffer smaller than a fixed-size class is STATUS_INFO_LENGTH_MISMATCH ([MS-SMB2] 3.3.5.20.1).");
                        context.Close(directory);
                        context.Close(file);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "QueryInfoReportsFileSystemInformationClasses",
                    displayName: "Volume, size, full-size, attribute, device and sector-size information come from the file system ([MS-FSCC] 2.5)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamFsInfo_");
                        Smb2CreateResponse root = context.OpenDirectory(string.Empty);
                        FileFsSizeInformation size = FileFsSizeInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.SizeInformation));
                        FileFsFullSizeInformation fullSize = FileFsFullSizeInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.FullSizeInformation));
                        TestAssertions.True(size.TotalAllocationUnits > 0UL && size.BytesPerSector > 0U && size.SectorsPerAllocationUnit > 0U, "Size information is populated.");
                        TestAssertions.Equal(size.TotalAllocationUnits, fullSize.TotalAllocationUnits, "Size and full-size totals agree.");
                        TestAssertions.True(fullSize.CallerAvailableAllocationUnits <= fullSize.ActualAvailableAllocationUnits, "Caller availability does not exceed actual availability.");
                        FileFsAttributeInformation attributes = FileFsAttributeInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.AttributeInformation));
                        TestAssertions.True(attributes.MaximumComponentNameLength > 0, "MaximumComponentNameLength is reported.");
                        TestAssertions.True((attributes.FileSystemAttributes & FileSystemAttributesFlags.CasePreservedNames) != 0, "Names are case preserved.");
                        FileFsDeviceInformation device = FileFsDeviceInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.DeviceInformation));
                        TestAssertions.Equal(FileSystemDeviceType.Disk, device.DeviceType, "Shares are disk devices.");
                        FileFsSectorSizeInformation sector = FileFsSectorSizeInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.SectorSizeInformation));
                        TestAssertions.Equal(size.BytesPerSector, sector.LogicalBytesPerSector, "Sector sizes agree.");
                        FileFsVolumeInformation.ReadFrom(context.QueryFileSystemBuffer(root, FileSystemInformationClass.VolumeInformation));
                        context.Close(root);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "SetInfoMapsUnimplementedAndUnknownClasses",
                    displayName: "SET_INFO returns STATUS_NOT_SUPPORTED for settable classes the server does not implement and STATUS_INVALID_INFO_CLASS otherwise",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamSetInfoClasses_");
                        Smb2CreateResponse open = context.Open("a.txt", Smb2CreateDisposition.Create);
                        TestAssertions.Equal(NtStatus.NotSupported, context.SetFile(open, (FileInformationClass)0x0B, new byte[32]), "FileLinkInformation is STATUS_NOT_SUPPORTED.");
                        TestAssertions.Equal(NtStatus.NotSupported, context.SetFile(open, FileInformationClass.DispositionInformationEx, new byte[4]), "FileDispositionInformationEx is STATUS_NOT_SUPPORTED.");
                        TestAssertions.Equal(NtStatus.InvalidInfoClass, context.SetFile(open, FileInformationClass.InternalInformation, new byte[8]), "A class that cannot be set is STATUS_INVALID_INFO_CLASS.");
                        TestAssertions.Equal(NtStatus.InvalidInfoClass, context.SetFile(open, (FileInformationClass)0x63, new byte[8]), "An unknown class is STATUS_INVALID_INFO_CLASS.");
                        context.Close(open);
                        return Task.CompletedTask;
                    })
            };
        }

        private static NtStatus SetTimes(SeamTestContext context, Smb2CreateResponse open, ulong creationTime, ulong lastAccessTime, ulong lastWriteTime)
        {
            return context.SetFile(open, FileInformationClass.BasicInformation, new FileBasicInformation
            {
                CreationTime = creationTime,
                LastAccessTime = lastAccessTime,
                LastWriteTime = lastWriteTime,
                ChangeTime = KeepTimestamp,
                FileAttributes = ProtocolFileAttributes.None
            }.ToByteArray());
        }
    }
}
