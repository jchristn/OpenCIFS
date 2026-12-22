namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// Request fields the server answers with a status instead of closing the connection ([MS-SMB2] 3.3.5.9,
    /// 3.3.5.12, 3.3.5.13, 3.3.5.15, 3.3.5.20, 3.3.5.21), and the simple information classes.
    /// </summary>
    internal static class SeamRequestFieldCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateRejectsReservedOptionsAttributesAndLeadingSeparators",
                    displayName: "CREATE answers reserved options, invalid attributes, unsupported options and leading separators with the specified status",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamCreateFields_");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("a.txt", Smb2CreateDisposition.OpenIf, 0xC0010000U, SeamTestContext.ShareAll, (Smb2CreateOptions)0x10000000U).Status, "Reserved CreateOptions bits are STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.13).");
                        TestAssertions.Equal(NtStatus.NotSupported, context.Create("a.txt", Smb2CreateDisposition.OpenIf, 0xC0010000U, SeamTestContext.ShareAll, (Smb2CreateOptions)0x00100000U).Status, "FILE_RESERVE_OPFILTER is STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.9).");
                        TestAssertions.Equal(NtStatus.NotSupported, context.Create("a.txt", Smb2CreateDisposition.OpenIf, 0xC0010000U, SeamTestContext.ShareAll, (Smb2CreateOptions)0x00002000U).Status, "FILE_OPEN_BY_FILE_ID is STATUS_NOT_SUPPORTED when the file system does not support it.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("a.txt", Smb2CreateDisposition.OpenIf, 0xC0010000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, (ProtocolFileAttributes)0x00000008U).Status, "FILE_ATTRIBUTE_VOLUME is STATUS_INVALID_PARAMETER.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("a.txt", Smb2CreateDisposition.OpenIf, 0xC0010000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, (ProtocolFileAttributes)0x00000040U).Status, "FILE_ATTRIBUTE_DEVICE is STATUS_INVALID_PARAMETER.");
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("a.txt", Smb2CreateDisposition.Create, 0x08000000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, (ProtocolFileAttributes)0x00000008U).Status, "A reserved access bit is STATUS_ACCESS_DENIED even with invalid attributes, as on Windows.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("\\lead.txt", Smb2CreateDisposition.OpenIf).Status, "A name with a leading separator is STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9).");
                        TestAssertions.False(context.Exists("a.txt") || context.Exists("lead.txt"), "Rejected creates leave nothing behind.");

                        OpenCifsServerOperationResult<Smb2CreateResponse> executeOnly = context.Create("exec.txt", Smb2CreateDisposition.Create, 0x00000020U | SeamTestContext.ReadAttributes);
                        TestAssertions.Equal(NtStatus.Success, executeOnly.Status, "Creating a file does not require write access in the request ([MS-FSA] 2.1.5.1.1).");
                        context.Close(executeOnly.Response);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "ReadAndWriteHonorMinimumCountExecuteAccessAndDirectories",
                    displayName: "READ honors MinimumCount, zero lengths and FILE_EXECUTE; READ and WRITE on a directory are STATUS_INVALID_DEVICE_REQUEST",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamReadFields_");
                        context.WriteFile("data.bin", "0123456789");
                        Smb2CreateResponse open = context.Open("data.bin", Smb2CreateDisposition.Open, SeamTestContext.GenericRead);
                        TestAssertions.Equal(NtStatus.Success, Read(context, open, 10, 0, 0).Status, "A zero-length read at end of file succeeds ([MS-SMB2] 3.3.5.12).");
                        TestAssertions.Equal(NtStatus.EndOfFile, Read(context, open, 10, 0, 1).Status, "A read that returns fewer bytes than MinimumCount is STATUS_END_OF_FILE.");
                        TestAssertions.Equal(NtStatus.EndOfFile, Read(context, open, 10, 5, 0).Status, "A non-empty read at end of file is STATUS_END_OF_FILE.");
                        TestAssertions.Equal(NtStatus.EndOfFile, Read(context, open, 0, 1, 2).Status, "MinimumCount above the length is STATUS_END_OF_FILE.");
                        TestAssertions.Equal(NtStatus.Success, Read(context, open, 9, 2, 0).Status, "A short read without MinimumCount succeeds.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Host.HandleRead(context.SessionId, context.TreeId, new Smb2ReadRequest { PersistentFileId = open.PersistentFileId, VolatileFileId = open.VolatileFileId, Length = 1, Channel = 1 }).Status, "A non-zero Channel is STATUS_INVALID_PARAMETER without RDMA.");
                        context.Close(open);

                        Smb2CreateResponse execute = context.Open("data.bin", Smb2CreateDisposition.Open, 0x00000020U | SeamTestContext.ReadAttributes);
                        TestAssertions.Equal(NtStatus.Success, Read(context, execute, 0, 5, 0).Status, "FILE_EXECUTE allows reads ([MS-SMB2] 3.3.5.12).");
                        context.Close(execute);
                        Smb2CreateResponse attributesOnly = context.Open("data.bin", Smb2CreateDisposition.Open, SeamTestContext.ReadAttributes);
                        TestAssertions.Equal(NtStatus.AccessDenied, Read(context, attributesOnly, 0, 5, 0).Status, "FILE_READ_ATTRIBUTES alone does not allow reads.");
                        context.Close(attributesOnly);

                        Smb2CreateResponse root = context.OpenDirectory(string.Empty);
                        TestAssertions.Equal(NtStatus.InvalidDeviceRequest, Read(context, root, 0, 10, 1).Status, "READ of a directory is STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.2).");
                        TestAssertions.Equal(NtStatus.InvalidDeviceRequest, context.Write(root, 0, new byte[] { 1 }), "WRITE to a directory is STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.3).");
                        context.Close(root);

                        Smb2CreateResponse zero = new Smb2CreateResponse { PersistentFileId = 0, VolatileFileId = 0 };
                        TestAssertions.Equal(NtStatus.FileClosed, context.Close(zero), "CLOSE of an unknown handle is STATUS_FILE_CLOSED, not a dropped connection.");
                        TestAssertions.Equal(NtStatus.FileClosed, Read(context, zero, 0, 1, 0).Status, "READ of an unknown handle is STATUS_FILE_CLOSED.");
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "SimpleInformationClassesReportTheOpen",
                    displayName: "FileEa, FileAccess, FilePosition, FileMode, FileAlignment and FileAlternateName information report the open ([MS-FSCC] 2.4)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamSimpleClasses_");
                        Smb2CreateResponse open = context.Open("a.txt", Smb2CreateDisposition.Create, 0xC0010000U, (Smb2CreateOptions)0x00000022U);
                        TestAssertions.Equal(0U, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.EaInformation), 0), "EaSize is zero.");
                        TestAssertions.Equal(0xC0010000U, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.AccessInformation), 0), "AccessFlags reports the open's access.");
                        TestAssertions.Equal(0x22U, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.ModeInformation), 0), "Mode reports FILE_WRITE_THROUGH and FILE_SYNCHRONOUS_IO_NONALERT.");
                        TestAssertions.Equal(0U, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.AlignmentInformation), 0), "Byte alignment.");
                        TestAssertions.Equal(NtStatus.ObjectNameNotFound, context.QueryFile(open, FileInformationClass.AlternateNameInformation).Status, "Without short names FileAlternateNameInformation is STATUS_OBJECT_NAME_NOT_FOUND ([MS-FSA] 2.1.5.12).");

                        TestAssertions.Equal(NtStatus.Success, context.SetFile(open, FileInformationClass.PositionInformation, BitConverter.GetBytes(42L)), "FilePositionInformation can be set.");
                        TestAssertions.Equal(42L, BitConverter.ToInt64(context.QueryFileBuffer(open, FileInformationClass.PositionInformation), 0), "The position is reported back.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.SetFile(open, FileInformationClass.PositionInformation, BitConverter.GetBytes(-1L)), "A negative position is STATUS_INVALID_PARAMETER.");
                        TestAssertions.Equal(NtStatus.Success, context.SetFile(open, FileInformationClass.ModeInformation, BitConverter.GetBytes(0x24U)), "FILE_SEQUENTIAL_ONLY can be set when the synchronous flags match.");
                        TestAssertions.Equal(0x24U, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.ModeInformation), 0), "Mode reports the change.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.SetFile(open, FileInformationClass.ModeInformation, BitConverter.GetBytes(0x10U)), "Changing the synchronous I/O flags is STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.15.10).");
                        context.Close(open);
                        return Task.CompletedTask;
                    })
            };
        }

        private static OpenCifsServerOperationResult<Smb2ReadResponse> Read(SeamTestContext context, Smb2CreateResponse open, ulong offset, uint length, uint minimumCount)
        {
            return context.Host.HandleRead(context.SessionId, context.TreeId, new Smb2ReadRequest
            {
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                Offset = offset,
                Length = length,
                MinimumCount = minimumCount
            });
        }
    }
}
