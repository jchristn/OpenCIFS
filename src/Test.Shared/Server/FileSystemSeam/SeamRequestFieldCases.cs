namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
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
                    caseId: "CreateAppliesTheAllocationSizeContext",
                    displayName: "SMB2_CREATE_ALLOCATION_SIZE sets the allocation of a new file ([MS-SMB2] 2.2.13.2.6)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamAllocationContext_");
                        OpenCifsServerOperationResult<Smb2CreateResponse> created = CreateWithAllocation(context, "a.txt", Smb2CreateDisposition.Create, BitConverter.GetBytes(0x00100000L));
                        TestAssertions.Equal(NtStatus.Success, created.Status, "The create succeeds.");
                        TestAssertions.Equal(0x00100000UL, created.Response.AllocationSize, "The response reports the requested allocation.");
                        TestAssertions.Equal(0UL, created.Response.EndOfFile, "The end of file is unchanged.");
                        context.Close(created.Response);

                        OpenCifsServerOperationResult<Smb2CreateResponse> opened = CreateWithAllocation(context, "a.txt", Smb2CreateDisposition.Open, BitConverter.GetBytes(0x00200000L));
                        TestAssertions.Equal(NtStatus.Success, opened.Status, "Opening an existing file succeeds.");
                        TestAssertions.Equal(0x00100000UL, opened.Response.AllocationSize, "The context does not apply when the file is only opened.");
                        context.Close(opened.Response);

                        TestAssertions.Equal(NtStatus.InvalidParameter, CreateWithAllocation(context, "b.txt", Smb2CreateDisposition.Create, new byte[4]).Status, "A context that is not 8 bytes is STATUS_INVALID_PARAMETER.");
                        TestAssertions.False(context.Exists("b.txt"), "The rejected create leaves nothing behind.");
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateAnswersMaximalAccessDiskIdAndTimewarpContexts",
                    displayName: "CREATE answers MxAc with FILE_ALL_ACCESS less read-only rights, QFid with the file ID, and TWrp with STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamMaximalAccess_");
                        OpenCifsServerOperationResult<Smb2CreateResponse> created = CreateWithContext(context, "a.txt", Smb2CreateDisposition.Create, "MxAc", Array.Empty<byte>());
                        TestAssertions.Equal(NtStatus.Success, created.Status, "The create succeeds.");
                        TestAssertions.Equal(0x001F01FFU, ReadMaximalAccess(created.Response), "Every right is granted without security descriptors.");
                        TestAssertions.Equal(NtStatus.Success, context.SetFile(created.Response, FileInformationClass.BasicInformation, new FileBasicInformation { FileAttributes = OpenCIFS.Protocol.FileAttributes.ReadOnly }.ToByteArray()), "The file becomes read-only.");
                        context.Close(created.Response);

                        OpenCifsServerOperationResult<Smb2CreateResponse> opened = CreateWithContext(context, "a.txt", Smb2CreateDisposition.Open, "MxAc", Array.Empty<byte>(), SeamTestContext.GenericRead);
                        TestAssertions.Equal(NtStatus.Success, opened.Status, "The read-only file opens for reading.");
                        TestAssertions.Equal(0x001F01B9U, ReadMaximalAccess(opened.Response), "FILE_WRITE_DATA, FILE_APPEND_DATA and FILE_DELETE_CHILD are removed ([MS-FSA] 2.1.5.1.2.1).");
                        context.Close(opened.Response);

                        OpenCifsServerOperationResult<Smb2CreateResponse> withDiskId = CreateWithContext(context, "a.txt", Smb2CreateDisposition.Open, "QFid", Array.Empty<byte>(), SeamTestContext.GenericRead);
                        TestAssertions.Equal(NtStatus.Success, withDiskId.Status, "SMB2_CREATE_QUERY_ON_DISK_ID succeeds.");
                        byte[] diskId = FindResponseContext(withDiskId.Response, "QFid");
                        TestAssertions.Equal(32, diskId.Length, "The response is DiskFileId and VolumeId ([MS-SMB2] 2.2.14.2.9).");
                        TestAssertions.Equal(context.GetFileId(withDiskId.Response), BitConverter.ToUInt64(diskId, 0), "DiskFileId carries the stable file ID.");
                        context.Close(withDiskId.Response);

                        TestAssertions.Equal(NtStatus.ObjectNameNotFound, CreateWithContext(context, "a.txt", Smb2CreateDisposition.Open, "TWrp", BitConverter.GetBytes(10000L), SeamTestContext.GenericRead).Status, "Without snapshots a timewarp token is STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.4).");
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
                        TestAssertions.Equal(0x0013019FU, BitConverter.ToUInt32(context.QueryFileBuffer(open, FileInformationClass.AccessInformation), 0), "AccessFlags reports Open.GrantedAccess: GENERIC_READ | GENERIC_WRITE | DELETE mapped ([MS-SMB2] 3.3.5.9, 2.2.13.1.1).");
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
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "StreamCompressionAndOptionalVolumeClasses",
                    displayName: "FileStream and FileCompression information; FileNormalizedName needs SMB 3.1.1; FileFsControl and FileFsObjectId are optional ([MS-FSA] 2.1.5.12, 2.1.5.13)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamStreamClasses_");
                        context.WriteFile("a.txt", "0123456789");
                        Smb2CreateResponse open = context.Open("a.txt", Smb2CreateDisposition.Open);
                        byte[] streams = context.QueryFileBuffer(open, FileInformationClass.StreamInformation);
                        TestAssertions.Equal(38, streams.Length, "One FILE_STREAM_INFORMATION entry for \"::$DATA\".");
                        TestAssertions.Equal(0U, BitConverter.ToUInt32(streams, 0), "It is the last entry.");
                        TestAssertions.Equal(14U, BitConverter.ToUInt32(streams, 4), "StreamNameLength.");
                        TestAssertions.Equal(10UL, BitConverter.ToUInt64(streams, 8), "StreamSize is the end of file.");
                        TestAssertions.Equal("::$DATA", Encoding.Unicode.GetString(streams, 24, 14), "The unnamed data stream.");
                        TestAssertions.Equal(NtStatus.InfoLengthMismatch, context.QueryFile(open, FileInformationClass.StreamInformation, 31).Status, "Below 32 bytes is STATUS_INFO_LENGTH_MISMATCH.");
                        TestAssertions.Equal(NtStatus.BufferOverflow, context.QueryFile(open, FileInformationClass.StreamInformation, 32).Status, "A partial entry is STATUS_BUFFER_OVERFLOW.");

                        byte[] compression = context.QueryFileBuffer(open, FileInformationClass.CompressionInformation);
                        TestAssertions.Equal(16, compression.Length, "FILE_COMPRESSION_INFORMATION is 16 bytes.");
                        TestAssertions.Equal(10UL, BitConverter.ToUInt64(compression, 0), "CompressedFileSize is the file size.");
                        TestAssertions.Equal((ushort)0, BitConverter.ToUInt16(compression, 8), "COMPRESSION_FORMAT_NONE.");
                        TestAssertions.Equal(NtStatus.Success, context.QueryFile(open, FileInformationClass.NormalizedNameInformation).Status, "FileNormalizedNameInformation is STATUS_NOT_SUPPORTED only on 2.0.2, 2.1 and 3.0.2 ([MS-SMB2] 3.3.5.20.1).");

                        TestAssertions.Equal(NtStatus.InfoLengthMismatch, QueryVolume(context, open, 0x06, 47), "FileFsControlInformation below 48 bytes is STATUS_INFO_LENGTH_MISMATCH.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, QueryVolume(context, open, 0x06, 48), "Without quotas FileFsControlInformation is STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.13.6).");
                        TestAssertions.Equal(NtStatus.InvalidParameter, QueryVolume(context, open, 0x08, 64), "Without object IDs FileFsObjectIdInformation is STATUS_INVALID_PARAMETER.");
                        context.Close(open);

                        Smb2CreateResponse root = context.OpenDirectory(string.Empty);
                        TestAssertions.Equal(0, context.QueryFileBuffer(root, FileInformationClass.StreamInformation).Length, "A directory has no stream entries.");
                        context.Close(root);
                        return Task.CompletedTask;
                    })
            };
        }

        private static OpenCifsServerOperationResult<Smb2CreateResponse> CreateWithAllocation(SeamTestContext context, string path, Smb2CreateDisposition disposition, byte[] data)
        {
            return CreateWithContext(context, path, disposition, "AlSi", data);
        }

        private static OpenCifsServerOperationResult<Smb2CreateResponse> CreateWithContext(SeamTestContext context, string path, Smb2CreateDisposition disposition, string contextName, byte[] data, uint desiredAccess = 0xC0010000U)
        {
            return context.Host.HandleCreate(context.SessionId, context.TreeId, new Smb2CreateRequest
            {
                RequestedOplockLevel = Smb2OplockLevel.None,
                ImpersonationLevel = Smb2ImpersonationLevel.Impersonation,
                DesiredAccess = desiredAccess,
                FileAttributes = ProtocolFileAttributes.Normal,
                ShareAccess = SeamTestContext.ShareAll,
                CreateDisposition = disposition,
                CreateOptions = Smb2CreateOptions.NonDirectoryFile,
                Name = path,
                CreateContexts = Smb2CreateContextCodec.Encode(new List<Smb2CreateContext>
                {
                    new Smb2CreateContext { Name = Encoding.ASCII.GetBytes(contextName), Data = data }
                })
            });
        }

        private static uint ReadMaximalAccess(Smb2CreateResponse response)
        {
            byte[] data = FindResponseContext(response, "MxAc");
            TestAssertions.Equal(0U, BitConverter.ToUInt32(data, 0), "QueryStatus is STATUS_SUCCESS.");
            return BitConverter.ToUInt32(data, 4);
        }

        private static byte[] FindResponseContext(Smb2CreateResponse response, string name)
        {
            Smb2CreateContext[] contexts = Smb2CreateContextCodec.Decode(response.CreateContexts);

            for (int index = 0; index < contexts.Length; index++)
            {
                if (Encoding.ASCII.GetString(contexts[index].Name) == name)
                {
                    return contexts[index].Data;
                }
            }

            throw new InvalidOperationException("The response has no '" + name + "' create context.");
        }

        private static NtStatus QueryVolume(SeamTestContext context, Smb2CreateResponse open, byte informationClass, uint outputBufferLength)
        {
            return context.Host.HandleQueryInfo(context.SessionId, context.TreeId, new Smb2QueryInfoRequest
            {
                InfoType = Smb2InfoType.FileSystem,
                FileInfoClass = (FileInformationClass)informationClass,
                OutputBufferLength = outputBufferLength,
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                InputBuffer = Array.Empty<byte>()
            }).Status;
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
