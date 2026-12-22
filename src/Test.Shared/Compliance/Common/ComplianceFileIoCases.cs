namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// CLOSE, FLUSH, READ and WRITE ([MS-SMB2] 2.2.15 to 2.2.22, 3.3.5.10 to 3.3.5.13).
    /// </summary>
    internal static class ComplianceFileIoCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Close.ResponseFields", "CLOSE with and without SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB: every response field ([MS-SMB2] 2.2.16, 3.3.5.10)",
                    ComplianceCase.Ids("CMD.CLOSE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("close.txt", token, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        await tree.WriteAsync(open, 0, new byte[100], token).ConfigureAwait(false);
                        ComplianceMessage withAttributes = await tree.CloseAsync(open, token, flags: 0x0001).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, withAttributes, "CLOSE with POSTQUERY_ATTRIB");
                        ComplianceAssert.StructureSize(60, withAttributes, "CLOSE response");
                        TestAssertions.Equal((ushort)0x0001, ComplianceReader.U16(withAttributes.Body, 2, "Flags"), "Flags echoes SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB when the attributes are returned.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(withAttributes.Body, 4, "Reserved"), "Reserved is 0.");
                        TestAssertions.True(ComplianceReader.U64(withAttributes.Body, 8, "CreationTime") != 0, "CreationTime is returned.");
                        TestAssertions.Equal(100UL, ComplianceReader.U64(withAttributes.Body, 48, "EndOfFile"), "EndOfFile is the size after the write.");
                        TestAssertions.True(ComplianceReader.U64(withAttributes.Body, 40, "AllocationSize") >= 100, "AllocationSize covers EndOfFile.");
                        TestAssertions.True(ComplianceReader.U32(withAttributes.Body, 56, "FileAttributes") != 0, "FileAttributes is returned.");

                        ComplianceCreateResponse again = await tree.OpenAsync("close.txt", token).ConfigureAwait(false);
                        ComplianceMessage plain = await tree.CloseAsync(again, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, plain, "CLOSE without flags");
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(plain.Body, 2, "Flags"), "Flags is 0 when the attributes were not requested.");

                        for (int offset = 8; offset < 60; offset += 4)
                        {
                            TestAssertions.Equal(0U, ComplianceReader.U32(plain.Body, offset, "attribute field"), "Without POSTQUERY_ATTRIB the time, size and attribute fields are 0 ([MS-SMB2] 3.3.5.10).");
                        }
                    }),
                ComplianceCase.Create(dialect, "Close.FileClosed", "CLOSE of an unknown or already closed FileId fails with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.10)",
                    ComplianceCase.Ids("STATUS.CLOSE.FILE_CLOSED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("closed-twice.txt", token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "First CLOSE");
                        ComplianceAssert.Error(NtStatus.FileClosed, await tree.CloseAsync(open, token).ConfigureAwait(false), dialect, "Second CLOSE of the same FileId");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Close, ComplianceRequests.Close(0x1234, 0x5678), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Close.PersistentMismatch", "CLOSE whose FileId.Persistent does not match the open fails with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.10)",
                    ComplianceCase.Ids("STATUS.FILE_ID.PERSISTENT_MISMATCH"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("persistent.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId ^ 0x00FF00FF00FF00FFUL, open.VolatileFileId), NtStatus.FileClosed, "Open.DurableFileId differs from FileId.Persistent", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Close.StructureSize", "CLOSE with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.CLOSE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("close-ss.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId, structureSize: 25), NtStatus.InvalidParameter, "StructureSize 25", token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "The open survived the malformed CLOSE");
                    }),
                ComplianceCase.Create(dialect, "Flush.ResponseAndErrors", "FLUSH: StructureSize 4 on success, STATUS_FILE_CLOSED for an unknown FileId, STATUS_ACCESS_DENIED without write access ([MS-SMB2] 2.2.18, 3.3.5.11)",
                    ComplianceCase.Ids("CMD.FLUSH", "STATUS.FLUSH.FILE_CLOSED", "STATUS.FLUSH.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("flush.txt", token).ConfigureAwait(false);
                        ComplianceMessage flushed = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Flush, ComplianceRequests.Flush(open.PersistentFileId, open.VolatileFileId), 4, "FLUSH", token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(flushed.Body, 2, "Reserved"), "Reserved is 0.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Flush, ComplianceRequests.Flush(open.PersistentFileId, open.VolatileFileId), NtStatus.FileClosed, "FLUSH of a closed FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse readOnly = await tree.OpenAsync("flush.txt", token, desiredAccess: ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Flush, ComplianceRequests.Flush(readOnly.PersistentFileId, readOnly.VolatileFileId), NtStatus.AccessDenied, "FLUSH of an open without FILE_WRITE_DATA or FILE_APPEND_DATA", token).ConfigureAwait(false);
                        await tree.CloseAsync(readOnly, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Read.ResponseFields", "READ: every response field ([MS-SMB2] 2.2.20, 3.3.5.12)",
                    ComplianceCase.Ids("CMD.READ"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] content = new byte[300];

                        for (int index = 0; index < content.Length; index++)
                        {
                            content[index] = (byte)(index * 7);
                        }

                        await tree.SeedFileAsync("read.txt", content, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("read.txt", token, desiredAccess: ComplianceRequests.GenericRead).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 100, 1000), 17, "READ", token).ConfigureAwait(false);
                        byte dataOffset = response.Body[2];
                        uint dataLength = ComplianceReader.U32(response.Body, 4, "DataLength");
                        TestAssertions.Equal((byte)0x50, dataOffset, "DataOffset is 0x50, the data follows the fixed part ([MS-SMB2] 3.3.5.12).");
                        TestAssertions.Equal(200U, dataLength, "DataLength is the bytes returned, fewer than Length at end of file.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 8, "DataRemaining"), "DataRemaining is 0 for SMB2_CHANNEL_NONE.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 12, "Reserved2/Flags"), "Reserved2 is 0.");
                        TestAssertions.True(response.Body.AsSpan(16, 200).SequenceEqual(content.AsSpan(100, 200)), "The data is the file content from Offset.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Read.Errors", "READ fails with STATUS_END_OF_FILE at end of file and below MinimumCount, STATUS_ACCESS_DENIED without FILE_READ_DATA, STATUS_FILE_CLOSED for an unknown FileId ([MS-SMB2] 3.3.5.12)",
                    ComplianceCase.Ids("STATUS.READ.END_OF_FILE", "STATUS.READ.ACCESS_DENIED", "STATUS.READ.FILE_CLOSED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("read-errors.txt", new byte[10], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("read-errors.txt", token, desiredAccess: ComplianceRequests.GenericRead).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 10, 10), NtStatus.EndOfFile, "READ at end of file", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 100, minimumCount: 50), NtStatus.EndOfFile, "Fewer bytes than MinimumCount", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 10), NtStatus.FileClosed, "READ of a closed FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse writeOnly = await tree.OpenAsync("read-errors.txt", token, desiredAccess: ComplianceRequests.FileWriteData).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(writeOnly.PersistentFileId, writeOnly.VolatileFileId, 0, 10), NtStatus.AccessDenied, "READ without FILE_READ_DATA", token).ConfigureAwait(false);
                        await tree.CloseAsync(writeOnly, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Read.LengthAboveMaxReadSize", "READ with Length above MaxReadSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.12)",
                    ComplianceCase.Ids("STATUS.READ.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("big-read.txt", token).ConfigureAwait(false);
                        uint length = tree.Connection.MaxReadSize + 1;
                        ComplianceRequest request = tree.Request(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, length));
                        request.CreditCharge = dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)((length + 65535) / 65536);
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.InvalidParameter, dialect, "Length = MaxReadSize + 1", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Read.StructureSize", "READ with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.READ"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("read-ss.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 10, structureSize: 48), NtStatus.InvalidParameter, "StructureSize 48", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Write.ResponseFields", "WRITE: every response field, and the data lands at Offset ([MS-SMB2] 2.2.22, 3.3.5.13)",
                    ComplianceCase.Ids("CMD.WRITE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("write.txt", token, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] data = new byte[] { 0x10, 0x20, 0x30, 0x40, 0x50 };
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 7, data), 17, "WRITE", token).ConfigureAwait(false);
                        TestAssertions.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(response.Body.AsSpan(2, 2)), "Reserved is 0.");
                        TestAssertions.Equal(5U, ComplianceReader.U32(response.Body, 4, "Count"), "Count is the bytes written.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 8, "Remaining"), "Remaining is 0.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 12, "WriteChannelInfoOffset"), "WriteChannelInfoOffset is 0.");
                        ComplianceMessage read = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 64), 17, "READ back", token).ConfigureAwait(false);
                        TestAssertions.Equal(12U, ComplianceReader.U32(read.Body, 4, "DataLength"), "The write at offset 7 extends the file to 12 bytes.");
                        TestAssertions.True(read.Body.AsSpan(16 + 7, 5).SequenceEqual(data), "The data lands at Offset.");
                        TestAssertions.True(read.Body.AsSpan(16, 7).SequenceEqual(new byte[7]), "The gap before Offset reads as zeros.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Write.Errors", "WRITE fails with STATUS_ACCESS_DENIED without write access, STATUS_FILE_CLOSED for an unknown FileId, and STATUS_INVALID_PARAMETER for a DataOffset above 0x100 or data short of DataOffset + Length ([MS-SMB2] 3.3.5.13)",
                    ComplianceCase.Ids("STATUS.WRITE.ACCESS_DENIED", "STATUS.WRITE.FILE_CLOSED", "STATUS.WRITE.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("write-errors.txt", new byte[4], token).ConfigureAwait(false);
                        ComplianceCreateResponse readOnly = await tree.OpenAsync("write-errors.txt", token, desiredAccess: ComplianceRequests.GenericRead).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(readOnly.PersistentFileId, readOnly.VolatileFileId, 0, new byte[2]), NtStatus.AccessDenied, "WRITE without FILE_WRITE_DATA", token).ConfigureAwait(false);
                        await tree.CloseAsync(readOnly, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(readOnly.PersistentFileId, readOnly.VolatileFileId, 0, new byte[2]), NtStatus.FileClosed, "WRITE to a closed FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("write-errors.txt", token).ConfigureAwait(false);
                        byte[] farOffset = ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[2]);
                        BinaryPrimitives.WriteUInt16LittleEndian(farOffset.AsSpan(2, 2), 0x0108);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, farOffset, NtStatus.InvalidParameter, "DataOffset 0x108", token).ConfigureAwait(false);
                        byte[] shortData = ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[2]);
                        BinaryPrimitives.WriteUInt32LittleEndian(shortData.AsSpan(4, 4), 64);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, shortData, NtStatus.InvalidParameter, "Length 64 with 2 bytes of data", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Write.LengthAboveMaxWriteSize", "WRITE with Length above MaxWriteSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.13)",
                    ComplianceCase.Ids("STATUS.WRITE.MAX_WRITE_SIZE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("big-write.txt", token).ConfigureAwait(false);
                        int length = checked((int)tree.Connection.MaxWriteSize + 1);
                        ComplianceRequest request = tree.Request(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[length]));
                        request.CreditCharge = dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)((length + 65535) / 65536);
                        ComplianceMessage response = await tree.Connection.ExchangeAsync(request, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "Length = MaxWriteSize + 1");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Write.StructureSize", "WRITE with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.WRITE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("write-ss.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[2], structureSize: 48), NtStatus.InvalidParameter, "StructureSize 48", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    })
            };

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "ReadWrite.RdmaChannelOverTcp", "READ and WRITE naming an RDMA channel on a TCP connection fail with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.12, 3.3.5.13)",
                    ComplianceCase.Ids("FEAT.RDMA_CHANNEL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("rdma.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 10, channel: 1), NtStatus.InvalidParameter, "READ Channel SMB2_CHANNEL_RDMA_V1 over TCP", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 10, channel: 7), NtStatus.InvalidParameter, "READ with an undefined Channel", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[2], channel: 1), NtStatus.InvalidParameter, "WRITE Channel SMB2_CHANNEL_RDMA_V1 over TCP", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
            }

            return cases;
        }
    }
}
