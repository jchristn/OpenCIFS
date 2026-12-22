namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// CLOSE, FLUSH, READ, WRITE and LOCK ([MS-SMB2] 2.2.15 to 2.2.22, 2.2.26, 2.2.26.1, 2.2.27).
    /// </summary>
    internal static class ComplianceEncodingFileIo
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.CLOSE_REQUEST", "CloseRequest", "SMB2 CLOSE request (StructureSize 24, SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB, FileId)", "[MS-SMB2] 2.2.15", ComplianceCatalog.AllDialects, dialect => CloseRequest()));
            items.Add(new ComplianceEncodingItem("ENC.CLOSE_RESPONSE", "CloseResponse", "SMB2 CLOSE response (StructureSize 60, attributes after POSTQUERY_ATTRIB)", "[MS-SMB2] 2.2.16", ComplianceCatalog.AllDialects, dialect => CloseResponse()));
            items.Add(new ComplianceEncodingItem("ENC.FLUSH", "Flush", "SMB2 FLUSH request (StructureSize 24, FileId) and response (StructureSize 4)", "[MS-SMB2] 2.2.17, 2.2.18", ComplianceCatalog.AllDialects, dialect => Flush()));
            items.Add(new ComplianceEncodingItem("ENC.READ_REQUEST", "ReadRequest", "SMB2 READ request (StructureSize 49, Padding, Flags from 3.0.2, one-byte minimum Buffer)", "[MS-SMB2] 2.2.19", ComplianceCatalog.AllDialects, ReadRequest));
            items.Add(new ComplianceEncodingItem("ENC.READ_RESPONSE", "ReadResponse", "SMB2 READ response (StructureSize 17, DataOffset 0x50 from the header)", "[MS-SMB2] 2.2.20", ComplianceCatalog.AllDialects, dialect => ReadResponse()));
            items.Add(new ComplianceEncodingItem("ENC.WRITE_REQUEST", "WriteRequest", "SMB2 WRITE request (StructureSize 49, DataOffset 0x70, Flags, one-byte minimum Buffer)", "[MS-SMB2] 2.2.21", ComplianceCatalog.AllDialects, WriteRequest));
            items.Add(new ComplianceEncodingItem("ENC.WRITE_RESPONSE", "WriteResponse", "SMB2 WRITE response (StructureSize 17, Count, reserved Remaining and channel info)", "[MS-SMB2] 2.2.22", ComplianceCatalog.AllDialects, dialect => WriteResponse()));
            items.Add(new ComplianceEncodingItem("ENC.LOCK_REQUEST", "LockRequest", "SMB2 LOCK request with SMB2_LOCK_ELEMENT array (StructureSize 48, LockSequenceNumber/Index from 2.1, 24-byte elements)", "[MS-SMB2] 2.2.26, 2.2.26.1", ComplianceCatalog.AllDialects, LockRequest));
        }

        private static void CloseRequest()
        {
            const string What = "CLOSE request";
            byte[] expected = new ComplianceWriter().U16(24).U16(0x0001).U32(0).U64(0xAAUL).U64(0xBBUL).ToArray();
            Smb2CloseRequest request = new Smb2CloseRequest { Flags = (Smb2CloseFlags)0x0001, PersistentFileId = 0xAA, VolatileFileId = 0xBB };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2CloseRequest parsed = Smb2CloseRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2CloseFlags)0x0001, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Field(0xAAUL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(0xBBUL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void CloseResponse()
        {
            const string What = "CLOSE response";
            byte[] expected = new ComplianceWriter().U16(60).U16(0x0001).U32(0).U64(1).U64(2).U64(3).U64(4).U64(8192).U64(100).U32(0x00000020U).ToArray();
            Smb2CloseResponse response = new Smb2CloseResponse
            {
                Flags = (Smb2CloseFlags)0x0001,
                CreationTime = 1,
                LastAccessTime = 2,
                LastWriteTime = 3,
                ChangeTime = 4,
                AllocationSize = 8192,
                EndOfFile = 100,
                FileAttributes = (FileAttributes)0x20U
            };
            ComplianceEncodingAssert.Field(60, expected.Length, What, "the body is 60 bytes");
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2CloseResponse parsed = Smb2CloseResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2CloseFlags)0x0001, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Field(1UL, parsed.CreationTime, What, "CreationTime");
            ComplianceEncodingAssert.Field(4UL, parsed.ChangeTime, What, "ChangeTime");
            ComplianceEncodingAssert.Field(8192UL, parsed.AllocationSize, What, "AllocationSize");
            ComplianceEncodingAssert.Field(100UL, parsed.EndOfFile, What, "EndofFile");
            ComplianceEncodingAssert.Field((FileAttributes)0x20U, parsed.FileAttributes, What, "FileAttributes");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void Flush()
        {
            const string What = "FLUSH request";
            byte[] expected = new ComplianceWriter().U16(24).U16(0).U32(0).U64(7).U64(9).ToArray();
            Smb2FlushRequest request = new Smb2FlushRequest { PersistentFileId = 7, VolatileFileId = 9 };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2FlushRequest parsed = Smb2FlushRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(7UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(9UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Bytes(new ComplianceWriter().U16(4).U16(0).ToArray(), new Smb2FlushResponse().ToByteArray(), "FLUSH response encoding");
        }

        private static void ReadRequest(SmbDialect dialect)
        {
            const string What = "READ request";
            byte flags = dialect >= SmbDialect.Smb302 ? (byte)0x01 : (byte)0x00;
            byte[] expected = new ComplianceWriter()
                .U16(49).U8(0x50).U8(flags).U32(65536).U64(0x100000UL).U64(0x11).U64(0x22).U32(1).U32(0).U32(4096).U16(0).U16(0).U8(0)
                .ToArray();
            Smb2ReadRequest request = new Smb2ReadRequest
            {
                Flags = flags,
                Length = 65536,
                Offset = 0x100000UL,
                PersistentFileId = 0x11,
                VolatileFileId = 0x22,
                MinimumCount = 1,
                Channel = 0,
                RemainingBytes = 4096
            };
            ComplianceEncodingAssert.Field(49, expected.Length, What, "the body is 49 bytes (48 fixed plus the one-byte Buffer)");
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2ReadRequest parsed = Smb2ReadRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(flags, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Field(65536U, parsed.Length, What, "Length");
            ComplianceEncodingAssert.Field(0x100000UL, parsed.Offset, What, "Offset");
            ComplianceEncodingAssert.Field(0x11UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(1U, parsed.MinimumCount, What, "MinimumCount");
            ComplianceEncodingAssert.Field(4096U, parsed.RemainingBytes, What, "RemainingBytes");
            ComplianceEncodingAssert.Field(0, parsed.ReadChannelInfo.Length, What, "ReadChannelInfoLength 0");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Field(0, Smb2ReadRequest.ReadFrom(expected.AsMemory(0, 48)).ReadChannelInfo.Length, What, "a body without the pad byte is still read");
        }

        private static void ReadResponse()
        {
            const string What = "READ response";
            byte[] data = new byte[] { 0x68, 0x65, 0x6C, 0x6C, 0x6F };
            byte[] expected = new ComplianceWriter().U16(17).U8(0x50).U8(0).U32(5).U32(0).U32(0).Bytes(data).ToArray();
            Smb2ReadResponse response = new Smb2ReadResponse { DataBuffer = data };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2ReadResponse parsed = Smb2ReadResponse.ReadFrom(expected);
            ComplianceEncodingAssert.FieldBytes(data, parsed.DataBuffer, What, "Buffer");
            ComplianceEncodingAssert.Field(0U, parsed.DataRemaining, What, "DataRemaining");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            byte[] badOffset = (byte[])expected.Clone();
            badOffset[2] = 0x48;
            ComplianceEncodingAssert.Rejects(() => Smb2ReadResponse.ReadFrom(badOffset), What, "a DataOffset inside the fixed part");
            ComplianceEncodingAssert.Field(0, Smb2ReadResponse.ReadFrom(new ComplianceWriter().U16(17).U8(0x50).U8(0).U32(0).U32(0).U32(0).U8(0).ToArray()).DataBuffer.Length, What, "an empty response with the one-byte Buffer StructureSize 17 counts");
        }

        private static void WriteRequest(SmbDialect dialect)
        {
            const string What = "WRITE request";
            byte[] data = ComplianceEncodingAssert.Sequence(7, 0x30);
            uint flags = dialect >= SmbDialect.Smb21 ? 0x00000001U : 0U;
            byte[] expected = new ComplianceWriter()
                .U16(49).U16(0x70).U32(7).U64(512).U64(0x33).U64(0x44).U32(0).U32(0).U16(0).U16(0).U32(flags).Bytes(data)
                .ToArray();
            Smb2WriteRequest request = new Smb2WriteRequest { Offset = 512, PersistentFileId = 0x33, VolatileFileId = 0x44, Flags = (Smb2WriteFlags)flags, DataBuffer = data };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2WriteRequest parsed = Smb2WriteRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(512UL, parsed.Offset, What, "Offset");
            ComplianceEncodingAssert.Field(0x33UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(0x44UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.Field((Smb2WriteFlags)flags, parsed.Flags, What, "Flags (SMB2_WRITEFLAG_WRITE_THROUGH from 2.1)");
            ComplianceEncodingAssert.FieldBytes(data, parsed.DataBuffer, What, "Buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            byte[] empty = new ComplianceWriter().U16(49).U16(0x70).U32(0).U64(0).U64(1).U64(2).U32(0).U32(0).U16(0).U16(0).U32(0).U8(0).ToArray();
            ComplianceEncodingAssert.Bytes(empty, new Smb2WriteRequest { PersistentFileId = 1, VolatileFileId = 2 }.ToByteArray(), What + " with zero length carries the one-byte minimum Buffer");
            ComplianceEncodingAssert.Field(0, Smb2WriteRequest.ReadFrom(empty).DataBuffer.Length, What, "Length 0");
        }

        private static void WriteResponse()
        {
            const string What = "WRITE response";
            byte[] expected = new ComplianceWriter().U16(17).U16(0).U32(4096).U32(0).U16(0).U16(0).ToArray();
            ComplianceEncodingAssert.Bytes(expected, new Smb2WriteResponse { Count = 4096 }.ToByteArray(), What + " encoding");
            Smb2WriteResponse parsed = Smb2WriteResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field(4096U, parsed.Count, What, "Count");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void LockRequest(SmbDialect dialect)
        {
            const string What = "LOCK request";
            uint sequence = dialect == SmbDialect.Smb2002 ? 0U : (5U << 4) | 3U;
            byte[] first = new ComplianceWriter().U64(0).U64(100).U32(0x00000012U).U32(0).ToArray();
            byte[] second = new ComplianceWriter().U64(200).U64(50).U32(0x00000004U).U32(0).ToArray();
            byte[] expected = new ComplianceWriter().U16(48).U16(2).U32(sequence).U64(0x55).U64(0x66).Bytes(first).Bytes(second).ToArray();
            ComplianceEncodingAssert.Field(24 + 48, expected.Length, What, "two 24-byte elements after the 24-byte fixed part");
            Smb2LockRequest request = new Smb2LockRequest
            {
                LockSequence = sequence,
                PersistentFileId = 0x55,
                VolatileFileId = 0x66,
                Locks = new Smb2LockElement[]
                {
                    new Smb2LockElement { Offset = 0, Length = 100, Flags = (Smb2LockFlags)0x12U },
                    new Smb2LockElement { Offset = 200, Length = 50, Flags = (Smb2LockFlags)0x04U }
                }
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2LockRequest parsed = Smb2LockRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(sequence, parsed.LockSequence, What, "LockSequenceNumber/LockSequenceIndex");
            ComplianceEncodingAssert.Field(0x55UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(2, parsed.Locks.Length, What, "LockCount");
            ComplianceEncodingAssert.Field(100UL, parsed.Locks[0].Length, What, "Locks[0].Length");
            ComplianceEncodingAssert.Field((Smb2LockFlags)0x12U, parsed.Locks[0].Flags, What, "Locks[0].Flags (EXCLUSIVE|FAIL_IMMEDIATELY)");
            ComplianceEncodingAssert.Field(200UL, parsed.Locks[1].Offset, What, "Locks[1].Offset");
            ComplianceEncodingAssert.Field((Smb2LockFlags)0x04U, parsed.Locks[1].Flags, What, "Locks[1].Flags (UNLOCK)");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Bytes(first, request.Locks[0].ToByteArray(), "SMB2_LOCK_ELEMENT encoding");
            ComplianceEncodingAssert.Field(100UL, Smb2LockElement.ReadFrom(first).Length, "SMB2_LOCK_ELEMENT", "Length");
            ComplianceEncodingAssert.Bytes(new ComplianceWriter().U16(4).U16(0).ToArray(), new Smb2LockResponse().ToByteArray(), "LOCK response encoding");
        }
    }
}
