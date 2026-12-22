namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// CREATE request and response ([MS-SMB2] 2.2.13, 2.2.14) and the create-context chain (2.2.13.2).
    /// </summary>
    internal static class ComplianceEncodingCreate
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.CREATE_REQUEST", "CreateRequest", "SMB2 CREATE request (StructureSize 57, NameOffset 0x78, CreateContextsOffset 8-byte aligned from the header, one-byte minimum Buffer)", "[MS-SMB2] 2.2.13", ComplianceCatalog.AllDialects, dialect => CreateRequest()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_RESPONSE", "CreateResponse", "SMB2 CREATE response (StructureSize 89, timestamps, FileId, CreateContextsOffset 0x98)", "[MS-SMB2] 2.2.14", ComplianceCatalog.AllDialects, dialect => CreateResponse()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT", "CreateContextChain", "SMB2_CREATE_CONTEXT chain (Next, NameOffset, NameLength, DataOffset 8-byte aligned, DataLength; every later context 8-byte aligned)", "[MS-SMB2] 2.2.13.2", ComplianceCatalog.AllDialects, dialect => ContextChain()));
        }

        internal static byte[] Context(string name, byte[] data, bool last)
        {
            byte[] nameBytes = Encoding.ASCII.GetBytes(name);
            int dataOffset = data.Length == 0 ? 0 : Align8(16 + nameBytes.Length);
            int length = data.Length == 0 ? Align8(16 + nameBytes.Length) : Align8(dataOffset + data.Length);
            ComplianceWriter writer = new ComplianceWriter()
                .U32(last ? 0U : (uint)length)
                .U16(16)
                .U16((ushort)nameBytes.Length)
                .U16(0)
                .U16((ushort)dataOffset)
                .U32((uint)data.Length)
                .Bytes(nameBytes);

            if (data.Length != 0)
            {
                writer.Align(8).Bytes(data);
            }

            writer.Align(8);
            return writer.ToArray();
        }

        private static int Align8(int value)
        {
            return (value + 7) & ~7;
        }

        private static void CreateRequest()
        {
            const string What = "CREATE request";
            byte[] name = Encoding.Unicode.GetBytes("a.txt");
            byte[] contexts = ComplianceSteps.Concat(Context("MxAc", Array.Empty<byte>(), false), Context("QFid", Array.Empty<byte>(), true));

            // Name ends at body 56 + 10 = 66 (wire 130); the contexts start at the next 8-byte boundary, wire 136.
            byte[] expected = new ComplianceWriter()
                .U16(57)
                .U8(0)
                .U8(0x09)
                .U32(0x00000002U)
                .U64(0)
                .U64(0)
                .U32(0x0012019FU)
                .U32(0x00000080U)
                .U32(0x00000007U)
                .U32(0x00000003U)
                .U32(0x00000040U)
                .U16(0x78)
                .U16((ushort)name.Length)
                .U32(136)
                .U32((uint)contexts.Length)
                .Bytes(name)
                .Zeros(6)
                .Bytes(contexts)
                .ToArray();
            Smb2CreateRequest request = new Smb2CreateRequest
            {
                RequestedOplockLevel = (Smb2OplockLevel)0x09,
                ImpersonationLevel = (Smb2ImpersonationLevel)0x00000002U,
                DesiredAccess = 0x0012019FU,
                FileAttributes = (FileAttributes)0x00000080U,
                ShareAccess = 0x00000007U,
                CreateDisposition = (Smb2CreateDisposition)0x00000003U,
                CreateOptions = (Smb2CreateOptions)0x00000040U,
                Name = "a.txt",
                CreateContexts = contexts
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2CreateRequest parsed = Smb2CreateRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2OplockLevel)0x09, parsed.RequestedOplockLevel, What, "RequestedOplockLevel (SMB2_OPLOCK_LEVEL_BATCH)");
            ComplianceEncodingAssert.Field((Smb2ImpersonationLevel)2U, parsed.ImpersonationLevel, What, "ImpersonationLevel");
            ComplianceEncodingAssert.Field(0x0012019FU, parsed.DesiredAccess, What, "DesiredAccess");
            ComplianceEncodingAssert.Field((FileAttributes)0x80U, parsed.FileAttributes, What, "FileAttributes");
            ComplianceEncodingAssert.Field(7U, parsed.ShareAccess, What, "ShareAccess");
            ComplianceEncodingAssert.Field((Smb2CreateDisposition)3U, parsed.CreateDisposition, What, "CreateDisposition (FILE_OPEN_IF)");
            ComplianceEncodingAssert.Field((Smb2CreateOptions)0x40U, parsed.CreateOptions, What, "CreateOptions (FILE_NON_DIRECTORY_FILE)");
            ComplianceEncodingAssert.Field("a.txt", parsed.Name, What, "Name");
            ComplianceEncodingAssert.FieldBytes(contexts, parsed.CreateContexts, What, "CreateContexts");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            byte[] root = new ComplianceWriter()
                .U16(57).U8(0).U8(0).U32(2).U64(0).U64(0).U32(0x00100081U).U32(0).U32(7).U32(1).U32(1)
                .U16(0x78).U16(0).U32(0).U32(0).U8(0)
                .ToArray();
            Smb2CreateRequest rootRequest = new Smb2CreateRequest
            {
                RequestedOplockLevel = Smb2OplockLevel.None,
                ImpersonationLevel = (Smb2ImpersonationLevel)2U,
                DesiredAccess = 0x00100081U,
                FileAttributes = (FileAttributes)0U,
                ShareAccess = 7,
                CreateDisposition = (Smb2CreateDisposition)1U,
                CreateOptions = (Smb2CreateOptions)1U,
                Name = string.Empty
            };
            ComplianceEncodingAssert.Bytes(root, rootRequest.ToByteArray(), What + " for the share root (empty name, no contexts) carries the one-byte minimum Buffer");
            ComplianceEncodingAssert.Field(string.Empty, Smb2CreateRequest.ReadFrom(root).Name, What, "empty Name");

            byte[] oddName = (byte[])expected.Clone();
            oddName[46] = 9;
            ComplianceEncodingAssert.Rejects(() => Smb2CreateRequest.ReadFrom(oddName), What, "an odd NameLength (the name is UTF-16)");
        }

        private static void CreateResponse()
        {
            const string What = "CREATE response";
            byte[] lease = new ComplianceWriter().Bytes(ComplianceEncodingAssert.Sequence(16, 0x01)).U32(0x07).U32(0).U64(0).ToArray();
            byte[] contexts = ComplianceSteps.Concat(Context("MxAc", new ComplianceWriter().U32(0).U32(0x001F01FFU).ToArray(), false), Context("RqLs", lease, true));
            byte[] expected = new ComplianceWriter()
                .U16(89)
                .U8(0xFF)
                .U8(0x00)
                .U32(0x00000002U)
                .U64(0x01D0000000000001UL)
                .U64(0x01D0000000000002UL)
                .U64(0x01D0000000000003UL)
                .U64(0x01D0000000000004UL)
                .U64(4096)
                .U64(11)
                .U32(0x00000020U)
                .U32(0)
                .U64(0x0000000000000101UL)
                .U64(0x0000000000000202UL)
                .U32(0x98)
                .U32((uint)contexts.Length)
                .Bytes(contexts)
                .ToArray();
            Smb2CreateResponse response = new Smb2CreateResponse
            {
                OplockLevel = (Smb2OplockLevel)0xFF,
                Flags = 0,
                CreateAction = (Smb2CreateAction)2U,
                CreationTime = 0x01D0000000000001UL,
                LastAccessTime = 0x01D0000000000002UL,
                LastWriteTime = 0x01D0000000000003UL,
                ChangeTime = 0x01D0000000000004UL,
                AllocationSize = 4096,
                EndOfFile = 11,
                FileAttributes = (FileAttributes)0x20U,
                PersistentFileId = 0x101,
                VolatileFileId = 0x202,
                CreateContexts = contexts
            };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2CreateResponse parsed = Smb2CreateResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2OplockLevel)0xFF, parsed.OplockLevel, What, "OplockLevel (SMB2_OPLOCK_LEVEL_LEASE)");
            ComplianceEncodingAssert.Field((Smb2CreateAction)2U, parsed.CreateAction, What, "CreateAction (FILE_CREATED)");
            ComplianceEncodingAssert.Field(0x01D0000000000001UL, parsed.CreationTime, What, "CreationTime");
            ComplianceEncodingAssert.Field(0x01D0000000000002UL, parsed.LastAccessTime, What, "LastAccessTime");
            ComplianceEncodingAssert.Field(0x01D0000000000003UL, parsed.LastWriteTime, What, "LastWriteTime");
            ComplianceEncodingAssert.Field(0x01D0000000000004UL, parsed.ChangeTime, What, "ChangeTime");
            ComplianceEncodingAssert.Field(4096UL, parsed.AllocationSize, What, "AllocationSize");
            ComplianceEncodingAssert.Field(11UL, parsed.EndOfFile, What, "EndofFile");
            ComplianceEncodingAssert.Field((FileAttributes)0x20U, parsed.FileAttributes, What, "FileAttributes");
            ComplianceEncodingAssert.Field(0x101UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(0x202UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.FieldBytes(contexts, parsed.CreateContexts, What, "CreateContexts");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            byte[] bare = expected.AsSpan(0, 88).ToArray();
            bare[80] = 0;
            bare[84] = 0;
            Smb2CreateResponse parsedBare = Smb2CreateResponse.ReadFrom(bare);
            ComplianceEncodingAssert.Field(0, parsedBare.CreateContexts.Length, What, "CreateContextsLength 0");
            ComplianceEncodingAssert.Bytes(bare, new Smb2CreateResponse
            {
                OplockLevel = (Smb2OplockLevel)0xFF,
                CreateAction = (Smb2CreateAction)2U,
                CreationTime = 0x01D0000000000001UL,
                LastAccessTime = 0x01D0000000000002UL,
                LastWriteTime = 0x01D0000000000003UL,
                ChangeTime = 0x01D0000000000004UL,
                AllocationSize = 4096,
                EndOfFile = 11,
                FileAttributes = (FileAttributes)0x20U,
                PersistentFileId = 0x101,
                VolatileFileId = 0x202
            }.ToByteArray(), What + " without contexts (CreateContextsOffset and Length zero)");
        }

        private static void ContextChain()
        {
            const string What = "SMB2_CREATE_CONTEXT chain";
            byte[] firstData = new byte[] { 0x01, 0x02, 0x03 };
            byte[] secondData = ComplianceEncodingAssert.Sequence(16, 0x20);
            byte[] first = Context("ExtA", firstData, false);
            byte[] second = Context("DHnQ", secondData, false);
            byte[] third = Context("MxAc", Array.Empty<byte>(), true);
            ComplianceEncodingAssert.Field(32, first.Length, What, "a 4-byte name and 3-byte data context spans 32 bytes (DataOffset 24, padded to 8)");
            ComplianceEncodingAssert.Field(40, second.Length, What, "a 16-byte data context spans 40 bytes");
            byte[] expected = ComplianceSteps.Concat(ComplianceSteps.Concat(first, second), third);
            List<Smb2CreateContext> contexts = new List<Smb2CreateContext>
            {
                new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("ExtA"), Data = firstData },
                new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DHnQ"), Data = secondData },
                new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("MxAc"), Data = Array.Empty<byte>() }
            };
            ComplianceEncodingAssert.Bytes(expected, Smb2CreateContextCodec.Encode(contexts), What + " encoding");
            Smb2CreateContext[] parsed = Smb2CreateContextCodec.Decode(expected);
            ComplianceEncodingAssert.Field(3, parsed.Length, What, "context count");
            ComplianceEncodingAssert.FieldBytes(firstData, parsed[0].Data, What, "Data[0]");
            ComplianceEncodingAssert.FieldBytes(secondData, parsed[1].Data, What, "Data[1]");
            ComplianceEncodingAssert.FieldBytes(Encoding.ASCII.GetBytes("MxAc"), parsed[2].Name, What, "Name[2]");
            ComplianceEncodingAssert.Field(0, parsed[2].Data.Length, What, "DataLength[2] 0");
            ComplianceEncodingAssert.Bytes(expected, Smb2CreateContextCodec.Encode(parsed), What + " round trip");

            // The last context need not be padded; Windows sends it unpadded.
            byte[] unpaddedLast = ComplianceSteps.Concat(first, new ComplianceWriter().U32(0).U16(16).U16(4).U16(0).U16(24).U32(3).Bytes(Encoding.ASCII.GetBytes("ExtA")).Zeros(4).Bytes(firstData).ToArray());
            ComplianceEncodingAssert.Field(2, Smb2CreateContextCodec.Decode(unpaddedLast).Length, What, "an unpadded final context is accepted");

            byte[] misaligned = (byte[])expected.Clone();
            misaligned[0] = 28;
            ComplianceEncodingAssert.Rejects(() => Smb2CreateContextCodec.Decode(misaligned), What, "a Next offset that is not 8-byte aligned");
            byte[] shortName = (byte[])expected.Clone();
            shortName[6] = 3;
            ComplianceEncodingAssert.Rejects(() => Smb2CreateContextCodec.Decode(shortName), What, "a NameLength below 4");
        }
    }
}
