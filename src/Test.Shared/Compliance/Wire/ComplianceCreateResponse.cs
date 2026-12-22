namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// SMB2 CREATE response fields ([MS-SMB2] 2.2.14) and its create contexts.
    /// </summary>
    internal sealed class ComplianceCreateResponse
    {
        internal ushort StructureSize { get; private set; }

        internal byte OplockLevel { get; private set; }

        internal byte Flags { get; private set; }

        internal uint CreateAction { get; private set; }

        internal ulong CreationTime { get; private set; }

        internal ulong LastAccessTime { get; private set; }

        internal ulong LastWriteTime { get; private set; }

        internal ulong ChangeTime { get; private set; }

        internal ulong AllocationSize { get; private set; }

        internal ulong EndOfFile { get; private set; }

        internal uint FileAttributes { get; private set; }

        internal ulong PersistentFileId { get; private set; }

        internal ulong VolatileFileId { get; private set; }

        internal uint CreateContextsOffset { get; private set; }

        internal uint CreateContextsLength { get; private set; }

        internal List<ComplianceCreateContext> Contexts { get; } = new List<ComplianceCreateContext>();

        internal static ComplianceCreateResponse Parse(byte[] body)
        {
            ComplianceCreateResponse response = new ComplianceCreateResponse
            {
                StructureSize = ComplianceReader.U16(body, 0, "StructureSize"),
                OplockLevel = ComplianceReader.U8(body, 2, "OplockLevel"),
                Flags = ComplianceReader.U8(body, 3, "Flags"),
                CreateAction = ComplianceReader.U32(body, 4, "CreateAction"),
                CreationTime = ComplianceReader.U64(body, 8, "CreationTime"),
                LastAccessTime = ComplianceReader.U64(body, 16, "LastAccessTime"),
                LastWriteTime = ComplianceReader.U64(body, 24, "LastWriteTime"),
                ChangeTime = ComplianceReader.U64(body, 32, "ChangeTime"),
                AllocationSize = ComplianceReader.U64(body, 40, "AllocationSize"),
                EndOfFile = ComplianceReader.U64(body, 48, "EndofFile"),
                FileAttributes = ComplianceReader.U32(body, 56, "FileAttributes"),
                PersistentFileId = ComplianceReader.U64(body, 64, "FileId.Persistent"),
                VolatileFileId = ComplianceReader.U64(body, 72, "FileId.Volatile"),
                CreateContextsOffset = ComplianceReader.U32(body, 80, "CreateContextsOffset"),
                CreateContextsLength = ComplianceReader.U32(body, 84, "CreateContextsLength")
            };

            if (response.CreateContextsLength > 0)
            {
                int offset = (int)response.CreateContextsOffset - ComplianceHeader.Size;

                while (true)
                {
                    uint next = ComplianceReader.U32(body, offset, "Next");
                    ushort nameOffset = ComplianceReader.U16(body, offset + 4, "NameOffset");
                    ushort nameLength = ComplianceReader.U16(body, offset + 6, "NameLength");
                    ushort dataOffset = ComplianceReader.U16(body, offset + 10, "DataOffset");
                    uint dataLength = ComplianceReader.U32(body, offset + 12, "DataLength");
                    string name = Encoding.ASCII.GetString(ComplianceReader.Slice(body, offset + nameOffset, nameLength, "Name"));
                    byte[] data = dataLength == 0 ? new byte[0] : ComplianceReader.Slice(body, offset + dataOffset, (int)dataLength, "Data");
                    response.Contexts.Add(new ComplianceCreateContext(name, data));

                    if (next == 0)
                    {
                        break;
                    }

                    offset += (int)next;
                }
            }

            return response;
        }

        internal ComplianceCreateContext? FindContext(string name)
        {
            for (int index = 0; index < Contexts.Count; index++)
            {
                if (Contexts[index].Name == name)
                {
                    return Contexts[index];
                }
            }

            return null;
        }
    }
}
