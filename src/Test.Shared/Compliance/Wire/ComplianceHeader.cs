namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;

    /// <summary>
    /// The 64-byte SMB2 packet header ([MS-SMB2] 2.2.1), encoded and decoded by the compliance harness itself so that
    /// the cases do not depend on the library codec they check. Every field is settable, including the ones a
    /// well-formed message never carries (a wrong StructureSize, a wrong ProtocolId), so malformed requests can be built.
    /// </summary>
    internal sealed class ComplianceHeader
    {
        internal const int Size = 64;
        internal const uint ProtocolIdSmb2 = 0x424D53FE;
        internal const uint FlagServerToRedirector = 0x00000001;
        internal const uint FlagAsyncCommand = 0x00000002;
        internal const uint FlagRelatedOperations = 0x00000004;
        internal const uint FlagSigned = 0x00000008;
        internal const uint FlagPriorityMask = 0x00000070;
        internal const uint FlagDfsOperations = 0x10000000;
        internal const uint FlagReplayOperation = 0x20000000;

        internal uint ProtocolId { get; set; } = ProtocolIdSmb2;

        internal ushort StructureSize { get; set; } = Size;

        internal ushort CreditCharge { get; set; } = 1;

        /// <summary>
        /// Status in a response; ChannelSequence (low 16 bits) and Reserved in an SMB 3.x request.
        /// </summary>
        internal uint Status { get; set; }

        internal ushort Command { get; set; }

        internal ushort Credits { get; set; } = 1;

        internal uint Flags { get; set; }

        internal uint NextCommand { get; set; }

        internal ulong MessageId { get; set; }

        /// <summary>
        /// Reserved (synchronous) field at offset 32.
        /// </summary>
        internal uint Reserved { get; set; }

        internal uint TreeId { get; set; }

        internal ulong AsyncId { get; set; }

        internal ulong SessionId { get; set; }

        internal byte[] Signature { get; set; } = new byte[16];

        internal bool IsAsync => (Flags & FlagAsyncCommand) != 0;

        internal bool IsResponse => (Flags & FlagServerToRedirector) != 0;

        internal bool IsSigned => (Flags & FlagSigned) != 0;

        internal byte[] ToBytes()
        {
            byte[] buffer = new byte[Size];
            WriteTo(buffer);
            return buffer;
        }

        internal void WriteTo(Span<byte> buffer)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(0, 4), ProtocolId);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.Slice(4, 2), StructureSize);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.Slice(6, 2), CreditCharge);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(8, 4), Status);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.Slice(12, 2), Command);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.Slice(14, 2), Credits);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(16, 4), Flags);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(20, 4), NextCommand);
            BinaryPrimitives.WriteUInt64LittleEndian(buffer.Slice(24, 8), MessageId);

            if (IsAsync)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(buffer.Slice(32, 8), AsyncId);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(32, 4), Reserved);
                BinaryPrimitives.WriteUInt32LittleEndian(buffer.Slice(36, 4), TreeId);
            }

            BinaryPrimitives.WriteUInt64LittleEndian(buffer.Slice(40, 8), SessionId);
            Signature.AsSpan(0, 16).CopyTo(buffer.Slice(48, 16));
        }

        internal static ComplianceHeader Parse(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length < Size)
            {
                throw new ComplianceWireException("A message of " + buffer.Length + " bytes is shorter than the 64-byte SMB2 header.");
            }

            ComplianceHeader header = new ComplianceHeader
            {
                ProtocolId = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(0, 4)),
                StructureSize = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(4, 2)),
                CreditCharge = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(6, 2)),
                Status = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(8, 4)),
                Command = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(12, 2)),
                Credits = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(14, 2)),
                Flags = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(16, 4)),
                NextCommand = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(20, 4)),
                MessageId = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(24, 8)),
                SessionId = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(40, 8)),
                Signature = buffer.Slice(48, 16).ToArray()
            };

            if (header.IsAsync)
            {
                header.AsyncId = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(32, 8));
            }
            else
            {
                header.Reserved = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(32, 4));
                header.TreeId = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(36, 4));
            }

            return header;
        }
    }
}
