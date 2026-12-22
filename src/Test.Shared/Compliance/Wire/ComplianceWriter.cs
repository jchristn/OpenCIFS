namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// Little-endian byte builder for hand-encoded request bodies. Offsets the bodies carry are measured from the start
    /// of the SMB2 header, so <see cref="HeaderOffset" /> converts a body position to a wire offset.
    /// </summary>
    internal sealed class ComplianceWriter
    {
        private readonly List<byte> _Bytes = new List<byte>();

        internal int Length => _Bytes.Count;

        internal static int HeaderOffset(int bodyPosition)
        {
            return ComplianceHeader.Size + bodyPosition;
        }

        internal ComplianceWriter U8(byte value)
        {
            _Bytes.Add(value);
            return this;
        }

        internal ComplianceWriter U16(ushort value)
        {
            Span<byte> buffer = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
            return Bytes(buffer);
        }

        internal ComplianceWriter U32(uint value)
        {
            Span<byte> buffer = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
            return Bytes(buffer);
        }

        internal ComplianceWriter U64(ulong value)
        {
            Span<byte> buffer = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(buffer, value);
            return Bytes(buffer);
        }

        internal ComplianceWriter Guid(Guid value)
        {
            return Bytes(value.ToByteArray());
        }

        internal ComplianceWriter Bytes(ReadOnlySpan<byte> value)
        {
            for (int index = 0; index < value.Length; index++)
            {
                _Bytes.Add(value[index]);
            }

            return this;
        }

        internal ComplianceWriter Zeros(int count)
        {
            for (int index = 0; index < count; index++)
            {
                _Bytes.Add(0);
            }

            return this;
        }

        internal ComplianceWriter Utf16(string value)
        {
            return Bytes(Encoding.Unicode.GetBytes(value));
        }

        internal ComplianceWriter Align(int alignment)
        {
            while (_Bytes.Count % alignment != 0)
            {
                _Bytes.Add(0);
            }

            return this;
        }

        internal void PatchU16(int position, ushort value)
        {
            _Bytes[position] = (byte)value;
            _Bytes[position + 1] = (byte)(value >> 8);
        }

        internal void PatchU32(int position, uint value)
        {
            for (int index = 0; index < 4; index++)
            {
                _Bytes[position + index] = (byte)(value >> (8 * index));
            }
        }

        internal byte[] ToArray()
        {
            return _Bytes.ToArray();
        }
    }
}
