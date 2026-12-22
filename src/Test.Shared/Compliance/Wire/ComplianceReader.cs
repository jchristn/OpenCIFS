namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Text;

    /// <summary>
    /// Little-endian field readers for response bodies, with bounds checks that fail the case with the field name.
    /// </summary>
    internal static class ComplianceReader
    {
        internal static byte U8(byte[] buffer, int offset, string field)
        {
            Require(buffer, offset, 1, field);
            return buffer[offset];
        }

        internal static ushort U16(byte[] buffer, int offset, string field)
        {
            Require(buffer, offset, 2, field);
            return BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset, 2));
        }

        internal static uint U32(byte[] buffer, int offset, string field)
        {
            Require(buffer, offset, 4, field);
            return BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, 4));
        }

        internal static ulong U64(byte[] buffer, int offset, string field)
        {
            Require(buffer, offset, 8, field);
            return BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(offset, 8));
        }

        internal static Guid Guid(byte[] buffer, int offset, string field)
        {
            Require(buffer, offset, 16, field);
            return new Guid(buffer.AsSpan(offset, 16));
        }

        internal static byte[] Slice(byte[] buffer, int offset, int length, string field)
        {
            Require(buffer, offset, length, field);
            return buffer.AsSpan(offset, length).ToArray();
        }

        internal static string Utf16(byte[] buffer, int offset, int length, string field)
        {
            Require(buffer, offset, length, field);
            return Encoding.Unicode.GetString(buffer, offset, length);
        }

        private static void Require(byte[] buffer, int offset, int length, string field)
        {
            if (offset < 0 || length < 0 || offset + length > buffer.Length)
            {
                throw new ComplianceWireException("The field " + field + " at offset " + offset + " (" + length + " bytes) lies outside the " + buffer.Length + "-byte body.");
            }
        }
    }
}
