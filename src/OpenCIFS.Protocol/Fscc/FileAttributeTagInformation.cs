namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// FILE_ATTRIBUTE_TAG_INFORMATION payload ([MS-FSCC] 2.4.6).
    /// </summary>
    public sealed class FileAttributeTagInformation
    {
        private const int StructureLength = 8;

        /// <summary>
        /// File attributes.
        /// </summary>
        public FileAttributes FileAttributes { get; set; } = FileAttributes.None;

        /// <summary>
        /// Reparse tag; zero when the file is not a reparse point.
        /// </summary>
        public uint ReparseTag { get; set; }

        /// <summary>
        /// Serialize the structure to bytes.
        /// </summary>
        /// <returns>Encoded bytes.</returns>
        public byte[] ToByteArray()
        {
            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteUInt32((uint)FileAttributes);
            writer.WriteUInt32(ReparseTag);
            return writer.ToArray();
        }

        /// <summary>
        /// Parse the structure from bytes.
        /// </summary>
        /// <param name="buffer">Encoded bytes.</param>
        /// <returns>Parsed structure.</returns>
        /// <exception cref="ProtocolEncodingException">Thrown when the buffer is not exactly 8 bytes.</exception>
        public static FileAttributeTagInformation ReadFrom(ReadOnlyMemory<byte> buffer)
        {
            if (buffer.Length != StructureLength)
            {
                throw new ProtocolEncodingException("FILE_ATTRIBUTE_TAG_INFORMATION must be exactly 8 bytes.");
            }

            LittleEndianReader reader = new LittleEndianReader(buffer);
            return new FileAttributeTagInformation
            {
                FileAttributes = (FileAttributes)reader.ReadUInt32(),
                ReparseTag = reader.ReadUInt32()
            };
        }
    }
}
