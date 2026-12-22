namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// SMB2 error-response payload.
    /// </summary>
    public sealed class Smb2ErrorResponse
    {
        private const ushort StructureSize = 9;
        private const int FixedBodyLength = 8;

        /// <summary>
        /// Extended error-data bytes.
        /// </summary>
        public byte[] ErrorData
        {
            get
            {
                return _ErrorData;
            }
            set
            {
                _ErrorData = value ?? throw new ArgumentNullException(nameof(ErrorData), "ErrorData cannot be null.");
            }
        }

        /// <summary>
        /// Number of SMB2_ERROR_CONTEXT entries carried in <see cref="ErrorData" /> ([MS-SMB2] 2.2.2, 2.2.2.1). Only
        /// SMB 3.1.1 uses error contexts; below 3.1.1 the byte is reserved and MUST be zero. Default value: <c>0</c>.
        /// </summary>
        public byte ErrorContextCount { get; set; }

        /// <summary>
        /// Serialize the payload to wire format.
        /// </summary>
        /// <returns>Encoded bytes.</returns>
        public byte[] ToByteArray()
        {
            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteUInt16(StructureSize);
            writer.WriteByte(ErrorContextCount);
            writer.WriteByte(0);
            writer.WriteUInt32((uint)ErrorData.Length);
            writer.WriteBytes(ErrorData);

            if (ErrorData.Length == 0)
            {
                // [MS-SMB2] 2.2.2: when ByteCount is zero the server MUST supply an ErrorData field one byte long
                // (StructureSize 9 counts it), so an empty error response body is nine bytes, not eight.
                writer.WriteByte(0);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// Parse the payload from wire format.
        /// </summary>
        /// <param name="buffer">Encoded bytes.</param>
        /// <returns>Parsed payload.</returns>
        public static Smb2ErrorResponse ReadFrom(ReadOnlyMemory<byte> buffer)
        {
            if (buffer.Length < FixedBodyLength)
            {
                throw new ProtocolEncodingException("The buffer does not contain a complete SMB2 error response.");
            }

            LittleEndianReader reader = new LittleEndianReader(buffer);

            if (reader.ReadUInt16() != StructureSize)
            {
                throw new ProtocolEncodingException("The SMB2 error response structure size must be 9 bytes.");
            }

            // [MS-SMB2] 2.2.2: ErrorContextCount is non-zero only in SMB 3.1.1, where ErrorData holds that many
            // 8-byte aligned SMB2_ERROR_CONTEXT entries (2.2.2.1); the entries stay in ErrorData as raw bytes.
            byte errorContextCount = reader.ReadByte();
            reader.Skip(1);
            uint byteCount = reader.ReadUInt32();

            if (byteCount > Int32.MaxValue)
            {
                throw new ProtocolEncodingException("The SMB2 error response data exceeds the supported maximum.");
            }

            int byteCountValue = checked((int)byteCount);

            // [MS-SMB2] 2.2.2: a zero ByteCount comes with a one-byte ErrorData pad; a peer that omits the pad is
            // still accepted.
            bool exactLength = FixedBodyLength + byteCountValue == buffer.Length;
            bool paddedEmpty = byteCountValue == 0 && buffer.Length == FixedBodyLength + 1;

            if (!exactLength && !paddedEmpty)
            {
                throw new ProtocolEncodingException("The SMB2 error response byte count does not match the available payload.");
            }

            return new Smb2ErrorResponse
            {
                ErrorContextCount = errorContextCount,
                ErrorData = buffer.Slice(FixedBodyLength, byteCountValue).ToArray()
            };
        }

        private byte[] _ErrorData = Array.Empty<byte>();
    }
}
