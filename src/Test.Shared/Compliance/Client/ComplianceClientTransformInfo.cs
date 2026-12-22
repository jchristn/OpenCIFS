namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;

    /// <summary>
    /// The SMB2 TRANSFORM_HEADER ([MS-SMB2] 2.2.41) of an encrypted frame, read at its fixed offsets.
    /// </summary>
    internal sealed class ComplianceClientTransformInfo
    {
        internal const uint ProtocolIdTransform = 0x424D53FD;
        internal const int Size = 52;

        internal uint ProtocolId { get; private set; }

        internal byte[] Signature { get; private set; } = Array.Empty<byte>();

        internal byte[] Nonce { get; private set; } = Array.Empty<byte>();

        internal uint OriginalMessageSize { get; private set; }

        internal ushort Reserved { get; private set; }

        /// <summary>
        /// Flags (SMB 3.1.1) or EncryptionAlgorithm (SMB 3.0, 3.0.2); 0x0001 in both.
        /// </summary>
        internal ushort Flags { get; private set; }

        internal ulong SessionId { get; private set; }

        /// <summary>
        /// Bytes after the transform header.
        /// </summary>
        internal int EncryptedLength { get; private set; }

        internal static bool IsTransform(byte[] payload)
        {
            return payload.Length >= 4 && payload[0] == 0xFD && payload[1] == 0x53 && payload[2] == 0x4D && payload[3] == 0x42;
        }

        internal static ComplianceClientTransformInfo Parse(byte[] payload)
        {
            return new ComplianceClientTransformInfo
            {
                ProtocolId = ComplianceReader.U32(payload, 0, "TransformHeader.ProtocolId"),
                Signature = ComplianceReader.Slice(payload, 4, 16, "TransformHeader.Signature"),
                Nonce = ComplianceReader.Slice(payload, 20, 16, "TransformHeader.Nonce"),
                OriginalMessageSize = ComplianceReader.U32(payload, 36, "TransformHeader.OriginalMessageSize"),
                Reserved = ComplianceReader.U16(payload, 40, "TransformHeader.Reserved"),
                Flags = ComplianceReader.U16(payload, 42, "TransformHeader.Flags"),
                SessionId = ComplianceReader.U64(payload, 44, "TransformHeader.SessionId"),
                EncryptedLength = payload.Length - Size
            };
        }
    }
}
