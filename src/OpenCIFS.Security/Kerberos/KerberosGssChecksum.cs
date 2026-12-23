namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The authenticator checksum of the Kerberos V5 GSS-API mechanism (RFC 4121 section 4.1.1): checksum type
    /// 0x8003, carrying the channel-binding hash and the context flags.
    /// </summary>
    public sealed class KerberosGssChecksum
    {
        /// <summary>
        /// Checksum type of the GSS-API authenticator checksum.
        /// </summary>
        public const int ChecksumType = 0x8003;

        /// <summary>
        /// GSS_C_DELEG_FLAG.
        /// </summary>
        public const uint FlagDelegate = 0x01;

        /// <summary>
        /// GSS_C_MUTUAL_FLAG.
        /// </summary>
        public const uint FlagMutual = 0x02;

        /// <summary>
        /// GSS_C_REPLAY_FLAG.
        /// </summary>
        public const uint FlagReplay = 0x04;

        /// <summary>
        /// GSS_C_SEQUENCE_FLAG.
        /// </summary>
        public const uint FlagSequence = 0x08;

        /// <summary>
        /// GSS_C_CONF_FLAG.
        /// </summary>
        public const uint FlagConfidentiality = 0x10;

        /// <summary>
        /// GSS_C_INTEG_FLAG.
        /// </summary>
        public const uint FlagIntegrity = 0x20;

        /// <summary>
        /// GSS_C_DCE_STYLE ([MS-KILE] 3.2.5.3.1).
        /// </summary>
        public const uint FlagDceStyle = 0x1000;

        private const int MinimumLength = 24;

        /// <summary>
        /// Channel-binding hash (Bnd), 16 bytes; zeros when the initiator supplied no channel bindings.
        /// </summary>
        public byte[] ChannelBindingHash { get; set; } = new byte[16];

        /// <summary>
        /// Context flags.
        /// </summary>
        public uint Flags { get; set; }

        /// <summary>
        /// Encode the checksum value (without delegation).
        /// </summary>
        /// <returns>24 bytes.</returns>
        public byte[] Encode()
        {
            byte[] value = new byte[MinimumLength];
            BinaryPrimitives.WriteUInt32LittleEndian(value, 16);
            ChannelBindingHash.AsSpan(0, Math.Min(16, ChannelBindingHash.Length)).CopyTo(value.AsSpan(4));
            BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(20), Flags & ~FlagDelegate);
            return value;
        }

        /// <summary>
        /// Decode the checksum value. Delegated credentials and extensions after the flags are not interpreted.
        /// </summary>
        /// <param name="value">Checksum bytes.</param>
        /// <returns>Checksum.</returns>
        /// <exception cref="ProtocolEncodingException">The value is shorter than 24 bytes or Lgth is not 16.</exception>
        public static KerberosGssChecksum Decode(ReadOnlySpan<byte> value)
        {
            if (value.Length < MinimumLength)
            {
                throw new ProtocolEncodingException("The GSS-API authenticator checksum is shorter than 24 bytes.");
            }

            if (BinaryPrimitives.ReadUInt32LittleEndian(value) != 16)
            {
                throw new ProtocolEncodingException("The GSS-API authenticator checksum Lgth is not 16.");
            }

            return new KerberosGssChecksum
            {
                ChannelBindingHash = value.Slice(4, 16).ToArray(),
                Flags = BinaryPrimitives.ReadUInt32LittleEndian(value.Slice(20, 4))
            };
        }
    }
}
