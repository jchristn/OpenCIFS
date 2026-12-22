namespace OpenCIFS.Protocol
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// VALIDATE_NEGOTIATE_INFO request payload carried in FSCTL_VALIDATE_NEGOTIATE_INFO.
    /// </summary>
    public sealed class ValidateNegotiateInfoRequest
    {
        private const int FixedBodyLength = 24;

        /// <summary>
        /// Client capabilities from the original negotiate exchange.
        /// </summary>
        public Smb2GlobalCapabilities Capabilities { get; set; } = Smb2GlobalCapabilities.None;

        /// <summary>
        /// Client GUID from the original negotiate exchange.
        /// </summary>
        public Guid ClientGuid { get; set; } = Guid.Empty;

        /// <summary>
        /// Client security mode from the original negotiate exchange.
        /// </summary>
        public Smb2SecurityMode SecurityMode { get; set; } = Smb2SecurityMode.SigningEnabled;

        /// <summary>
        /// Client-offered dialects from the original negotiate exchange that this implementation recognizes.
        /// A request parsed from the wire carries an empty array here when every offered value was unrecognized;
        /// those values are kept in <see cref="UnrecognizedDialectValues"/>.
        /// </summary>
        public SmbDialect[] Dialects
        {
            get
            {
                return _Dialects;
            }
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException(nameof(Dialects), "Dialects cannot be null.");
                }

                if (value.Length == 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(Dialects), "At least one dialect must be supplied.");
                }

                _Dialects = value;
            }
        }

        /// <summary>
        /// Dialect revision values from the Dialects array that this implementation does not recognize.
        /// [MS-SMB2] 3.3.5.15.12 compares the greatest common dialect with Connection.Dialect, so these values never
        /// cause a failure on their own. They are serialized after <see cref="Dialects"/>.
        /// </summary>
        public ushort[] UnrecognizedDialectValues
        {
            get
            {
                return _UnrecognizedDialectValues;
            }
            set
            {
                _UnrecognizedDialectValues = value ?? throw new ArgumentNullException(nameof(UnrecognizedDialectValues), "UnrecognizedDialectValues cannot be null.");
            }
        }

        /// <summary>
        /// Serialize the request to wire format.
        /// </summary>
        /// <returns>Serialized bytes.</returns>
        public byte[] ToByteArray()
        {
            int dialectCount = Dialects.Length + UnrecognizedDialectValues.Length;

            if (dialectCount == 0)
            {
                throw new InvalidOperationException("A VALIDATE_NEGOTIATE_INFO request must carry at least one dialect value.");
            }

            if (dialectCount > UInt16.MaxValue)
            {
                throw new InvalidOperationException("A VALIDATE_NEGOTIATE_INFO request cannot carry more than 65535 dialect values.");
            }

            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteUInt32((uint)Capabilities);
            writer.WriteBytes(ClientGuid.ToByteArray());
            writer.WriteUInt16((ushort)SecurityMode);
            writer.WriteUInt16((ushort)dialectCount);

            for (int index = 0; index < Dialects.Length; index++)
            {
                writer.WriteUInt16(SmbDialectCatalog.ToSmb2WireDialect(Dialects[index]));
            }

            for (int index = 0; index < UnrecognizedDialectValues.Length; index++)
            {
                writer.WriteUInt16(UnrecognizedDialectValues[index]);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// Parse the request from wire format.
        /// </summary>
        /// <param name="buffer">Wire-format bytes.</param>
        /// <returns>Parsed request.</returns>
        public static ValidateNegotiateInfoRequest ReadFrom(ReadOnlyMemory<byte> buffer)
        {
            if (buffer.Length < FixedBodyLength)
            {
                throw new ProtocolEncodingException("The buffer does not contain a complete VALIDATE_NEGOTIATE_INFO request.");
            }

            LittleEndianReader reader = new LittleEndianReader(buffer);
            ValidateNegotiateInfoRequest request = new ValidateNegotiateInfoRequest
            {
                Capabilities = (Smb2GlobalCapabilities)reader.ReadUInt32(),
                ClientGuid = new Guid(reader.ReadBytes(16)),
                SecurityMode = (Smb2SecurityMode)reader.ReadUInt16()
            };
            ushort dialectCount = reader.ReadUInt16();

            if (dialectCount == 0)
            {
                throw new ProtocolEncodingException("The VALIDATE_NEGOTIATE_INFO request must include at least one dialect.");
            }

            int expectedLength = checked(FixedBodyLength + (dialectCount * sizeof(ushort)));

            if (buffer.Length != expectedLength)
            {
                throw new ProtocolEncodingException("The VALIDATE_NEGOTIATE_INFO request dialect payload length does not match the available buffer.");
            }

            // [MS-SMB2] 3.3.5.15.12 determines the greatest common dialect, so a value this implementation does not
            // recognize is set aside, not rejected.
            List<SmbDialect> recognizedDialects = new List<SmbDialect>(dialectCount);
            List<ushort> unrecognizedDialectValues = new List<ushort>();

            for (int index = 0; index < dialectCount; index++)
            {
                ushort wireDialect = reader.ReadUInt16();

                if (SmbDialectCatalog.TryFromSmb2WireDialect(wireDialect, out SmbDialect dialect))
                {
                    recognizedDialects.Add(dialect);
                }
                else
                {
                    unrecognizedDialectValues.Add(wireDialect);
                }
            }

            request._Dialects = recognizedDialects.ToArray();
            request.UnrecognizedDialectValues = unrecognizedDialectValues.ToArray();
            return request;
        }

        private SmbDialect[] _Dialects = new SmbDialect[] { SmbDialect.Smb2002 };
        private ushort[] _UnrecognizedDialectValues = Array.Empty<ushort>();
    }
}
