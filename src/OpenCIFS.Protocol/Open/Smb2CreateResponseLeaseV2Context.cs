namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// SMB2_CREATE_RESPONSE_LEASE_V2 create context ([MS-SMB2] 2.2.14.2.11), sent for the SMB 3.x dialect family in
    /// answer to an SMB2_CREATE_REQUEST_LEASE_V2. It shares the "RqLs" name with the SMB 2.1 lease response and is told
    /// apart by its 52-byte data. Instances are not thread safe.
    /// </summary>
    public sealed class Smb2CreateResponseLeaseV2Context
    {
        /// <summary>
        /// Length of the context data in bytes (0x34).
        /// </summary>
        public const int DataLength = 52;

        private static readonly byte[] ContextNameValue = new byte[] { 0x52, 0x71, 0x4C, 0x73 };

        private byte[] _LeaseKey = new byte[16];

        private byte[] _ParentLeaseKey = new byte[16];

        /// <summary>
        /// Create-context name bytes ("RqLs").
        /// </summary>
        public static ReadOnlyMemory<byte> ContextName
        {
            get
            {
                return ContextNameValue;
            }
        }

        /// <summary>
        /// Lease key. Exactly 16 bytes; defaults to 16 zero bytes.
        /// </summary>
        /// <exception cref="ArgumentNullException">The value is null.</exception>
        public byte[] LeaseKey
        {
            get
            {
                return _LeaseKey;
            }
            set
            {
                _LeaseKey = value ?? throw new ArgumentNullException(nameof(LeaseKey), "LeaseKey cannot be null.");
            }
        }

        /// <summary>
        /// Granted lease state. Default <see cref="Smb2LeaseState.None" />.
        /// </summary>
        public Smb2LeaseState LeaseState { get; set; } = Smb2LeaseState.None;

        /// <summary>
        /// Response flags: <see cref="Smb2LeaseFlags.BreakInProgress" /> and
        /// <see cref="Smb2LeaseFlags.ParentLeaseKeySet" />. Default none.
        /// </summary>
        public Smb2LeaseFlags LeaseFlags { get; set; } = Smb2LeaseFlags.None;

        /// <summary>
        /// Reserved lease duration; the server sends 0. Default 0.
        /// </summary>
        public ulong LeaseDuration { get; set; }

        /// <summary>
        /// Lease key of the parent directory's lease, meaningful when <see cref="LeaseFlags" /> has
        /// <see cref="Smb2LeaseFlags.ParentLeaseKeySet" />. Exactly 16 bytes; defaults to 16 zero bytes.
        /// </summary>
        /// <exception cref="ArgumentNullException">The value is null.</exception>
        public byte[] ParentLeaseKey
        {
            get
            {
                return _ParentLeaseKey;
            }
            set
            {
                _ParentLeaseKey = value ?? throw new ArgumentNullException(nameof(ParentLeaseKey), "ParentLeaseKey cannot be null.");
            }
        }

        /// <summary>
        /// Lease epoch (0 to 65535), incremented by the server on every lease state change. Default 0.
        /// </summary>
        public ushort Epoch { get; set; }

        /// <summary>
        /// Reserved field; the server sends 0. Default 0.
        /// </summary>
        public ushort Reserved { get; set; }

        /// <summary>
        /// Determine whether a generic create context is a lease V2 response context: name "RqLs" and 52 data bytes.
        /// </summary>
        /// <param name="context">Context to inspect; may be null.</param>
        /// <returns><c>true</c> when the name and data length match.</returns>
        public static bool IsMatch(Smb2CreateContext context)
        {
            return context != null &&
                context.Name.Length == ContextNameValue.Length &&
                context.Name.AsSpan().SequenceEqual(ContextNameValue) &&
                context.Data.Length == DataLength;
        }

        /// <summary>
        /// Encode the context as a generic create context.
        /// </summary>
        /// <returns>Create-context entry.</returns>
        /// <exception cref="ProtocolValidationException">The context is not valid (see <see cref="Validate" />).</exception>
        public Smb2CreateContext ToCreateContext()
        {
            Validate(this);

            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteBytes(LeaseKey);
            writer.WriteUInt32((uint)LeaseState);
            writer.WriteUInt32((uint)LeaseFlags);
            writer.WriteUInt64(LeaseDuration);
            writer.WriteBytes(ParentLeaseKey);
            writer.WriteUInt16(Epoch);
            writer.WriteUInt16(Reserved);

            return new Smb2CreateContext
            {
                Name = (byte[])ContextNameValue.Clone(),
                Data = writer.ToArray()
            };
        }

        /// <summary>
        /// Parse a lease V2 response context.
        /// </summary>
        /// <param name="context">Create-context entry.</param>
        /// <returns>Parsed context.</returns>
        /// <exception cref="ProtocolValidationException">The context is not a valid lease V2 response context.</exception>
        public static Smb2CreateResponseLeaseV2Context ReadFrom(Smb2CreateContext context)
        {
            if (!IsMatch(context))
            {
                throw new ProtocolValidationException("The SMB2 create context is not an SMB2_CREATE_RESPONSE_LEASE_V2 context.", nameof(context));
            }

            LittleEndianReader reader = new LittleEndianReader(context.Data);
            Smb2CreateResponseLeaseV2Context leaseContext = new Smb2CreateResponseLeaseV2Context
            {
                LeaseKey = reader.ReadBytes(16),
                LeaseState = (Smb2LeaseState)reader.ReadUInt32(),
                LeaseFlags = (Smb2LeaseFlags)reader.ReadUInt32(),
                LeaseDuration = reader.ReadUInt64(),
                ParentLeaseKey = reader.ReadBytes(16),
                Epoch = reader.ReadUInt16(),
                Reserved = reader.ReadUInt16()
            };

            // [MS-SMB2] 2.2.14.2.11: the client ignores LeaseDuration and Reserved.
            leaseContext.LeaseDuration = 0;
            leaseContext.Reserved = 0;
            Validate(leaseContext);
            return leaseContext;
        }

        /// <summary>
        /// Validate a context: 16-byte keys, only R, H and W lease-state bits, only
        /// <see cref="Smb2LeaseFlags.BreakInProgress" /> and <see cref="Smb2LeaseFlags.ParentLeaseKeySet" /> in the
        /// flags, and zero reserved fields.
        /// </summary>
        /// <param name="context">Context to validate.</param>
        /// <exception cref="ProtocolValidationException">The context is null or not valid.</exception>
        public static void Validate(Smb2CreateResponseLeaseV2Context context)
        {
            if (context == null)
            {
                throw new ProtocolValidationException("The SMB2 create response lease V2 context cannot be null.", nameof(context));
            }

            if (context.LeaseKey.Length != 16 || context.ParentLeaseKey.Length != 16)
            {
                throw new ProtocolValidationException("The SMB2 create response lease V2 context must contain 16-byte lease and parent lease keys.", nameof(context));
            }

            if ((context.LeaseState & ~(Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching)) != 0)
            {
                throw new ProtocolValidationException("The SMB2 create response lease V2 context contains unsupported lease-state bits.", nameof(context));
            }

            if ((context.LeaseFlags & ~(Smb2LeaseFlags.BreakInProgress | Smb2LeaseFlags.ParentLeaseKeySet)) != 0)
            {
                throw new ProtocolValidationException("The SMB2 create response lease V2 context contains unsupported lease flags.", nameof(context));
            }

            if (context.LeaseDuration != 0 || context.Reserved != 0)
            {
                throw new ProtocolValidationException("The SMB2 create response lease V2 context reserved fields must be zero.", nameof(context));
            }
        }
    }
}
