namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// SMB2_CREATE_TIMEWARP_TOKEN create context ([MS-SMB2] 2.2.13.2.7), which opens the version of a file in the
    /// snapshot taken at a time. The server sends no context in response ([MS-SMB2] 2.2.14.2.8).
    /// </summary>
    public sealed class Smb2CreateTimewarpContext
    {
        private const int DataLength = 8;
        private static readonly byte[] ContextNameValue = new byte[] { 0x54, 0x57, 0x72, 0x70 };

        /// <summary>
        /// Time of the snapshot, as a FILETIME ([MS-DTYP] 2.3.3).
        /// </summary>
        public ulong Timestamp { get; set; }

        /// <summary>
        /// Timewarp context name bytes (<c>TWrp</c>).
        /// </summary>
        public static ReadOnlyMemory<byte> ContextName
        {
            get
            {
                return ContextNameValue;
            }
        }

        /// <summary>
        /// Create a context for a snapshot time.
        /// </summary>
        /// <param name="snapshotTimestampUtc">Snapshot time. A <see cref="DateTimeKind.Local" /> value is converted to UTC; any other kind is taken as UTC.</param>
        /// <returns>Timewarp context.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the time is before 1601, the first a FILETIME can hold.</exception>
        public static Smb2CreateTimewarpContext FromDateTime(DateTime snapshotTimestampUtc)
        {
            DateTime utc = snapshotTimestampUtc.Kind == DateTimeKind.Local ? snapshotTimestampUtc.ToUniversalTime() : DateTime.SpecifyKind(snapshotTimestampUtc, DateTimeKind.Utc);

            if (utc < DateTime.FromFileTimeUtc(0))
            {
                throw new ArgumentOutOfRangeException(nameof(snapshotTimestampUtc), "The snapshot time cannot be before 1601.");
            }

            return new Smb2CreateTimewarpContext { Timestamp = (ulong)utc.ToFileTimeUtc() };
        }

        /// <summary>
        /// Get the snapshot time, when a <see cref="DateTime" /> can hold it.
        /// </summary>
        /// <param name="snapshotTimestampUtc">Snapshot time in UTC.</param>
        /// <returns><c>true</c> when the time is before the year 10000.</returns>
        public bool TryGetDateTime(out DateTime snapshotTimestampUtc)
        {
            if (Timestamp > (ulong)(DateTime.MaxValue.Ticks - DateTime.FromFileTimeUtc(0).Ticks))
            {
                snapshotTimestampUtc = default;
                return false;
            }

            snapshotTimestampUtc = DateTime.FromFileTimeUtc((long)Timestamp);
            return true;
        }

        /// <summary>
        /// Create a generic create-context entry.
        /// </summary>
        /// <returns>Create-context entry.</returns>
        public Smb2CreateContext ToCreateContext()
        {
            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteUInt64(Timestamp);
            return new Smb2CreateContext
            {
                Name = (byte[])ContextNameValue.Clone(),
                Data = writer.ToArray()
            };
        }

        /// <summary>
        /// Determine whether a generic context is a timewarp entry.
        /// </summary>
        /// <param name="context">Context to inspect.</param>
        /// <returns><c>true</c> when the name matches.</returns>
        public static bool IsMatch(Smb2CreateContext context)
        {
            return context != null && context.Name.AsSpan().SequenceEqual(ContextNameValue);
        }

        /// <summary>
        /// Parse a timewarp context from a generic create-context entry.
        /// </summary>
        /// <param name="context">Context to parse.</param>
        /// <returns>Parsed timewarp context.</returns>
        /// <exception cref="ProtocolEncodingException">Thrown when the entry has another name or its data is not 8 bytes.</exception>
        public static Smb2CreateTimewarpContext ReadFrom(Smb2CreateContext context)
        {
            if (!IsMatch(context))
            {
                throw new ProtocolEncodingException("The SMB2 create context is not a timewarp entry.");
            }

            if (context.Data.Length != DataLength)
            {
                throw new ProtocolEncodingException("The SMB2 timewarp context must contain an 8-byte Timestamp.");
            }

            return new Smb2CreateTimewarpContext { Timestamp = new LittleEndianReader(context.Data).ReadUInt64() };
        }
    }
}
