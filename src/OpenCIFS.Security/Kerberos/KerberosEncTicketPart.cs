namespace OpenCIFS.Security
{
    using System.Collections.Generic;

    /// <summary>
    /// EncTicketPart (RFC 4120 section 5.3): the decrypted contents of a ticket.
    /// </summary>
    public sealed class KerberosEncTicketPart
    {
        /// <summary>
        /// TicketFlags as a 32-bit value; bit 0 of RFC 4120 is the most significant bit.
        /// </summary>
        public uint Flags { get; set; }

        /// <summary>
        /// Session key shared by the client and the server. Default: <c>null</c> until set.
        /// </summary>
        public KerberosKey? SessionKey { get; set; }

        /// <summary>
        /// Client realm. Default: empty.
        /// </summary>
        public string ClientRealm { get; set; } = string.Empty;

        /// <summary>
        /// Client principal name. Default: <c>null</c> until set.
        /// </summary>
        public KerberosPrincipalName? ClientName { get; set; }

        /// <summary>
        /// Transited encoding type.
        /// </summary>
        public int TransitedType { get; set; } = 1;

        /// <summary>
        /// Transited realms (contents of TransitedEncoding). Default: empty.
        /// </summary>
        public byte[] TransitedContents { get; set; } = Array.Empty<byte>();

        /// <summary>
        /// Time of the initial authentication.
        /// </summary>
        public DateTimeOffset AuthTime { get; set; }

        /// <summary>
        /// Start of the validity period, or <c>null</c> when it is <see cref="AuthTime" />.
        /// </summary>
        public DateTimeOffset? StartTime { get; set; }

        /// <summary>
        /// End of the validity period.
        /// </summary>
        public DateTimeOffset EndTime { get; set; }

        /// <summary>
        /// Renewal limit, or <c>null</c>.
        /// </summary>
        public DateTimeOffset? RenewTill { get; set; }

        /// <summary>
        /// Authorization data, for example a PAC. Default: empty.
        /// </summary>
        public IReadOnlyList<KerberosAuthorizationData> AuthorizationData { get; set; } = Array.Empty<KerberosAuthorizationData>();
    }
}
