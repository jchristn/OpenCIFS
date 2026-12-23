namespace OpenCIFS.Security
{
    /// <summary>
    /// KRB_AP_REQ (RFC 4120 section 5.5.1).
    /// </summary>
    public sealed class KerberosApRequest
    {
        /// <summary>
        /// APOptions bit 1, use-session-key (user-to-user).
        /// </summary>
        public const uint OptionUseSessionKey = 0x40000000;

        /// <summary>
        /// APOptions bit 2, mutual-required.
        /// </summary>
        public const uint OptionMutualRequired = 0x20000000;

        /// <summary>
        /// APOptions as a 32-bit value; bit 0 of RFC 4120 is the most significant bit.
        /// </summary>
        public uint Options { get; set; }

        /// <summary>
        /// Service ticket.
        /// </summary>
        public KerberosTicket Ticket { get; set; } = new KerberosTicket();

        /// <summary>
        /// Authenticator encrypted in the ticket session key (key usage 11).
        /// </summary>
        public KerberosEncryptedData Authenticator { get; set; } = new KerberosEncryptedData();
    }
}
