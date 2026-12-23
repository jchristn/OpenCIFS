namespace OpenCIFS.Security
{
    /// <summary>
    /// EncAPRepPart (RFC 4120 section 5.5.2): the decrypted contents of an AP-REP.
    /// </summary>
    public sealed class KerberosEncApRepPart
    {
        /// <summary>
        /// Client time copied from the authenticator.
        /// </summary>
        public DateTimeOffset ClientTime { get; set; }

        /// <summary>
        /// Microseconds copied from the authenticator.
        /// </summary>
        public int Microseconds { get; set; }

        /// <summary>
        /// Acceptor subkey, or <c>null</c>.
        /// </summary>
        public KerberosKey? Subkey { get; set; }

        /// <summary>
        /// Acceptor initial sequence number, or <c>null</c>.
        /// </summary>
        public uint? SequenceNumber { get; set; }
    }
}
