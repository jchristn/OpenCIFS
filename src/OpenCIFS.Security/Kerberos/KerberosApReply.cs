namespace OpenCIFS.Security
{
    /// <summary>
    /// KRB_AP_REP (RFC 4120 section 5.5.2).
    /// </summary>
    public sealed class KerberosApReply
    {
        /// <summary>
        /// EncAPRepPart encrypted in the ticket session key (key usage 12).
        /// </summary>
        public KerberosEncryptedData EncryptedPart { get; set; } = new KerberosEncryptedData();
    }
}
