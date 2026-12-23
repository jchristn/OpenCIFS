namespace OpenCIFS.Security
{
    /// <summary>
    /// Ticket (RFC 4120 section 5.3): the realm and name of the server it is for and its encrypted part.
    /// </summary>
    public sealed class KerberosTicket
    {
        /// <summary>
        /// Realm of the server (and of the KDC that issued the ticket). Default: empty.
        /// </summary>
        public string Realm { get; set; } = string.Empty;

        /// <summary>
        /// Server principal name (sname). Default: <c>null</c> until set.
        /// </summary>
        public KerberosPrincipalName? ServerName { get; set; }

        /// <summary>
        /// Encrypted part (an EncTicketPart encrypted in the service key, key usage 2).
        /// </summary>
        public KerberosEncryptedData EncryptedPart { get; set; } = new KerberosEncryptedData();
    }
}
