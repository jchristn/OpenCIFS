namespace OpenCIFS.Security
{
    /// <summary>
    /// A service ticket and its session key, as a client holds them after a TGS exchange (for example one entry of a
    /// credential cache written by <c>kinit</c> and <c>kvno</c>).
    /// </summary>
    /// <remarks>Immutable and thread safe.</remarks>
    public sealed class KerberosCredential
    {
        /// <summary>
        /// Initialize a credential.
        /// </summary>
        /// <param name="clientRealm">Client realm.</param>
        /// <param name="clientName">Client principal name.</param>
        /// <param name="serverRealm">Service realm.</param>
        /// <param name="serverName">Service principal name, for example <c>cifs/host.example.test</c>.</param>
        /// <param name="ticket">DER-encoded Ticket; copied.</param>
        /// <param name="sessionKey">Ticket session key.</param>
        /// <param name="authTime">Authentication time.</param>
        /// <param name="startTime">Start of validity.</param>
        /// <param name="endTime">End of validity.</param>
        /// <exception cref="ArgumentNullException">A reference argument is null.</exception>
        public KerberosCredential(
            string clientRealm,
            KerberosPrincipalName clientName,
            string serverRealm,
            KerberosPrincipalName serverName,
            byte[] ticket,
            KerberosKey sessionKey,
            DateTimeOffset authTime,
            DateTimeOffset startTime,
            DateTimeOffset endTime)
        {
            ClientRealm = clientRealm ?? throw new ArgumentNullException(nameof(clientRealm), "ClientRealm cannot be null.");
            ClientName = clientName ?? throw new ArgumentNullException(nameof(clientName), "ClientName cannot be null.");
            ServerRealm = serverRealm ?? throw new ArgumentNullException(nameof(serverRealm), "ServerRealm cannot be null.");
            ServerName = serverName ?? throw new ArgumentNullException(nameof(serverName), "ServerName cannot be null.");
            ArgumentNullException.ThrowIfNull(ticket);
            _Ticket = (byte[])ticket.Clone();
            SessionKey = sessionKey ?? throw new ArgumentNullException(nameof(sessionKey), "SessionKey cannot be null.");
            AuthTime = authTime;
            StartTime = startTime;
            EndTime = endTime;
        }

        /// <summary>
        /// Client realm.
        /// </summary>
        public string ClientRealm { get; }

        /// <summary>
        /// Client principal name.
        /// </summary>
        public KerberosPrincipalName ClientName { get; }

        /// <summary>
        /// Service realm.
        /// </summary>
        public string ServerRealm { get; }

        /// <summary>
        /// Service principal name.
        /// </summary>
        public KerberosPrincipalName ServerName { get; }

        /// <summary>
        /// DER-encoded Ticket.
        /// </summary>
        public ReadOnlySpan<byte> Ticket => _Ticket;

        /// <summary>
        /// Ticket session key.
        /// </summary>
        public KerberosKey SessionKey { get; }

        /// <summary>
        /// Authentication time.
        /// </summary>
        public DateTimeOffset AuthTime { get; }

        /// <summary>
        /// Start of validity.
        /// </summary>
        public DateTimeOffset StartTime { get; }

        /// <summary>
        /// End of validity.
        /// </summary>
        public DateTimeOffset EndTime { get; }

        internal byte[] CopyTicket()
        {
            return (byte[])_Ticket.Clone();
        }

        private readonly byte[] _Ticket;
    }
}
