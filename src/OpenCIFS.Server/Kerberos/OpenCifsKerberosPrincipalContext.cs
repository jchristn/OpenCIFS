namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using OpenCIFS.Security;

    /// <summary>
    /// An authenticated Kerberos client, passed to <see cref="IOpenCifsKerberosAcceptor.MapPrincipalAsync" />.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsKerberosPrincipalContext
    {
        /// <summary>
        /// Initialize a principal context.
        /// </summary>
        /// <param name="clientRealm">Client realm (crealm).</param>
        /// <param name="clientName">Client principal name (cname).</param>
        /// <param name="serviceRealm">Realm of the ticket.</param>
        /// <param name="serviceName">Service principal name of the ticket.</param>
        /// <param name="authTime">Time of the client's initial authentication.</param>
        /// <param name="endTime">End of the ticket's validity.</param>
        /// <param name="ticketFlags">TicketFlags; bit 0 of RFC 4120 is the most significant bit.</param>
        /// <param name="authorizationData">Authorization data of the ticket (for example a PAC).</param>
        /// <param name="remoteEndPoint">Client endpoint, or <c>null</c>.</param>
        /// <param name="localEndPoint">Local endpoint, or <c>null</c>.</param>
        /// <param name="clientNetname">Server name from the client's SMB 3.1.1 NETNAME context, or <c>null</c>.</param>
        /// <exception cref="ArgumentNullException">A required argument is null.</exception>
        public OpenCifsKerberosPrincipalContext(
            string clientRealm,
            KerberosPrincipalName clientName,
            string serviceRealm,
            KerberosPrincipalName serviceName,
            DateTimeOffset authTime,
            DateTimeOffset endTime,
            uint ticketFlags,
            IReadOnlyList<KerberosAuthorizationData> authorizationData,
            IPEndPoint? remoteEndPoint,
            IPEndPoint? localEndPoint,
            string? clientNetname)
        {
            ClientRealm = clientRealm ?? throw new ArgumentNullException(nameof(clientRealm), "ClientRealm cannot be null.");
            ClientName = clientName ?? throw new ArgumentNullException(nameof(clientName), "ClientName cannot be null.");
            ServiceRealm = serviceRealm ?? throw new ArgumentNullException(nameof(serviceRealm), "ServiceRealm cannot be null.");
            ServiceName = serviceName ?? throw new ArgumentNullException(nameof(serviceName), "ServiceName cannot be null.");
            AuthTime = authTime;
            EndTime = endTime;
            TicketFlags = ticketFlags;
            AuthorizationData = authorizationData ?? throw new ArgumentNullException(nameof(authorizationData), "AuthorizationData cannot be null.");
            RemoteEndPoint = remoteEndPoint;
            LocalEndPoint = localEndPoint;
            ClientNetname = clientNetname;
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
        /// Realm of the ticket.
        /// </summary>
        public string ServiceRealm { get; }

        /// <summary>
        /// Service principal name of the ticket.
        /// </summary>
        public KerberosPrincipalName ServiceName { get; }

        /// <summary>
        /// Time of the client's initial authentication.
        /// </summary>
        public DateTimeOffset AuthTime { get; }

        /// <summary>
        /// End of the ticket's validity.
        /// </summary>
        public DateTimeOffset EndTime { get; }

        /// <summary>
        /// TicketFlags; bit 0 of RFC 4120 is the most significant bit.
        /// </summary>
        public uint TicketFlags { get; }

        /// <summary>
        /// Authorization data of the ticket. The server does not interpret or verify it; a PAC is passed through as the
        /// KDC encoded it.
        /// </summary>
        public IReadOnlyList<KerberosAuthorizationData> AuthorizationData { get; }

        /// <summary>
        /// Client endpoint, or <c>null</c>.
        /// </summary>
        public IPEndPoint? RemoteEndPoint { get; }

        /// <summary>
        /// Local endpoint, or <c>null</c>.
        /// </summary>
        public IPEndPoint? LocalEndPoint { get; }

        /// <summary>
        /// Server name from the client's SMB 3.1.1 NETNAME context, or <c>null</c>.
        /// </summary>
        public string? ClientNetname { get; }

        /// <summary>
        /// The client principal as <c>name@REALM</c>.
        /// </summary>
        public string ClientPrincipal => ClientName + "@" + ClientRealm;
    }
}
