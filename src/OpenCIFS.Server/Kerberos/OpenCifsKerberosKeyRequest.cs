namespace OpenCIFS.Server
{
    using System;
    using System.Net;
    using OpenCIFS.Security;

    /// <summary>
    /// What a ticket says about the key it is encrypted in, and the connection it arrived on, passed to
    /// <see cref="IOpenCifsKerberosAcceptor.GetServiceKeysAsync" />.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsKerberosKeyRequest
    {
        /// <summary>
        /// Initialize a key request.
        /// </summary>
        /// <param name="serviceRealm">Realm of the ticket.</param>
        /// <param name="serviceName">Service principal name (sname) of the ticket, for example <c>cifs/host.example.test</c>.</param>
        /// <param name="encryptionType">Encryption type of the ticket's encrypted part.</param>
        /// <param name="keyVersionNumber">Key version number of the ticket, or <c>null</c> when absent.</param>
        /// <param name="serverName">The server's configured name (<see cref="OpenCifsServerOptions.ServerName" />).</param>
        /// <param name="clientNetname">Server name from the client's SMB 3.1.1 SMB2_NETNAME_NEGOTIATE_CONTEXT_ID, or
        /// <c>null</c>.</param>
        /// <param name="remoteEndPoint">Client endpoint, or <c>null</c> when the host is driven without a socket.</param>
        /// <param name="localEndPoint">Local endpoint the client connected to, or <c>null</c>.</param>
        /// <exception cref="ArgumentNullException">A required argument is null.</exception>
        public OpenCifsKerberosKeyRequest(
            string serviceRealm,
            KerberosPrincipalName serviceName,
            KerberosEncryptionType encryptionType,
            uint? keyVersionNumber,
            string serverName,
            string? clientNetname,
            IPEndPoint? remoteEndPoint,
            IPEndPoint? localEndPoint)
        {
            ServiceRealm = serviceRealm ?? throw new ArgumentNullException(nameof(serviceRealm), "ServiceRealm cannot be null.");
            ServiceName = serviceName ?? throw new ArgumentNullException(nameof(serviceName), "ServiceName cannot be null.");
            EncryptionType = encryptionType;
            KeyVersionNumber = keyVersionNumber;
            ServerName = serverName ?? throw new ArgumentNullException(nameof(serverName), "ServerName cannot be null.");
            ClientNetname = clientNetname;
            RemoteEndPoint = remoteEndPoint;
            LocalEndPoint = localEndPoint;
        }

        /// <summary>
        /// Realm of the ticket.
        /// </summary>
        public string ServiceRealm { get; }

        /// <summary>
        /// Service principal name of the ticket.
        /// </summary>
        public KerberosPrincipalName ServiceName { get; }

        /// <summary>
        /// Encryption type of the ticket's encrypted part.
        /// </summary>
        public KerberosEncryptionType EncryptionType { get; }

        /// <summary>
        /// Key version number of the ticket, or <c>null</c> when absent.
        /// </summary>
        public uint? KeyVersionNumber { get; }

        /// <summary>
        /// The server's configured name.
        /// </summary>
        public string ServerName { get; }

        /// <summary>
        /// Server name the client sent in its SMB 3.1.1 NETNAME negotiate context, or <c>null</c>.
        /// </summary>
        public string? ClientNetname { get; }

        /// <summary>
        /// Client endpoint, or <c>null</c>.
        /// </summary>
        public IPEndPoint? RemoteEndPoint { get; }

        /// <summary>
        /// Local endpoint the client connected to, or <c>null</c>.
        /// </summary>
        public IPEndPoint? LocalEndPoint { get; }
    }
}
