namespace OpenCIFS.Server
{
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Security;

    /// <summary>
    /// Host-supplied service keys and principal mapping for Kerberos session setup (SPNEGO with Kerberos V5,
    /// [MS-SMB2] 3.3.5.5, RFC 4120, RFC 4121, [MS-KILE]).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The server validates every AP-REQ itself: it decrypts the ticket with a key the acceptor returns, decrypts and
    /// checks the authenticator (client name, clock skew, replay), derives the session key, and builds the AP-REP when
    /// the client asks for mutual authentication. The acceptor only supplies keys and decides who the client is, so a
    /// host can keep service keys anywhere (a keytab, a database, a secret store) and serve several realms or tenants
    /// from one server: <see cref="OpenCifsKerberosKeyRequest" /> names the service principal and realm of the ticket and
    /// the connection it arrived on.
    /// </para>
    /// <para>
    /// Session setup happens before any share is named, so keys are chosen per service principal, realm, and connection,
    /// not per share. Share access is decided afterwards at TREE_CONNECT by <see cref="OpenCifsServerOptions.ShareAuthorizer" />
    /// from the identity <see cref="MapPrincipalAsync" /> returned.
    /// </para>
    /// <para>
    /// Implementations must be thread safe: the direct-TCP server calls them from many connections at once. An exception
    /// fails the session setup with <c>STATUS_LOGON_FAILURE</c> and is reported to the diagnostic logger. See
    /// <see cref="OpenCifsKerberosKeytabAcceptor" /> for a keytab-backed implementation.
    /// </para>
    /// </remarks>
    public interface IOpenCifsKerberosAcceptor
    {
        /// <summary>
        /// Return the long-term keys of the service principal a ticket is encrypted for.
        /// </summary>
        /// <param name="request">Service principal, realm, encryption type and key version of the ticket, and the
        /// connection. Never <c>null</c>.</param>
        /// <param name="cancellationToken">Cancellation token; signalled when the connection or server stops.</param>
        /// <returns>Candidate keys; empty (or no key of the ticket's encryption type) when the server holds no key for the
        /// principal, which fails the session setup with <c>SEC_E_NO_CREDENTIALS</c>. A key whose
        /// <see cref="KerberosKey.KeyVersionNumber" /> is set is tried only for tickets of that version.</returns>
        ValueTask<IReadOnlyList<KerberosKey>> GetServiceKeysAsync(OpenCifsKerberosKeyRequest request, CancellationToken cancellationToken = default);

        /// <summary>
        /// Map an authenticated client principal to the identity of the SMB session.
        /// </summary>
        /// <param name="context">Client and service principals and the ticket's times and authorization data. Never
        /// <c>null</c>.</param>
        /// <param name="cancellationToken">Cancellation token; signalled when the connection or server stops.</param>
        /// <returns>The identity, or <c>null</c> to refuse the principal, which fails the session setup with
        /// <c>STATUS_LOGON_FAILURE</c>.</returns>
        ValueTask<OpenCifsKerberosPrincipalMapping?> MapPrincipalAsync(OpenCifsKerberosPrincipalContext context, CancellationToken cancellationToken = default);
    }
}
