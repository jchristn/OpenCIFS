namespace OpenCIFS.Server
{
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Host-supplied share authorization: the <c>Share.ConnectSecurity</c> and <c>Share.FileSecurity</c> policy of
    /// [MS-SMB2] 3.3.1.6, evaluated at TREE_CONNECT.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The server calls the authorizer once for every TREE_CONNECT to a disk share, after the share is found and before
    /// the tree connect is created ([MS-SMB2] 3.3.5.7). A denial fails the TREE_CONNECT with
    /// <c>STATUS_ACCESS_DENIED</c>. A grant names the access mask the session holds on the share; the server returns it
    /// as <c>MaximalAccess</c> in the TREE_CONNECT response and keeps it as <c>TreeConnect.MaximalAccess</c>. Every
    /// CREATE on the tree connect is checked against it ([MS-SMB2] 3.3.5.9), and every later command is checked against
    /// the access the CREATE granted (<c>Open.GrantedAccess</c>). The IPC$ share is not passed to the authorizer.
    /// </para>
    /// <para>
    /// The share check is the outer bound. A file system can refuse more per file (an ACL of its own) by failing the
    /// call with <c>STATUS_ACCESS_DENIED</c>; it receives the caller's identity in every
    /// <see cref="OpenCifsServerCallerContext" />.
    /// </para>
    /// <para>
    /// Implementations must be thread safe: the direct-TCP server calls the authorizer from many connections at once.
    /// An exception other than <see cref="System.OperationCanceledException" /> for the server's own token denies the
    /// tree connect (fail closed) and is reported to the diagnostic logger.
    /// </para>
    /// </remarks>
    public interface IOpenCifsShareAuthorizer
    {
        /// <summary>
        /// Decide whether a session may connect to a share, and with which access.
        /// </summary>
        /// <param name="request">The share and the session's identity. Never <c>null</c>.</param>
        /// <param name="cancellationToken">Cancellation token; signalled when the connection or server stops.</param>
        /// <returns>The decision. A <c>null</c> result denies the tree connect.</returns>
        ValueTask<OpenCifsShareAuthorizationResult> AuthorizeAsync(OpenCifsShareAuthorizationRequest request, CancellationToken cancellationToken = default);
    }
}
