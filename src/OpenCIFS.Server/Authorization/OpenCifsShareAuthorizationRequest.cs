namespace OpenCIFS.Server
{
    using System;
    using System.Net;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The input of <see cref="IOpenCifsShareAuthorizer.AuthorizeAsync(OpenCifsShareAuthorizationRequest, System.Threading.CancellationToken)" />:
    /// the share being connected to and who is connecting.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsShareAuthorizationRequest
    {
        /// <summary>
        /// Initialize an authorization request.
        /// </summary>
        /// <param name="shareName">Name of the share as registered (case preserved).</param>
        /// <param name="identity">Identity of the session issuing the TREE_CONNECT.</param>
        /// <param name="clientEndPoint">Remote endpoint of the connection, or <c>null</c> for in-process hosts.</param>
        /// <param name="dialect">Negotiated dialect, or <c>null</c> when none is negotiated (in-process hosts).</param>
        /// <param name="isSigned">Whether the TREE_CONNECT request was signed.</param>
        /// <param name="isEncrypted">Whether the TREE_CONNECT request arrived encrypted.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="shareName" /> or <paramref name="identity" /> is null.</exception>
        public OpenCifsShareAuthorizationRequest(
            string shareName,
            OpenCifsServerSessionIdentity identity,
            IPEndPoint? clientEndPoint,
            SmbDialect? dialect,
            bool isSigned,
            bool isEncrypted)
        {
            ShareName = shareName ?? throw new ArgumentNullException(nameof(shareName), "ShareName cannot be null.");
            Identity = identity ?? throw new ArgumentNullException(nameof(identity), "Identity cannot be null.");
            ClientEndPoint = clientEndPoint;
            Dialect = dialect;
            IsSigned = isSigned;
            IsEncrypted = isEncrypted;
        }

        /// <summary>
        /// Name of the share as registered.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// Identity of the session: user, domain, guest and anonymous state, authentication mechanism, and the
        /// credential resolver's principal. NTLM carries no group SIDs, so a host that authorizes by group maps
        /// <see cref="OpenCifsServerSessionIdentity.Principal" /> or the user name to its own groups.
        /// </summary>
        public OpenCifsServerSessionIdentity Identity { get; }

        /// <summary>
        /// Remote endpoint of the connection, or <c>null</c> for in-process hosts.
        /// </summary>
        public IPEndPoint? ClientEndPoint { get; }

        /// <summary>
        /// Negotiated dialect, or <c>null</c> when none is negotiated.
        /// </summary>
        public SmbDialect? Dialect { get; }

        /// <summary>
        /// Whether the TREE_CONNECT request was signed.
        /// </summary>
        public bool IsSigned { get; }

        /// <summary>
        /// Whether the TREE_CONNECT request arrived encrypted.
        /// </summary>
        public bool IsEncrypted { get; }
    }
}
