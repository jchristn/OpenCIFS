namespace OpenCIFS.Server
{
    using System;
    using System.Net;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Identity and transport facts about the SMB request on whose behalf the server calls an
    /// <see cref="IOpenCifsFileSystem" />. The server builds a new instance for every call; file systems may keep a
    /// reference for the duration of the call but must not mutate it.
    /// </summary>
    /// <remarks>
    /// The identity fields come from the session's <see cref="OpenCifsServerSessionIdentity" /> (user, domain,
    /// guest or anonymous state, authentication mechanism and the credential resolver's principal). The signed and
    /// encrypted flags describe the request being served, not the session's policy.
    /// Thread safety: instances are immutable after construction by the server and are safe to read from any thread.
    /// </remarks>
    public sealed class OpenCifsServerCallerContext
    {
        /// <summary>
        /// Initialize a caller context.
        /// </summary>
        /// <param name="sessionId">SMB2 session identifier, or <c>0</c> for internal maintenance calls with no session.</param>
        /// <param name="treeId">SMB2 tree identifier, or <c>0</c> when the call is not tied to a tree connect.</param>
        /// <param name="shareName">Share name the request targets; never null, may be empty for internal calls.</param>
        /// <param name="userName">Authenticated user name; empty for anonymous sessions.</param>
        /// <param name="userDomain">Authenticated user domain; empty when unknown.</param>
        /// <param name="isGuest">Whether the session was authenticated as guest.</param>
        /// <param name="isAnonymous">Whether the session is anonymous (null session).</param>
        /// <param name="clientEndPoint">Remote client endpoint when known; <c>null</c> for in-process hosts.</param>
        /// <param name="dialect">Negotiated SMB dialect, or <c>null</c> before negotiation.</param>
        /// <param name="isSigned">Whether the request carried a valid SMB2 signature.</param>
        /// <param name="isEncrypted">Whether the request arrived inside an SMB3 transform (encrypted) packet.</param>
        /// <param name="authenticationMechanism">Mechanism that authenticated the session, or <c>null</c> when there is no authenticated session (default).</param>
        /// <param name="identity">The session identity, or <c>null</c> when there is no authenticated session (default).</param>
        /// <param name="shareMaximalAccess">The tree connect's maximal access from the share authorizer, or <c>null</c> when the call is not tied to a tree connect (default).</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="shareName" />, <paramref name="userName" />, or <paramref name="userDomain" /> is null.</exception>
        public OpenCifsServerCallerContext(
            ulong sessionId,
            uint treeId,
            string shareName,
            string userName,
            string userDomain,
            bool isGuest,
            bool isAnonymous,
            IPEndPoint? clientEndPoint,
            SmbDialect? dialect,
            bool isSigned,
            bool isEncrypted,
            OpenCifsServerAuthenticationMechanism? authenticationMechanism = null,
            OpenCifsServerSessionIdentity? identity = null,
            uint? shareMaximalAccess = null)
        {
            ArgumentNullException.ThrowIfNull(shareName);
            ArgumentNullException.ThrowIfNull(userName);
            ArgumentNullException.ThrowIfNull(userDomain);
            SessionId = sessionId;
            TreeId = treeId;
            ShareName = shareName;
            UserName = userName;
            UserDomain = userDomain;
            IsGuest = isGuest;
            IsAnonymous = isAnonymous;
            ClientEndPoint = clientEndPoint;
            Dialect = dialect;
            IsSigned = isSigned;
            IsEncrypted = isEncrypted;
            AuthenticationMechanism = authenticationMechanism;
            Identity = identity;
            ShareMaximalAccess = shareMaximalAccess;
        }

        /// <summary>
        /// The access the share authorizer granted this session on the share (TreeConnect.MaximalAccess,
        /// [MS-SMB2] 3.3.5.7), or <c>null</c> when the call is not tied to a tree connect. The server has already
        /// limited every open to it; a file system that keeps per-file permissions applies them on top.
        /// </summary>
        public uint? ShareMaximalAccess { get; }

        /// <summary>
        /// SMB2 session identifier, or <c>0</c> for internal maintenance calls (for example releasing an expired
        /// durable handle) that run without a session.
        /// </summary>
        public ulong SessionId { get; }

        /// <summary>
        /// SMB2 tree identifier, or <c>0</c> when the call is not tied to a tree connect.
        /// </summary>
        public uint TreeId { get; }

        /// <summary>
        /// Name of the share the request targets. Never null.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// Authenticated user name. Empty for anonymous sessions. Never null.
        /// </summary>
        public string UserName { get; }

        /// <summary>
        /// Authenticated user domain. Empty when unknown. Never null.
        /// </summary>
        public string UserDomain { get; }

        /// <summary>
        /// Whether the session was authenticated as guest.
        /// </summary>
        public bool IsGuest { get; }

        /// <summary>
        /// Whether the session is anonymous (an NTLM null session).
        /// </summary>
        public bool IsAnonymous { get; }

        /// <summary>
        /// Remote endpoint of the client connection, or <c>null</c> when the host was driven in process.
        /// </summary>
        public IPEndPoint? ClientEndPoint { get; }

        /// <summary>
        /// Negotiated SMB dialect for the connection, or <c>null</c> before negotiation completed.
        /// </summary>
        public SmbDialect? Dialect { get; }

        /// <summary>
        /// Whether the request carried an SMB2 signature the server verified ([MS-SMB2] 3.3.5.2.4). An encrypted
        /// request is not signed.
        /// </summary>
        public bool IsSigned { get; }

        /// <summary>
        /// Whether the request arrived inside an SMB2 TRANSFORM_HEADER and was decrypted ([MS-SMB2] 3.3.5.2.1.1).
        /// </summary>
        public bool IsEncrypted { get; }

        /// <summary>
        /// Mechanism that authenticated the session, or <c>null</c> when the call has no authenticated session.
        /// </summary>
        public OpenCifsServerAuthenticationMechanism? AuthenticationMechanism { get; }

        /// <summary>
        /// The session identity (including workstation and the credential resolver's principal), or <c>null</c> when
        /// the call has no authenticated session.
        /// </summary>
        public OpenCifsServerSessionIdentity? Identity { get; }
    }
}
