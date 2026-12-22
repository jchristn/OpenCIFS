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
    /// The identity fields describe the authenticated SMB session as the server knows it today (account name and
    /// domain from NTLM or the guest/anonymous decision). They are deliberately plain values so that a richer security
    /// principal can be added later without changing the file-system contract.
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
            bool isEncrypted)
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
        }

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
        /// Whether the request was signed.
        /// </summary>
        public bool IsSigned { get; }

        /// <summary>
        /// Whether the request was encrypted.
        /// </summary>
        public bool IsEncrypted { get; }
    }
}
