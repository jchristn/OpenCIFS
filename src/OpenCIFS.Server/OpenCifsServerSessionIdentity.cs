namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Who an SMB session belongs to and what security it carries.
    /// </summary>
    /// <remarks>
    /// Passed to the authenticated-session and tree-connect callbacks and available from
    /// <see cref="OpenCifsServerHost.TryGetSessionIdentity(ulong, out OpenCifsServerSessionIdentity?)" />, so a storage
    /// layer can build its per-request caller context. Instances are immutable and thread safe.
    /// </remarks>
    public sealed class OpenCifsServerSessionIdentity
    {
        /// <summary>
        /// Initialize a session identity.
        /// </summary>
        /// <param name="sessionId">SMB2 session identifier.</param>
        /// <param name="userName">User name as authenticated; empty for an anonymous session.</param>
        /// <param name="userDomain">Domain as sent by the client; may be empty.</param>
        /// <param name="workstation">Client workstation name; may be empty.</param>
        /// <param name="isGuest">Whether the session is a guest session (<c>SMB2_SESSION_FLAG_IS_GUEST</c>).</param>
        /// <param name="isAnonymous">Whether the session is anonymous (<c>SMB2_SESSION_FLAG_IS_NULL</c>).</param>
        /// <param name="authenticationMechanism">Mechanism that established the session.</param>
        /// <param name="hasSessionKey">Whether the session has a session key, and so can sign and encrypt.</param>
        /// <param name="principal">Optional host-defined principal from the resolved credential.</param>
        /// <exception cref="ArgumentNullException">Thrown when a string argument other than <paramref name="principal" /> is null.</exception>
        public OpenCifsServerSessionIdentity(
            ulong sessionId,
            string userName,
            string userDomain,
            string workstation,
            bool isGuest,
            bool isAnonymous,
            OpenCifsServerAuthenticationMechanism authenticationMechanism,
            bool hasSessionKey,
            string? principal)
        {
            SessionId = sessionId;
            UserName = userName ?? throw new ArgumentNullException(nameof(userName), "UserName cannot be null.");
            UserDomain = userDomain ?? throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            Workstation = workstation ?? throw new ArgumentNullException(nameof(workstation), "Workstation cannot be null.");
            IsGuest = isGuest;
            IsAnonymous = isAnonymous;
            AuthenticationMechanism = authenticationMechanism;
            HasSessionKey = hasSessionKey;
            Principal = principal;
        }

        /// <summary>
        /// SMB2 session identifier.
        /// </summary>
        public ulong SessionId { get; }

        /// <summary>
        /// User name as authenticated; empty for an anonymous session. For a guest session this is the name the client sent.
        /// </summary>
        public string UserName { get; }

        /// <summary>
        /// Domain as sent by the client; may be empty.
        /// </summary>
        public string UserDomain { get; }

        /// <summary>
        /// Client workstation name from the AUTHENTICATE message; may be empty.
        /// </summary>
        public string Workstation { get; }

        /// <summary>
        /// Whether the session is a guest session (<c>SMB2_SESSION_FLAG_IS_GUEST</c>).
        /// </summary>
        public bool IsGuest { get; }

        /// <summary>
        /// Whether the session is anonymous (<c>SMB2_SESSION_FLAG_IS_NULL</c>).
        /// </summary>
        public bool IsAnonymous { get; }

        /// <summary>
        /// Mechanism that established the session.
        /// </summary>
        public OpenCifsServerAuthenticationMechanism AuthenticationMechanism { get; }

        /// <summary>
        /// Whether the session has a session key. Guest and anonymous sessions have none, so they can neither sign nor encrypt.
        /// </summary>
        public bool HasSessionKey { get; }

        /// <summary>
        /// Optional host-defined principal from <see cref="OpenCifsServerCredential.Principal" />; <c>null</c> otherwise.
        /// </summary>
        public string? Principal { get; }
    }
}
