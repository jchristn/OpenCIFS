namespace OpenCIFS.Server
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Context passed to tree-connect callbacks before the tree is accepted.
    /// </summary>
    public sealed class OpenCifsServerTreeConnectContext
    {
        /// <summary>
        /// Session identifier from the SMB2 header.
        /// </summary>
        public ulong SessionId { get; set; }

        /// <summary>
        /// Connected share name.
        /// </summary>
        public string ShareName { get; set; } = string.Empty;

        /// <summary>
        /// Local directory behind the share when it is served by an <see cref="OpenCifsServerLocalFileSystem" />;
        /// otherwise <c>null</c>.
        /// Default value: <c>null</c>.
        /// </summary>
        public string? ShareRootPath { get; set; }

        /// <summary>
        /// Parsed SMB2 tree-connect request body.
        /// </summary>
        public Smb2TreeConnectRequest Request { get; set; } = new Smb2TreeConnectRequest();

        /// <summary>
        /// Identity of the session: user, domain, guest and anonymous flags, authentication mechanism, and whether the
        /// session has a session key. Set by the server for every callback invocation; <c>null</c> only when the
        /// context is constructed by application code.
        /// </summary>
        public OpenCifsServerSessionIdentity? Identity { get; set; }
    }
}
