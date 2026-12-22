namespace OpenCIFS.Server
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Context passed to IOCTL callbacks before the fixed handler runs.
    /// </summary>
    public sealed class OpenCifsServerIoctlContext
    {
        /// <summary>
        /// Session identifier from the SMB2 header.
        /// </summary>
        public ulong SessionId { get; set; }

        /// <summary>
        /// Tree identifier from the SMB2 header.
        /// </summary>
        public uint TreeId { get; set; }

        /// <summary>
        /// Share name when the request is open-scoped.
        /// </summary>
        public string? ShareName { get; set; }

        /// <summary>
        /// Share-relative path of the target, using backslash separators; empty for the share root. <c>null</c> when the request has no open.
        /// Default value: <c>null</c>.
        /// </summary>
        public string? Path { get; set; }

        /// <summary>
        /// Parsed SMB2 IOCTL request body.
        /// </summary>
        public Smb2IoctlRequest Request { get; set; } = new Smb2IoctlRequest();
    }
}
