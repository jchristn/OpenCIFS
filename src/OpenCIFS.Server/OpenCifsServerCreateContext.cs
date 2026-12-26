namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Context passed to create callbacks before the fixed filesystem create path runs.
    /// </summary>
    public sealed class OpenCifsServerCreateContext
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
        /// Connected share name.
        /// </summary>
        public string ShareName { get; set; } = string.Empty;

        /// <summary>
        /// Share-relative path of the target, using backslash separators; empty for the share root.
        /// Default value: empty.
        /// </summary>
        public string Path { get; set; } = string.Empty;

        /// <summary>
        /// Time of the snapshot the client opens the path in (its SMB2_CREATE_TIMEWARP_TOKEN context), in UTC, or
        /// <c>null</c> for the live file. See <see cref="IOpenCifsFileSystemPreviousVersions" />.
        /// </summary>
        public DateTime? SnapshotTimestampUtc { get; set; }

        /// <summary>
        /// Parsed SMB2 create request body.
        /// </summary>
        public Smb2CreateRequest Request { get; set; } = new Smb2CreateRequest();
    }
}
