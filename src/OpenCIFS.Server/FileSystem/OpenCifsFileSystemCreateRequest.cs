namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// A CREATE the server asks a file system to perform, carrying the [MS-SMB2] 2.2.13 fields the file system needs
    /// to carry out the disposition.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Before calling <see cref="IOpenCifsFileSystem.CreateAsync" /> the server has already: validated and normalized
    /// <see cref="Path" />; looked the path up with <see cref="IOpenCifsFileSystem.LookupAsync" />; failed the request
    /// when the disposition and the existing entry disagree (STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    /// STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY); checked share access, delete-pending state, and oplocks or
    /// leases against every other open of the same file; and checked that the requested access allows the
    /// disposition.
    /// </para>
    /// <para>
    /// The file system must still apply the disposition atomically against its own namespace and return the matching
    /// status when the namespace changed in between (for example another node created the file first).
    /// </para>
    /// </remarks>
    public sealed class OpenCifsFileSystemCreateRequest
    {
        /// <summary>
        /// Share-relative path, using <c>\</c> separators, without a leading separator. An empty string addresses the
        /// share root. Components are never empty, <c>.</c>, or <c>..</c>.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null.</exception>
        public string Path
        {
            get
            {
                return _Path;
            }
            set
            {
                _Path = value ?? throw new ArgumentNullException(nameof(Path), "Path cannot be null.");
            }
        }

        /// <summary>
        /// Create disposition ([MS-SMB2] 2.2.13): FILE_SUPERSEDE, FILE_OPEN, FILE_CREATE, FILE_OPEN_IF,
        /// FILE_OVERWRITE, or FILE_OVERWRITE_IF. Directory requests only use FILE_CREATE, FILE_OPEN, and FILE_OPEN_IF.
        /// </summary>
        public Smb2CreateDisposition Disposition { get; set; } = Smb2CreateDisposition.Open;

        /// <summary>
        /// Create options as sent by the client ([MS-SMB2] 2.2.13), for example FILE_DIRECTORY_FILE,
        /// FILE_NON_DIRECTORY_FILE, FILE_DELETE_ON_CLOSE, FILE_WRITE_THROUGH, FILE_SEQUENTIAL_ONLY, and
        /// FILE_RANDOM_ACCESS. Delete-on-close is carried out by the server: when the last open of a delete-pending file
        /// closes, the server calls <see cref="IOpenCifsFileSystem.DeleteAsync" />. The remaining options are hints.
        /// </summary>
        public Smb2CreateOptions CreateOptions { get; set; } = Smb2CreateOptions.None;

        /// <summary>
        /// Whether the open targets a directory. Resolved by the server from FILE_DIRECTORY_FILE,
        /// FILE_NON_DIRECTORY_FILE, and the existing entry.
        /// </summary>
        public bool IsDirectory { get; set; }

        /// <summary>
        /// Desired access mask ([MS-SMB2] 2.2.13.1), as sent by the client.
        /// </summary>
        public uint DesiredAccess { get; set; }

        /// <summary>
        /// The access the server grants the open (Open.GrantedAccess, [MS-SMB2] 3.3.5.9): <see cref="DesiredAccess" />
        /// with generic rights mapped to specific rights and <c>MAXIMUM_ALLOWED</c> resolved against the tree connect's
        /// maximal access (the share authorizer's grant). The server has already checked it against the share; a file
        /// system that keeps per-file permissions checks it again (failing with <c>STATUS_ACCESS_DENIED</c>) and opens
        /// the file with at least this access. Default: <c>0</c> when the request is built outside the server.
        /// </summary>
        public uint GrantedAccess { get; set; }

        /// <summary>
        /// Share access ([MS-SMB2] 2.2.13). Informational: the server enforces share access itself.
        /// </summary>
        public uint ShareAccess { get; set; }

        /// <summary>
        /// Attributes to apply when the disposition creates, overwrites, or supersedes the file. The server has already
        /// reduced the client's value to the attributes a client may set and added FILE_ATTRIBUTE_ARCHIVE for files.
        /// </summary>
        public ProtocolFileAttributes FileAttributes { get; set; } = ProtocolFileAttributes.None;

        /// <summary>
        /// Requested initial allocation size in bytes, or <c>0</c> when the client did not ask for one. Minimum: <c>0</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is negative.</exception>
        public long AllocationSize
        {
            get
            {
                return _AllocationSize;
            }
            set
            {
                if (value < 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(AllocationSize), "AllocationSize cannot be negative.");
                }

                _AllocationSize = value;
            }
        }

        /// <summary>
        /// The security descriptor of the client's SMB2_CREATE_SD_BUFFER create context ([MS-SMB2] 3.3.5.9.2), in
        /// self-relative format and validated by the server, or <c>null</c> when there was none. Set only when the file
        /// system implements <see cref="IOpenCifsFileSystemSecurity" /> and the file did not exist when the server
        /// looked it up. A file system stores it on a file or directory it creates and ignores it when it opens an
        /// existing one; it may complete parts the descriptor leaves out (for example the owner) from its own defaults.
        /// When it is <c>null</c>, the file system assigns a new file its own initial descriptor ([MS-FSA] 2.1.5.1.1).
        /// </summary>
        public byte[]? SecurityDescriptor { get; set; }

        /// <summary>
        /// Time of the snapshot to open <see cref="Path" /> in, in UTC (<see cref="DateTimeKind.Utc" />), from the client's
        /// SMB2_CREATE_TIMEWARP_TOKEN create context ([MS-SMB2] 2.2.13.2.7, 3.3.5.9.4), or <c>null</c> for the live file.
        /// Set only when the file system sets <see cref="OpenCifsFileSystemCapabilities.SupportsPreviousVersions" /> and
        /// implements <see cref="IOpenCifsFileSystemPreviousVersions" />. The server has then found the path in the
        /// snapshot, <see cref="Disposition" /> is FILE_OPEN or FILE_OPEN_IF, and FILE_DELETE_ON_CLOSE is not set. The
        /// requested access may include write rights, as it may on a Windows snapshot: the server fails the writes itself,
        /// and a file system that rather refuses the open returns <c>STATUS_ACCESS_DENIED</c>. When the snapshot is gone
        /// by now, return <c>STATUS_OBJECT_NAME_NOT_FOUND</c>.
        /// </summary>
        public DateTime? SnapshotTimestampUtc { get; set; }

        private string _Path = string.Empty;
        private long _AllocationSize;
    }
}
