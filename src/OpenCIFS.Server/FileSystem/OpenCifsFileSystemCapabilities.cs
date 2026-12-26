namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Capabilities a file system declares to the server. The server reports them to clients in
    /// FileFsAttributeInformation ([MS-FSCC] 2.5.1) and uses them to decide how it matches names.
    /// </summary>
    /// <remarks>
    /// Declare the capabilities once, when the file system is constructed; the server reads them on every request and
    /// expects them not to change while the file system is registered.
    /// </remarks>
    public sealed class OpenCifsFileSystemCapabilities
    {
        /// <summary>
        /// Whether name lookups distinguish case. When <c>false</c> (the default) the server matches names, wildcard
        /// expressions, lease file names, and change-notify paths case-insensitively and does not report
        /// FILE_CASE_SENSITIVE_SEARCH; when <c>true</c> it matches ordinally and reports FILE_CASE_SENSITIVE_SEARCH.
        /// </summary>
        public bool IsCaseSensitive { get; set; }

        /// <summary>
        /// Whether the file system preserves the case of names as created. Reported as FILE_CASE_PRESERVED_NAMES.
        /// Default: <c>true</c>.
        /// </summary>
        public bool PreservesCase { get; set; } = true;

        /// <summary>
        /// Whether names are stored as Unicode. Reported as FILE_UNICODE_ON_DISK. Default: <c>true</c>.
        /// </summary>
        public bool SupportsUnicodeNames { get; set; } = true;

        /// <summary>
        /// Whether named streams are supported. Reported as FILE_NAMED_STREAMS. Default: <c>false</c>.
        /// The server does not route named-stream opens to the file system today.
        /// </summary>
        public bool SupportsNamedStreams { get; set; }

        /// <summary>
        /// Whether file identifiers can be used to open files. Reported as FILE_SUPPORTS_OPEN_BY_FILE_ID.
        /// Default: <c>false</c>.
        /// </summary>
        public bool SupportsOpenByFileId { get; set; }

        /// <summary>
        /// Whether byte-range locks may be granted on the share. Default: <c>true</c>. Locks are enforced by the server.
        /// </summary>
        public bool SupportsLocking { get; set; } = true;

        /// <summary>
        /// Whether change notifications may be requested on the share. Default: <c>true</c>. Notifications are raised
        /// by the server for changes made through SMB; changes made outside the server are not observed.
        /// </summary>
        public bool SupportsNotifications { get; set; } = true;

        /// <summary>
        /// Whether the file system offers read-only snapshots of the share as previous versions. Default: <c>false</c>,
        /// which fails every open of a previous version with STATUS_OBJECT_NAME_NOT_FOUND and lists none. When
        /// <c>true</c>, the file system must implement <see cref="IOpenCifsFileSystemPreviousVersions" />; without it the
        /// server answers as for <c>false</c>.
        /// </summary>
        public bool SupportsPreviousVersions { get; set; }

        /// <summary>
        /// File-system name reported in FileFsAttributeInformation, for example <c>NTFS</c>. Default: <c>NTFS</c>.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null or whitespace.</exception>
        public string FileSystemName
        {
            get
            {
                return _FileSystemName;
            }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(FileSystemName), "FileSystemName cannot be null or whitespace.");
                }

                _FileSystemName = value;
            }
        }

        /// <summary>
        /// Maximum length, in characters, of one path component. Reported in FileFsAttributeInformation.
        /// Default: <c>255</c>. Minimum: <c>1</c>. Maximum: <c>32767</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumComponentNameLength
        {
            get
            {
                return _MaximumComponentNameLength;
            }
            set
            {
                if (value < 1 || value > 32767)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumComponentNameLength), "MaximumComponentNameLength must be between 1 and 32767.");
                }

                _MaximumComponentNameLength = value;
            }
        }

        /// <summary>
        /// The cluster size the server rounds every reported AllocationSize up to ([MS-FSA] 2.1.5.4 BlockAlign), in
        /// bytes. It should equal <see cref="OpenCifsFileSystemVolumeInformation.BytesPerSector" /> times
        /// <see cref="OpenCifsFileSystemVolumeInformation.SectorsPerAllocationUnit" />.
        /// Default: <c>4096</c>. Must be a power of two from <c>512</c> to <c>2097152</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is not a power of two in range.</exception>
        public uint ClusterSize
        {
            get
            {
                return _ClusterSize;
            }
            set
            {
                if (value < 512 || value > 2097152 || (value & (value - 1)) != 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(ClusterSize), "ClusterSize must be a power of two from 512 to 2097152.");
                }

                _ClusterSize = value;
            }
        }

        /// <summary>
        /// Create a copy of the capabilities.
        /// </summary>
        /// <returns>An independent copy.</returns>
        public OpenCifsFileSystemCapabilities Clone()
        {
            return new OpenCifsFileSystemCapabilities
            {
                IsCaseSensitive = IsCaseSensitive,
                PreservesCase = PreservesCase,
                SupportsUnicodeNames = SupportsUnicodeNames,
                SupportsNamedStreams = SupportsNamedStreams,
                SupportsOpenByFileId = SupportsOpenByFileId,
                SupportsLocking = SupportsLocking,
                SupportsNotifications = SupportsNotifications,
                SupportsPreviousVersions = SupportsPreviousVersions,
                FileSystemName = FileSystemName,
                MaximumComponentNameLength = MaximumComponentNameLength,
                ClusterSize = ClusterSize
            };
        }

        /// <summary>
        /// The default <see cref="ClusterSize" />: 4096 bytes.
        /// </summary>
        public const uint DefaultClusterSize = 4096;

        private uint _ClusterSize = DefaultClusterSize;
        private string _FileSystemName = "NTFS";
        private int _MaximumComponentNameLength = 255;
    }
}
