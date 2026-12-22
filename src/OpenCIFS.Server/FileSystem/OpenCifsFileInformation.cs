namespace OpenCIFS.Server
{
    using System;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// Metadata of one file or directory as reported by an <see cref="IOpenCifsFileSystem" />. The server builds
    /// FileBasicInformation, FileStandardInformation, FileNetworkOpenInformation, FileAttributeTagInformation,
    /// FileInternalInformation, the CREATE and CLOSE response fields, and every directory-enumeration entry from it.
    /// </summary>
    /// <remarks>
    /// Timestamps are UTC <see cref="DateTime" /> values; the server converts them to FILETIME losslessly (both use
    /// 100-nanosecond ticks). A value before 1601-01-01 is reported as zero.
    /// </remarks>
    public sealed class OpenCifsFileInformation
    {
        /// <summary>
        /// Stable 64-bit file identifier ([MS-FSCC] 2.4.20). Must be unique within the file system, must not change
        /// across renames, and must equal <see cref="IOpenCifsFileHandle.FileId" /> for every handle to the file.
        /// </summary>
        public ulong FileId { get; set; }

        /// <summary>
        /// Whether the entry is a directory.
        /// </summary>
        public bool IsDirectory { get; set; }

        /// <summary>
        /// File attributes ([MS-FSCC] 2.6). The server adds FILE_ATTRIBUTE_DIRECTORY for directories and reports
        /// FILE_ATTRIBUTE_NORMAL when no attribute is set, so a file system may leave this as
        /// <see cref="ProtocolFileAttributes.None" />.
        /// </summary>
        public ProtocolFileAttributes FileAttributes { get; set; } = ProtocolFileAttributes.None;

        /// <summary>
        /// Creation time in UTC.
        /// </summary>
        public DateTime CreationTimeUtc { get; set; }

        /// <summary>
        /// Last access time in UTC.
        /// </summary>
        public DateTime LastAccessTimeUtc { get; set; }

        /// <summary>
        /// Last write (modification) time in UTC.
        /// </summary>
        public DateTime LastWriteTimeUtc { get; set; }

        /// <summary>
        /// Last change (metadata or data) time in UTC.
        /// </summary>
        public DateTime ChangeTimeUtc { get; set; }

        /// <summary>
        /// Logical size in bytes. Zero for directories. Minimum: <c>0</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is negative.</exception>
        public long EndOfFile
        {
            get
            {
                return _EndOfFile;
            }
            set
            {
                if (value < 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(EndOfFile), "EndOfFile cannot be negative.");
                }

                _EndOfFile = value;
            }
        }

        /// <summary>
        /// Allocated size in bytes. The server reports at least <see cref="EndOfFile" />. Minimum: <c>0</c>.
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
        /// Number of hard links. Default: <c>1</c>.
        /// </summary>
        public uint NumberOfLinks { get; set; } = 1;

        /// <summary>
        /// Reparse tag reported in FileAttributeTagInformation ([MS-FSCC] 2.4.6) when the entry is a reparse point.
        /// Default: <c>0</c>.
        /// </summary>
        public uint ReparseTag { get; set; }

        /// <summary>
        /// Create a copy of this information.
        /// </summary>
        /// <returns>An independent copy.</returns>
        public OpenCifsFileInformation Clone()
        {
            return new OpenCifsFileInformation
            {
                FileId = FileId,
                IsDirectory = IsDirectory,
                FileAttributes = FileAttributes,
                CreationTimeUtc = CreationTimeUtc,
                LastAccessTimeUtc = LastAccessTimeUtc,
                LastWriteTimeUtc = LastWriteTimeUtc,
                ChangeTimeUtc = ChangeTimeUtc,
                EndOfFile = EndOfFile,
                AllocationSize = AllocationSize,
                NumberOfLinks = NumberOfLinks,
                ReparseTag = ReparseTag
            };
        }

        private long _EndOfFile;
        private long _AllocationSize;
    }
}
