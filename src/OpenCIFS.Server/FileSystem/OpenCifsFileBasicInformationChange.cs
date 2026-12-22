namespace OpenCIFS.Server
{
    using System;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// A change to FileBasicInformation ([MS-FSCC] 2.4.7) the server asks a file system to apply. A <c>null</c> member
    /// means "leave unchanged".
    /// </summary>
    /// <remarks>
    /// The server translates the special time values of [MS-FSCC] 2.4.7 before calling the file system: <c>0</c>
    /// becomes <c>null</c>, <c>-1</c> suspends the corresponding automatic updates for the calling handle (the server
    /// then stops asking for them through <see cref="OpenCifsFileTimestampUpdates" />), and <c>-2</c> resumes them.
    /// Only concrete values reach the file system. The server also computes the ChangeTime that results from the
    /// change, so a file system stores exactly what it is given.
    /// </remarks>
    public sealed class OpenCifsFileBasicInformationChange
    {
        /// <summary>
        /// New creation time in UTC, or <c>null</c> to leave it unchanged.
        /// </summary>
        public DateTime? CreationTimeUtc { get; set; }

        /// <summary>
        /// New last access time in UTC, or <c>null</c> to leave it unchanged.
        /// </summary>
        public DateTime? LastAccessTimeUtc { get; set; }

        /// <summary>
        /// New last write time in UTC, or <c>null</c> to leave it unchanged.
        /// </summary>
        public DateTime? LastWriteTimeUtc { get; set; }

        /// <summary>
        /// New change time in UTC, or <c>null</c> to leave it unchanged.
        /// </summary>
        public DateTime? ChangeTimeUtc { get; set; }

        /// <summary>
        /// New file attributes, or <c>null</c> to leave them unchanged. Never includes FILE_ATTRIBUTE_DIRECTORY or
        /// FILE_ATTRIBUTE_NORMAL; an empty set clears every settable attribute.
        /// </summary>
        public ProtocolFileAttributes? FileAttributes { get; set; }

        /// <summary>
        /// Whether the change sets nothing.
        /// </summary>
        public bool IsEmpty
        {
            get
            {
                return !CreationTimeUtc.HasValue &&
                    !LastAccessTimeUtc.HasValue &&
                    !LastWriteTimeUtc.HasValue &&
                    !ChangeTimeUtc.HasValue &&
                    !FileAttributes.HasValue;
            }
        }
    }
}
