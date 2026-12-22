namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// A disk share definition: the name SMB clients connect to and the <see cref="IOpenCifsFileSystem" /> that stores
    /// its files.
    /// </summary>
    /// <remarks>
    /// The file-system instance is shared, not copied: every connection of a server (and every host registered with
    /// the same <see cref="OpenCifsServerSharedState" />) must use the same instance so that file identity, timestamps,
    /// and cached state agree. Thread safety: immutable.
    /// </remarks>
    public sealed class OpenCifsServerShare
    {
        /// <summary>
        /// Initialize a share definition.
        /// </summary>
        /// <param name="shareName">Share name exposed to SMB clients (case-insensitive).</param>
        /// <param name="fileSystem">File system that stores the share.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="shareName" /> is null or whitespace or <paramref name="fileSystem" /> is null.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="shareName" /> contains a path separator.</exception>
        public OpenCifsServerShare(string shareName, IOpenCifsFileSystem fileSystem)
        {
            if (string.IsNullOrWhiteSpace(shareName))
            {
                throw new ArgumentNullException(nameof(shareName), "ShareName cannot be null or whitespace.");
            }

            if (shareName.IndexOfAny(new char[] { '\\', '/' }) >= 0)
            {
                throw new ArgumentException("ShareName cannot contain path separators.", nameof(shareName));
            }

            ArgumentNullException.ThrowIfNull(fileSystem);
            ShareName = shareName;
            FileSystem = fileSystem;
        }

        /// <summary>
        /// Share name exposed to SMB clients.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// File system that stores the share.
        /// </summary>
        public IOpenCifsFileSystem FileSystem { get; }
    }
}
