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
            : this(shareName, fileSystem, null)
        {
        }

        /// <summary>
        /// Initialize a share definition with its own authorization policy.
        /// </summary>
        /// <param name="shareName">Share name exposed to SMB clients (case-insensitive).</param>
        /// <param name="fileSystem">File system that stores the share.</param>
        /// <param name="authorizer">
        /// Share authorization consulted at every TREE_CONNECT ([MS-SMB2] 3.3.5.7), or <c>null</c> to use
        /// <see cref="OpenCifsServerOptions.ShareAuthorizer" />.
        /// </param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="shareName" /> is null or whitespace or <paramref name="fileSystem" /> is null.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="shareName" /> contains a path separator.</exception>
        public OpenCifsServerShare(string shareName, IOpenCifsFileSystem fileSystem, IOpenCifsShareAuthorizer? authorizer)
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
            Authorizer = authorizer;
        }

        /// <summary>
        /// Share name exposed to SMB clients.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// File system that stores the share.
        /// </summary>
        public IOpenCifsFileSystem FileSystem { get; }

        /// <summary>
        /// Share authorization for this share, or <c>null</c> when the server's
        /// <see cref="OpenCifsServerOptions.ShareAuthorizer" /> applies. Default: <c>null</c>.
        /// </summary>
        public IOpenCifsShareAuthorizer? Authorizer { get; }
    }
}
