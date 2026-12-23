namespace OpenCIFS.Server
{
    using System;
    using System.IO;

    /// <summary>
    /// Builder for a single share registration on the primary OpenCIFS server surface. Select exactly one file system.
    /// </summary>
    public sealed class OpenCifsServerShareBuilder
    {
        internal OpenCifsServerShareBuilder(string shareName)
        {
            if (string.IsNullOrWhiteSpace(shareName))
            {
                throw new ArgumentNullException(nameof(shareName), "ShareName cannot be null or whitespace.");
            }

            ShareName = shareName;
        }

        /// <summary>
        /// Share name.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// Serve a local directory through <see cref="OpenCifsServerLocalFileSystem" />. The directory is resolved now
        /// and opened (and created, when allowed) when the server definition is built.
        /// </summary>
        /// <param name="rootPath">Backing directory.</param>
        /// <param name="createRootIfMissing">Whether the root should be created automatically. Default: <c>true</c>.</param>
        /// <returns>The current share builder.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="rootPath" /> is null or whitespace.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="rootPath" /> cannot be resolved.</exception>
        public OpenCifsServerShareBuilder UseLocalFileSystem(string rootPath, bool createRootIfMissing = true)
        {
            if (string.IsNullOrWhiteSpace(rootPath))
            {
                throw new ArgumentNullException(nameof(rootPath), "RootPath cannot be null or whitespace.");
            }

            string resolvedRootPath;

            try
            {
                resolvedRootPath = Path.GetFullPath(rootPath);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                throw new ArgumentException("RootPath could not be resolved to a filesystem location.", nameof(rootPath), exception);
            }

            _Registration = new OpenCifsServerShareRegistration(
                ShareName,
                () => new OpenCifsServerLocalFileSystem(resolvedRootPath, createRootIfMissing),
                OpenCifsServerShareInfo.ForLocalRoot(ShareName, resolvedRootPath, createRootIfMissing, isImplicitOptionsShare: false));
            return this;
        }

        /// <summary>
        /// Serve an empty <see cref="OpenCifsServerInMemoryFileSystem" /> created when the server definition is built.
        /// </summary>
        /// <param name="isCaseSensitive">Whether names are case-sensitive. Default: <c>false</c>.</param>
        /// <param name="capacityBytes">Capacity in bytes. Default: 1 GiB. Minimum: 1 MiB.</param>
        /// <returns>The current share builder.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="capacityBytes" /> is below 1 MiB.</exception>
        public OpenCifsServerShareBuilder UseInMemoryFileSystem(bool isCaseSensitive = false, long capacityBytes = 1024L * 1024L * 1024L)
        {
            OpenCifsServerInMemoryFileSystem prototype = new OpenCifsServerInMemoryFileSystem(isCaseSensitive, capacityBytes);
            return UseFileSystem(prototype);
        }

        /// <summary>
        /// Serve a host-supplied file system. The instance is used as is by every host of the built server.
        /// </summary>
        /// <param name="fileSystem">File system.</param>
        /// <returns>The current share builder.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        public OpenCifsServerShareBuilder UseFileSystem(IOpenCifsFileSystem fileSystem)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);
            _Registration = new OpenCifsServerShareRegistration(
                ShareName,
                () => fileSystem,
                OpenCifsServerShareInfo.ForFileSystem(ShareName, fileSystem, isImplicitOptionsShare: false));
            return this;
        }

        /// <summary>
        /// Use <paramref name="authorizer" /> for this share's TREE_CONNECT authorization ([MS-SMB2] 3.3.5.7) instead of
        /// <see cref="OpenCifsServerOptions.ShareAuthorizer" />. May be called before or after the file system is
        /// selected.
        /// </summary>
        /// <param name="authorizer">Share authorizer, or <c>null</c> to fall back to the server's.</param>
        /// <returns>The current share builder.</returns>
        public OpenCifsServerShareBuilder WithAuthorizer(IOpenCifsShareAuthorizer? authorizer)
        {
            _Authorizer = authorizer;
            return this;
        }

        /// <summary>
        /// Make the share read-only: <see cref="OpenCifsShareAccessPolicy.ReadOnly" /> (authenticated users and guests
        /// read-only, anonymous sessions denied).
        /// </summary>
        /// <returns>The current share builder.</returns>
        public OpenCifsServerShareBuilder ReadOnly()
        {
            return WithAuthorizer(OpenCifsShareAccessPolicy.ReadOnly);
        }

        internal OpenCifsServerShareRegistration Build()
        {
            if (_Registration == null)
            {
                throw new OpenCifsServerConfigurationException("A share registration must select a file system before it can be built.");
            }

            return _Authorizer == null
                ? _Registration
                : new OpenCifsServerShareRegistration(_Registration.ShareName, _Registration.Factory, _Registration.Info, _Authorizer);
        }

        private OpenCifsServerShareRegistration? _Registration;
        private IOpenCifsShareAuthorizer? _Authorizer;
    }
}
