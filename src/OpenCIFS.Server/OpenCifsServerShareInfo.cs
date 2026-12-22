namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Immutable public snapshot of a share exposed by an OpenCIFS server surface.
    /// </summary>
    public sealed class OpenCifsServerShareInfo
    {
        internal OpenCifsServerShareInfo(
            string shareName,
            string? rootPath,
            bool createRootIfMissing,
            string backendKind,
            bool isImplicitOptionsShare,
            bool supportsFiles,
            bool supportsDirectories,
            bool supportsMetadata,
            bool supportsLocking,
            bool supportsNotifications,
            bool supportsNamedStreams)
        {
            if (string.IsNullOrWhiteSpace(shareName))
            {
                throw new ArgumentNullException(nameof(shareName), "ShareName cannot be null or whitespace.");
            }

            if (string.IsNullOrWhiteSpace(backendKind))
            {
                throw new ArgumentNullException(nameof(backendKind), "BackendKind cannot be null or whitespace.");
            }

            ShareName = shareName;
            RootPath = rootPath;
            CreateRootIfMissing = createRootIfMissing;
            BackendKind = backendKind;
            IsImplicitOptionsShare = isImplicitOptionsShare;
            SupportsFiles = supportsFiles;
            SupportsDirectories = supportsDirectories;
            SupportsMetadata = supportsMetadata;
            SupportsLocking = supportsLocking;
            SupportsNotifications = supportsNotifications;
            SupportsNamedStreams = supportsNamedStreams;
        }

        internal static OpenCifsServerShareInfo ForFileSystem(string shareName, IOpenCifsFileSystem fileSystem, bool isImplicitOptionsShare)
        {
            OpenCifsServerLocalFileSystem? localFileSystem = fileSystem as OpenCifsServerLocalFileSystem;
            OpenCifsFileSystemCapabilities capabilities = fileSystem.Capabilities;
            return new OpenCifsServerShareInfo(
                shareName,
                localFileSystem?.RootPath,
                localFileSystem?.CreateRootIfMissing ?? false,
                fileSystem.GetType().Name,
                isImplicitOptionsShare,
                supportsFiles: true,
                supportsDirectories: true,
                supportsMetadata: true,
                capabilities.SupportsLocking,
                capabilities.SupportsNotifications,
                capabilities.SupportsNamedStreams);
        }

        internal static OpenCifsServerShareInfo ForLocalRoot(string shareName, string rootPath, bool createRootIfMissing, bool isImplicitOptionsShare)
        {
            return new OpenCifsServerShareInfo(
                shareName,
                rootPath,
                createRootIfMissing,
                nameof(OpenCifsServerLocalFileSystem),
                isImplicitOptionsShare,
                supportsFiles: true,
                supportsDirectories: true,
                supportsMetadata: true,
                supportsLocking: true,
                supportsNotifications: true,
                supportsNamedStreams: false);
        }

        internal static OpenCifsServerShareInfo ForIpc()
        {
            return new OpenCifsServerShareInfo(
                "IPC$",
                rootPath: null,
                createRootIfMissing: false,
                nameof(OpenCifsServerNamedPipeEndpoint),
                isImplicitOptionsShare: false,
                supportsFiles: false,
                supportsDirectories: false,
                supportsMetadata: false,
                supportsLocking: false,
                supportsNotifications: false,
                supportsNamedStreams: false);
        }

        /// <summary>
        /// Share name exposed to SMB clients.
        /// </summary>
        public string ShareName { get; }

        /// <summary>
        /// Resolved local directory behind the share when its file system is an
        /// <see cref="OpenCifsServerLocalFileSystem" />; otherwise <c>null</c>.
        /// </summary>
        public string? RootPath { get; }

        /// <summary>
        /// Whether the share root is created automatically when missing.
        /// </summary>
        public bool CreateRootIfMissing { get; }

        /// <summary>
        /// Type name of the share's <see cref="IOpenCifsFileSystem" />, or of <see cref="OpenCifsServerNamedPipeEndpoint" />
        /// for <c>IPC$</c>.
        /// </summary>
        public string BackendKind { get; }

        /// <summary>
        /// Whether this share comes from the implicit legacy options-based fallback rather than an explicit registration.
        /// </summary>
        public bool IsImplicitOptionsShare { get; }

        /// <summary>
        /// Whether regular file opens are supported.
        /// </summary>
        public bool SupportsFiles { get; }

        /// <summary>
        /// Whether directory opens are supported.
        /// </summary>
        public bool SupportsDirectories { get; }

        /// <summary>
        /// Whether metadata query and mutation are supported.
        /// </summary>
        public bool SupportsMetadata { get; }

        /// <summary>
        /// Whether the share supports the current locking surface.
        /// </summary>
        public bool SupportsLocking { get; }

        /// <summary>
        /// Whether the share supports the current change-notify surface.
        /// </summary>
        public bool SupportsNotifications { get; }

        /// <summary>
        /// Whether the share supports named streams.
        /// </summary>
        public bool SupportsNamedStreams { get; }
    }
}
