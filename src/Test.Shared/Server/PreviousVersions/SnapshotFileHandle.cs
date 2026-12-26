namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using OpenCIFS.Server;

    /// <summary>
    /// Handle of <see cref="SnapshotInMemoryFileSystem" />: a handle of the live file system or of one snapshot.
    /// </summary>
    internal sealed class SnapshotFileHandle : IOpenCifsFileHandle
    {
        internal SnapshotFileHandle(OpenCifsServerInMemoryFileSystem store, IOpenCifsFileHandle inner, bool isVersion)
        {
            Store = store ?? throw new ArgumentNullException(nameof(store));
            Inner = inner ?? throw new ArgumentNullException(nameof(inner));
            IsVersion = isVersion;
        }

        /// <inheritdoc />
        public ulong FileId
        {
            get
            {
                return Inner.FileId;
            }
        }

        /// <inheritdoc />
        public bool IsDirectory
        {
            get
            {
                return Inner.IsDirectory;
            }
        }

        internal OpenCifsServerInMemoryFileSystem Store { get; }

        internal IOpenCifsFileHandle Inner { get; }

        internal bool IsVersion { get; }
    }
}
