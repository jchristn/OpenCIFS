namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// Local-disk file system that caps every read so the server returns legal short SMB2 READ responses.
    /// </summary>
    internal sealed class ShortReadShareBackend : IOpenCifsFileSystem
    {
        /// <summary>
        /// Initialize the short-read file system.
        /// </summary>
        /// <param name="shareName">Share name the file system is registered under.</param>
        /// <param name="rootPath">Local root path.</param>
        /// <param name="maximumReadLength">Maximum bytes returned by any single read.</param>
        internal ShortReadShareBackend(string shareName, string rootPath, int maximumReadLength)
        {
            if (maximumReadLength < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(maximumReadLength), "MaximumReadLength must be at least one byte.");
            }

            ShareName = shareName;
            _Inner = new OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing: true);
            _MaximumReadLength = maximumReadLength;
        }

        /// <summary>
        /// Share name the file system is registered under.
        /// </summary>
        internal string ShareName { get; }

        /// <summary>
        /// Number of reads that were shortened.
        /// </summary>
        internal int ShortenedReadCount
        {
            get
            {
                return Volatile.Read(ref _ShortenedReadCount);
            }
        }

        /// <inheritdoc />
        public OpenCifsFileSystemCapabilities Capabilities
        {
            get
            {
                return _Inner.Capabilities;
            }
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemVolumeInformation> GetVolumeInformationAsync(OpenCifsServerCallerContext context, CancellationToken cancellationToken)
        {
            return _Inner.GetVolumeInformationAsync(context, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken)
        {
            return _Inner.LookupAsync(context, path, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            return _Inner.CreateAsync(context, request, cancellationToken);
        }

        /// <inheritdoc />
        public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            return _Inner.CloseAsync(context, handle, cancellationToken);
        }

        /// <inheritdoc />
        public Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            if (buffer.Length > _MaximumReadLength)
            {
                Interlocked.Increment(ref _ShortenedReadCount);
                buffer = buffer.Slice(0, _MaximumReadLength);
            }

            return _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            return _Inner.WriteAsync(context, handle, offset, data, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            return _Inner.FlushAsync(context, handle, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            return _Inner.GetInformationAsync(context, handle, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken)
        {
            return _Inner.SetBasicInformationAsync(context, handle, change, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetEndOfFileAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long endOfFile, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            return _Inner.SetEndOfFileAsync(context, handle, endOfFile, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken)
        {
            return _Inner.SetAllocationSizeAsync(context, handle, allocationSize, cancellationToken);
        }

        /// <inheritdoc />
        public Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            return _Inner.RenameAsync(context, handle, destinationPath, replaceIfExists, cancellationToken);
        }

        /// <inheritdoc />
        public Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            return _Inner.DeleteAsync(context, handle, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken)
        {
            return _Inner.EnumerateDirectoryAsync(context, handle, request, cancellationToken);
        }

        private readonly OpenCifsServerLocalFileSystem _Inner;
        private readonly int _MaximumReadLength;
        private int _ShortenedReadCount;
    }
}
