namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// File system that forwards to another and counts the WRITE and FLUSH calls the server makes through the seam, so
    /// a case can see whether a write was flushed to stable storage.
    /// </summary>
    internal sealed class ComplianceFlushCountingFileSystem : IOpenCifsFileSystem
    {
        internal ComplianceFlushCountingFileSystem(IOpenCifsFileSystem inner)
        {
            _Inner = inner ?? throw new ArgumentNullException(nameof(inner));
        }

        /// <summary>
        /// The number of WriteAsync calls.
        /// </summary>
        internal int WriteCount
        {
            get
            {
                return Volatile.Read(ref _WriteCount);
            }
        }

        /// <summary>
        /// The number of FlushAsync calls.
        /// </summary>
        internal int FlushCount
        {
            get
            {
                return Volatile.Read(ref _FlushCount);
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
            return _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _WriteCount);
            return _Inner.WriteAsync(context, handle, offset, data, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _FlushCount);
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

        private readonly IOpenCifsFileSystem _Inner;
        private int _WriteCount;
        private int _FlushCount;
    }
}
