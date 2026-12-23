namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// A file system that passes every call to another and records the caller context of every CREATE, READ and WRITE and the
    /// request of every CREATE it serves.
    /// </summary>
    internal sealed class ShareAccessRecordingFileSystem : IOpenCifsFileSystem
    {
        private readonly IOpenCifsFileSystem _Inner;
        private readonly ConcurrentQueue<OpenCifsServerCallerContext> _Contexts = new ConcurrentQueue<OpenCifsServerCallerContext>();
        private readonly ConcurrentQueue<OpenCifsFileSystemCreateRequest> _CreateRequests = new ConcurrentQueue<OpenCifsFileSystemCreateRequest>();

        internal ShareAccessRecordingFileSystem(IOpenCifsFileSystem inner)
        {
            _Inner = inner;
        }

        /// <summary>
        /// The CREATE requests served, in order.
        /// </summary>
        internal IReadOnlyList<OpenCifsFileSystemCreateRequest> CreateRequests
        {
            get
            {
                return _CreateRequests.ToArray();
            }
        }

        /// <summary>
        /// The caller contexts seen, in order.
        /// </summary>
        internal IReadOnlyList<OpenCifsServerCallerContext> Contexts
        {
            get
            {
                return _Contexts.ToArray();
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
            Record(context);
            _CreateRequests.Enqueue(request);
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
            Record(context);
            return _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            Record(context);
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

        private void Record(OpenCifsServerCallerContext context)
        {
            _Contexts.Enqueue(context);
        }
    }
}
