namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// File system wrapper that counts the handles the server holds open in storage: every handle a CREATE returns
    /// counts until the server closes it. A server that leaks an open on any path leaves <see cref="OpenHandles" />
    /// above zero after every client is gone.
    /// </summary>
    internal sealed class HandleCountingFileSystem : IOpenCifsFileSystem
    {
        /// <summary>
        /// Initialize the wrapper.
        /// </summary>
        /// <param name="inner">Wrapped file system.</param>
        internal HandleCountingFileSystem(IOpenCifsFileSystem inner)
        {
            _Inner = inner ?? throw new ArgumentNullException(nameof(inner));
        }

        /// <summary>
        /// Handles returned by CREATE and not yet closed.
        /// </summary>
        internal int OpenHandles
        {
            get
            {
                return _Open.Count;
            }
        }

        /// <summary>
        /// Handles ever returned by CREATE.
        /// </summary>
        internal long TotalHandles
        {
            get
            {
                return Interlocked.Read(ref _Total);
            }
        }

        /// <summary>
        /// Paths of the handles still open, for a failure message.
        /// </summary>
        internal string DescribeOpenHandles()
        {
            return string.Join(", ", _Open.Values);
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
        public async Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            OpenCifsFileSystemCreateResult result = await _Inner.CreateAsync(context, request, cancellationToken).ConfigureAwait(false);

            if (result.Handle != null)
            {
                _Open[result.Handle] = request.Path;
                Interlocked.Increment(ref _Total);
            }

            return result;
        }

        /// <inheritdoc />
        public async Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            try
            {
                await _Inner.CloseAsync(context, handle, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _Open.TryRemove(handle, out string? _);
            }
        }

        /// <inheritdoc />
        public Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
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

        private readonly IOpenCifsFileSystem _Inner;
        private readonly ConcurrentDictionary<IOpenCifsFileHandle, string> _Open = new ConcurrentDictionary<IOpenCifsFileHandle, string>();
        private long _Total;
    }
}
