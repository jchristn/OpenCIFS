namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Runtime.CompilerServices;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// File system wrapper whose reads of files whose name contains <see cref="SlowMarker" /> take
    /// <see cref="ReadDelay" /> longer, and that records how many such reads were running at once.
    /// </summary>
    internal sealed class DelayingFileSystem : IOpenCifsFileSystem
    {
        /// <summary>
        /// Name fragment that marks a slow file.
        /// </summary>
        internal const string SlowMarker = "slow";

        /// <summary>
        /// Initialize the wrapper.
        /// </summary>
        /// <param name="inner">Wrapped file system.</param>
        /// <param name="readDelay">Extra time every slow read takes.</param>
        internal DelayingFileSystem(IOpenCifsFileSystem inner, TimeSpan readDelay)
        {
            _Inner = inner ?? throw new ArgumentNullException(nameof(inner));
            ReadDelay = readDelay;
        }

        /// <summary>
        /// Extra time every slow read takes.
        /// </summary>
        internal TimeSpan ReadDelay { get; }

        /// <summary>
        /// Slow reads running now.
        /// </summary>
        internal int SlowReadsInProgress
        {
            get
            {
                return Volatile.Read(ref _SlowReadsInProgress);
            }
        }

        /// <summary>
        /// Largest number of slow reads seen running at once.
        /// </summary>
        internal int MaximumConcurrentSlowReads
        {
            get
            {
                return Volatile.Read(ref _MaximumConcurrentSlowReads);
            }
        }

        /// <summary>
        /// Completes when the first slow read starts.
        /// </summary>
        internal Task FirstSlowReadStarted
        {
            get
            {
                return _FirstSlowReadStarted.Task;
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
        public async Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            OpenCifsFileSystemCreateResult result = await _Inner.CreateAsync(context, request, cancellationToken).ConfigureAwait(false);

            if (result.Handle != null && request.Path.Contains(SlowMarker, StringComparison.OrdinalIgnoreCase))
            {
                _SlowHandles.AddOrUpdate(result.Handle, new object());
            }

            return result;
        }

        /// <inheritdoc />
        public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            return _Inner.CloseAsync(context, handle, cancellationToken);
        }

        /// <inheritdoc />
        public async Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            if (!_SlowHandles.TryGetValue(handle, out object? _))
            {
                return await _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken).ConfigureAwait(false);
            }

            int running = Interlocked.Increment(ref _SlowReadsInProgress);
            int observed = Volatile.Read(ref _MaximumConcurrentSlowReads);

            while (running > observed)
            {
                int previous = Interlocked.CompareExchange(ref _MaximumConcurrentSlowReads, running, observed);

                if (previous == observed)
                {
                    break;
                }

                observed = previous;
            }

            _FirstSlowReadStarted.TrySetResult(true);

            try
            {
                await Task.Delay(ReadDelay, cancellationToken).ConfigureAwait(false);
                return await _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _SlowReadsInProgress);
            }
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
        private readonly ConditionalWeakTable<IOpenCifsFileHandle, object> _SlowHandles = new ConditionalWeakTable<IOpenCifsFileHandle, object>();
        private readonly TaskCompletionSource<bool> _FirstSlowReadStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _SlowReadsInProgress;
        private int _MaximumConcurrentSlowReads;
    }
}
