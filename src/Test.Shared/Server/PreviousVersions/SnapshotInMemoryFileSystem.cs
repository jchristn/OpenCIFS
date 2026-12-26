namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;

    /// <summary>
    /// A share with two previous versions, in memory. The live file system and each snapshot are separate in-memory
    /// stores that hand out the same file identifiers, so a server that told a version from the live file by its
    /// identifier alone would mix them. A request to change a version is recorded in <see cref="VersionChanges" /> and
    /// refused: the server must never make one.
    /// </summary>
    internal sealed class SnapshotInMemoryFileSystem : IOpenCifsFileSystem, IOpenCifsFileSystemSecurity, IOpenCifsFileSystemPreviousVersions, IOpenCifsSharedStateVolume
    {
        /// <summary>
        /// File that differs in every version.
        /// </summary>
        internal const string ReportPath = "docs\\report.txt";

        /// <summary>
        /// File that exists in both snapshots and was deleted since.
        /// </summary>
        internal const string DeletedPath = "docs\\deleted.txt";

        /// <summary>
        /// File created after both snapshots, with the identifier <see cref="DeletedPath" /> had.
        /// </summary>
        internal const string NewPath = "docs\\new.txt";

        internal const string OldReport = "report, first version";
        internal const string RecentReport = "report, the second version";
        internal const string LiveReport = "report as it is now, live";
        internal const string DeletedContent = "deleted since";
        internal const string NewContent = "created since";

        internal static readonly DateTime OldSnapshot = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        internal static readonly DateTime RecentSnapshot = new DateTime(2025, 6, 7, 8, 9, 10, DateTimeKind.Utc);

        private static readonly OpenCifsServerCallerContext _Setup = new OpenCifsServerCallerContext(0, 0, "setup", string.Empty, string.Empty, false, false, null, null, false, false);

        private readonly OpenCifsServerInMemoryFileSystem _Live;
        private readonly Dictionary<DateTime, OpenCifsServerInMemoryFileSystem> _Snapshots = new Dictionary<DateTime, OpenCifsServerInMemoryFileSystem>();
        private readonly OpenCifsFileSystemCapabilities _Capabilities;

        private SnapshotInMemoryFileSystem(OpenCifsServerInMemoryFileSystem live)
        {
            _Live = live;
            _Capabilities = live.Capabilities.Clone();
            _Capabilities.SupportsPreviousVersions = true;
        }

        /// <summary>
        /// Times <see cref="EnumerateSnapshotsAsync" /> returns. Default: the two snapshots, oldest first.
        /// </summary>
        internal IReadOnlyList<DateTime> Listed { get; set; } = new DateTime[] { OldSnapshot, RecentSnapshot };

        /// <summary>
        /// Every snapshot time the server passed, by the method it passed it to.
        /// </summary>
        internal ConcurrentQueue<string> SnapshotRequests { get; } = new ConcurrentQueue<string>();

        /// <summary>
        /// Every change the server asked for on a version. Must stay empty.
        /// </summary>
        internal ConcurrentQueue<string> VersionChanges { get; } = new ConcurrentQueue<string>();

        /// <inheritdoc />
        public string SharedStateVolumeId { get; set; } = "snapshot-test-" + Guid.NewGuid().ToString("N");

        /// <inheritdoc />
        public OpenCifsFileSystemCapabilities Capabilities
        {
            get
            {
                return _Capabilities;
            }
        }

        /// <inheritdoc />
        public bool EnforcesAccessControlLists
        {
            get
            {
                return _Live.EnforcesAccessControlLists;
            }
        }

        internal static async Task<SnapshotInMemoryFileSystem> CreateAsync(CancellationToken token)
        {
            SnapshotInMemoryFileSystem fileSystem = new SnapshotInMemoryFileSystem(await SeedAsync(LiveReport, NewPath, NewContent, token).ConfigureAwait(false));
            fileSystem._Snapshots.Add(OldSnapshot, await SeedAsync(OldReport, DeletedPath, DeletedContent, token).ConfigureAwait(false));
            fileSystem._Snapshots.Add(RecentSnapshot, await SeedAsync(RecentReport, DeletedPath, DeletedContent, token).ConfigureAwait(false));
            return fileSystem;
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation?> LookupPreviousVersionAsync(OpenCifsServerCallerContext context, string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken)
        {
            SnapshotRequests.Enqueue("lookup " + snapshotTimestampUtc.Ticks);
            OpenCifsServerInMemoryFileSystem? store = FindSnapshot(snapshotTimestampUtc);
            return store == null ? Task.FromResult<OpenCifsFileInformation?>(null) : store.LookupAsync(context, path, cancellationToken);
        }

        /// <inheritdoc />
        public Task<IReadOnlyList<DateTime>> EnumerateSnapshotsAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            Unwrap(handle);
            return Task.FromResult(Listed);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemVolumeInformation> GetVolumeInformationAsync(OpenCifsServerCallerContext context, CancellationToken cancellationToken)
        {
            return _Live.GetVolumeInformationAsync(context, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken)
        {
            return _Live.LookupAsync(context, path, cancellationToken);
        }

        /// <inheritdoc />
        public async Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            bool isVersion = request.SnapshotTimestampUtc.HasValue;
            OpenCifsServerInMemoryFileSystem? store = _Live;

            if (isVersion)
            {
                SnapshotRequests.Enqueue("create " + request.SnapshotTimestampUtc!.Value.Ticks);
                store = FindSnapshot(request.SnapshotTimestampUtc.Value);

                if (request.Disposition != Smb2CreateDisposition.Open && request.Disposition != Smb2CreateDisposition.OpenIf)
                {
                    VersionChanges.Enqueue("create with " + request.Disposition);
                }
            }

            if (store == null)
            {
                return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
            }

            OpenCifsFileSystemCreateResult result = await store.CreateAsync(context, request, cancellationToken).ConfigureAwait(false);
            return result.Handle == null
                ? result
                : OpenCifsFileSystemCreateResult.Success(new SnapshotFileHandle(store, result.Handle, isVersion), result.CreateAction, result.Information!);
        }

        /// <inheritdoc />
        public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = Unwrap(handle);
            return open.Store.CloseAsync(context, open.Inner, cancellationToken);
        }

        /// <inheritdoc />
        public Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = Unwrap(handle);
            return open.Store.ReadAsync(context, open.Inner, offset, buffer, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "write");
            return open.Store.WriteAsync(context, open.Inner, offset, data, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "flush");
            return open.Store.FlushAsync(context, open.Inner, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = Unwrap(handle);
            return open.Store.GetInformationAsync(context, open.Inner, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "set basic information");
            return open.Store.SetBasicInformationAsync(context, open.Inner, change, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetEndOfFileAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long endOfFile, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "set end of file");
            return open.Store.SetEndOfFileAsync(context, open.Inner, endOfFile, timestampUpdates, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "set allocation size");
            return open.Store.SetAllocationSizeAsync(context, open.Inner, allocationSize, cancellationToken);
        }

        /// <inheritdoc />
        public Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "rename");
            return open.Store.RenameAsync(context, open.Inner, destinationPath, replaceIfExists, cancellationToken);
        }

        /// <inheritdoc />
        public Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "delete");
            return open.Store.DeleteAsync(context, open.Inner, cancellationToken);
        }

        /// <inheritdoc />
        public Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = Unwrap(handle);
            return open.Store.EnumerateDirectoryAsync(context, open.Inner, request, cancellationToken);
        }

        /// <inheritdoc />
        public Task<byte[]?> GetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = Unwrap(handle);
            return open.Store.GetSecurityDescriptorAsync(context, open.Inner, cancellationToken);
        }

        /// <inheritdoc />
        public Task SetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, byte[] securityDescriptor, CancellationToken cancellationToken)
        {
            SnapshotFileHandle open = UnwrapForChange(handle, "set security");
            return open.Store.SetSecurityDescriptorAsync(context, open.Inner, securityDescriptor, cancellationToken);
        }

        private static async Task<OpenCifsServerInMemoryFileSystem> SeedAsync(string report, string otherPath, string otherContent, CancellationToken token)
        {
            OpenCifsServerInMemoryFileSystem store = new OpenCifsServerInMemoryFileSystem();
            await AddAsync(store, "docs", null, token).ConfigureAwait(false);
            await AddAsync(store, ReportPath, report, token).ConfigureAwait(false);
            await AddAsync(store, otherPath, otherContent, token).ConfigureAwait(false);
            return store;
        }

        private static async Task AddAsync(OpenCifsServerInMemoryFileSystem store, string path, string? content, CancellationToken token)
        {
            OpenCifsFileSystemCreateResult created = await store.CreateAsync(_Setup, new OpenCifsFileSystemCreateRequest
            {
                Path = path,
                Disposition = Smb2CreateDisposition.Create,
                IsDirectory = content == null,
                CreateOptions = content == null ? Smb2CreateOptions.DirectoryFile : Smb2CreateOptions.NonDirectoryFile,
                FileAttributes = content == null ? FileAttributes.Directory : FileAttributes.Archive
            }, token).ConfigureAwait(false);

            if (created.Handle == null)
            {
                throw new InvalidOperationException("Seeding " + path + " failed: " + created.Status);
            }

            if (content != null)
            {
                await store.WriteAsync(_Setup, created.Handle, 0, Encoding.UTF8.GetBytes(content), OpenCifsFileTimestampUpdates.None, token).ConfigureAwait(false);
            }

            await store.CloseAsync(_Setup, created.Handle, token).ConfigureAwait(false);
        }

        private static SnapshotFileHandle Unwrap(IOpenCifsFileHandle handle)
        {
            return handle as SnapshotFileHandle ?? throw new ArgumentException("The handle is not one of this file system.", nameof(handle));
        }

        private SnapshotFileHandle UnwrapForChange(IOpenCifsFileHandle handle, string change)
        {
            SnapshotFileHandle open = Unwrap(handle);

            if (open.IsVersion)
            {
                VersionChanges.Enqueue(change);
                throw new OpenCifsFileSystemException(NtStatus.Unsuccessful, "The server asked to change a version: " + change + ".");
            }

            return open;
        }

        private OpenCifsServerInMemoryFileSystem? FindSnapshot(DateTime snapshotTimestampUtc)
        {
            DateTime second = new DateTime(snapshotTimestampUtc.Ticks - (snapshotTimestampUtc.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);
            return _Snapshots.TryGetValue(second, out OpenCifsServerInMemoryFileSystem? store) ? store : null;
        }
    }
}
