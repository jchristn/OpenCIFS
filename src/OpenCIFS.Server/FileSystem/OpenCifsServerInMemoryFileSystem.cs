namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// <see cref="IOpenCifsFileSystem" /> that keeps every file and directory in process memory. Contents are lost when
    /// the instance is released. Useful for tests, scratch shares, and as a reference for hosts that implement the
    /// seam over their own storage.
    /// </summary>
    /// <remarks>
    /// File identifiers start at 1 for the root and never repeat within an instance. Timestamps follow the server's
    /// <see cref="OpenCifsFileTimestampUpdates" /> requests exactly. Capacity is bounded by
    /// <see cref="CapacityBytes" />; a write or size change that would exceed it fails with STATUS_DISK_FULL.
    /// Thread safety: safe for concurrent use; every operation runs under one instance-wide lock.
    /// Security: the instance implements <see cref="IOpenCifsFileSystemSecurity" /> and stores a security descriptor
    /// for every file and directory, so security queries and sets work. A new file or directory
    /// gets the client's SMB2_CREATE_SD_BUFFER descriptor, with the owner, group and DACL it leaves out taken from
    /// <see cref="DefaultSecurityDescriptor" />, or that default when the client sent none. Descriptors are stored, not
    /// enforced: access is decided by the server's share-level authorization, so
    /// <see cref="EnforcesAccessControlLists" /> is <c>false</c> and the share does not report FILE_PERSISTENT_ACLS
    /// ([MS-FSCC] 2.5.1).
    /// </remarks>
    public sealed class OpenCifsServerInMemoryFileSystem : IOpenCifsFileSystem, IOpenCifsFileSystemSecurity, IOpenCifsFileSystemServerSideCopy
    {
        /// <summary>
        /// Initialize an empty in-memory file system.
        /// </summary>
        /// <param name="isCaseSensitive">Whether names are case-sensitive. Default: <c>false</c>.</param>
        /// <param name="capacityBytes">Maximum total file bytes. Default: 1 GiB. Minimum: 1 MiB.</param>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="capacityBytes" /> is below 1 MiB.</exception>
        public OpenCifsServerInMemoryFileSystem(bool isCaseSensitive = false, long capacityBytes = 1024L * 1024L * 1024L)
        {
            if (capacityBytes < MinimumCapacityBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(capacityBytes), "CapacityBytes must be at least 1 MiB.");
            }

            CapacityBytes = capacityBytes;
            _Capabilities = new OpenCifsFileSystemCapabilities
            {
                IsCaseSensitive = isCaseSensitive,
                PreservesCase = true,
                SupportsUnicodeNames = true,
                SupportsNamedStreams = false,
                SupportsOpenByFileId = false,
                SupportsLocking = true,
                SupportsNotifications = true,
                FileSystemName = "NTFS"
            };
            _NameComparer = isCaseSensitive ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;
            DateTime now = DateTime.UtcNow;
            _VolumeCreationTimeUtc = now;
            _VolumeSerialNumber = unchecked((uint)Guid.NewGuid().GetHashCode());
            _Root = new OpenCifsServerInMemoryNode
            {
                FileId = _NextFileId++,
                Name = string.Empty,
                IsDirectory = true,
                Children = new SortedDictionary<string, OpenCifsServerInMemoryNode>(_NameComparer),
                Attributes = ProtocolFileAttributes.Directory,
                CreationTimeUtc = now,
                LastAccessTimeUtc = now,
                LastWriteTimeUtc = now,
                ChangeTimeUtc = now
            };
            _DefaultSecurityDescriptor = CreateBuiltInDefaultDescriptor();
            _Root.SecurityDescriptor = _DefaultSecurityDescriptor;
        }

        /// <summary>
        /// The security descriptor (self-relative, [MS-DTYP] 2.4.6) given to the share root, to a new file or directory
        /// created without SMB2_CREATE_SD_BUFFER, and used to complete a client descriptor that has no owner, group or
        /// DACL. Default: owner BUILTIN\Administrators (S-1-5-32-544), group BUILTIN\Users (S-1-5-32-545), and a DACL
        /// granting Everyone (S-1-1-0) FILE_ALL_ACCESS with object and container inheritance, which states the access
        /// the server grants (share-level authorization only). Setting it does not change existing files, except the
        /// share root while its descriptor is still the previous default. Get and set return and take copies.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null.</exception>
        /// <exception cref="ArgumentException">Thrown when the value is not a valid self-relative descriptor with an owner.</exception>
        public byte[] DefaultSecurityDescriptor
        {
            get
            {
                lock (_Sync)
                {
                    return (byte[])_DefaultSecurityDescriptor.Clone();
                }
            }
            set
            {
                ArgumentNullException.ThrowIfNull(value);
                SelfRelativeSecurityDescriptor parsed;

                try
                {
                    parsed = SelfRelativeSecurityDescriptor.Parse(value);
                }
                catch (ProtocolEncodingException exception)
                {
                    throw new ArgumentException("DefaultSecurityDescriptor is not a valid self-relative security descriptor: " + exception.Message, nameof(DefaultSecurityDescriptor), exception);
                }

                if (parsed.Owner == null)
                {
                    throw new ArgumentException("DefaultSecurityDescriptor must have an owner ([MS-FSA] 2.1.5.17 fails later sets with STATUS_INVALID_OWNER otherwise).", nameof(DefaultSecurityDescriptor));
                }

                lock (_Sync)
                {
                    if (ReferenceEquals(_Root.SecurityDescriptor, _DefaultSecurityDescriptor))
                    {
                        _Root.SecurityDescriptor = parsed.ToByteArray();
                        _DefaultSecurityDescriptor = _Root.SecurityDescriptor;
                    }
                    else
                    {
                        _DefaultSecurityDescriptor = parsed.ToByteArray();
                    }
                }
            }
        }

        /// <summary>
        /// Maximum total bytes of file data the instance holds.
        /// </summary>
        public long CapacityBytes { get; }

        /// <summary>
        /// Whether the instance enforces the DACLs it stores. Always <c>false</c>: the instance preserves descriptors but
        /// never evaluates them ([MS-DTYP] 2.5.3.2), so the server leaves FILE_PERSISTENT_ACLS clear for its shares
        /// ([MS-FSCC] 2.5.1). Not settable, because a host cannot make the instance enforce them.
        /// </summary>
        public bool EnforcesAccessControlLists
        {
            get
            {
                return false;
            }
        }

        /// <summary>
        /// Total bytes of file data currently held (allocation sizes, which are at least the file lengths).
        /// </summary>
        public long UsedBytes
        {
            get
            {
                lock (_Sync)
                {
                    return _UsedBytes;
                }
            }
        }

        /// <inheritdoc />
        public OpenCifsFileSystemCapabilities Capabilities
        {
            get
            {
                return _Capabilities;
            }
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemVolumeInformation> GetVolumeInformationAsync(OpenCifsServerCallerContext context, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsFileSystemVolumeInformation information = new OpenCifsFileSystemVolumeInformation
            {
                VolumeLabel = string.Empty,
                VolumeSerialNumber = _VolumeSerialNumber,
                VolumeCreationTimeUtc = _VolumeCreationTimeUtc
            };
            information.SectorsPerAllocationUnit = Math.Max(1U, _Capabilities.ClusterSize / information.BytesPerSector);
            ulong unit = (ulong)information.BytesPerSector * information.SectorsPerAllocationUnit;

            lock (_Sync)
            {
                ulong total = (ulong)CapacityBytes / unit;
                ulong used = (((ulong)_UsedBytes) + unit - 1) / unit;
                ulong available = used >= total ? 0 : total - used;
                information.TotalAllocationUnits = total;
                information.CallerAvailableAllocationUnits = available;
                information.ActualAvailableAllocationUnits = available;
            }

            return Task.FromResult(information);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(path);
            cancellationToken.ThrowIfCancellationRequested();

            lock (_Sync)
            {
                OpenCifsServerInMemoryNode? node = Resolve(path);
                return Task.FromResult(node == null ? null : BuildInformation(node));
            }
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            lock (_Sync)
            {
                return Task.FromResult(CreateLocked(request));
            }
        }

        /// <inheritdoc />
        public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            OpenCifsServerInMemoryFileHandle memoryHandle = GetHandle(handle);

            lock (_Sync)
            {
                memoryHandle.IsClosed = true;
                memoryHandle.EnumerationSnapshot = null;
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(offset);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetFileNode(handle);

            lock (_Sync)
            {
                int count = 0;

                if (offset < node.Length)
                {
                    count = (int)Math.Min(buffer.Length, node.Length - offset);
                    node.Data.AsSpan((int)offset, count).CopyTo(buffer.Span);
                }

                ApplyTimestampUpdates(node, timestampUpdates, DateTime.UtcNow);
                return Task.FromResult(count);
            }
        }

        /// <inheritdoc />
        public Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(offset);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetFileNode(handle);

            lock (_Sync)
            {
                long end = checked(offset + data.Length);

                if (end > MaximumFileLength)
                {
                    throw new OpenCifsFileSystemException(NtStatus.DiskFull, "The write would exceed the maximum in-memory file length.");
                }

                if (end > node.Length)
                {
                    ResizeLocked(node, end);
                }

                data.Span.CopyTo(node.Data.AsSpan((int)offset, data.Length));
                ApplyTimestampUpdates(node, timestampUpdates, DateTime.UtcNow);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="context" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when an offset is negative or the length is not positive.</exception>
        /// <exception cref="OpenCifsFileSystemException">Thrown when the source range passes the end of the source file
        /// (STATUS_INVALID_VIEW_SIZE) or the destination would exceed the maximum file length (STATUS_DISK_FULL).</exception>
        public Task CopyRangeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle source, long sourceOffset, IOpenCifsFileHandle destination, long destinationOffset, int length, OpenCifsFileTimestampUpdates sourceTimestampUpdates, OpenCifsFileTimestampUpdates destinationTimestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(sourceOffset);
            ValidateOffset(destinationOffset);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode sourceNode = GetFileNode(source);
            OpenCifsServerInMemoryNode destinationNode = GetFileNode(destination);

            lock (_Sync)
            {
                if (sourceOffset + length > sourceNode.Length)
                {
                    throw new OpenCifsFileSystemException(NtStatus.InvalidViewSize, "The source range passes the end of the source file.");
                }

                long end = checked(destinationOffset + length);

                if (end > MaximumFileLength)
                {
                    throw new OpenCifsFileSystemException(NtStatus.DiskFull, "The copy would exceed the maximum in-memory file length.");
                }

                if (end > destinationNode.Length)
                {
                    ResizeLocked(destinationNode, end);
                }

                // Array.Copy copies overlapping ranges of one array as if through a temporary buffer.
                Array.Copy(sourceNode.Data, sourceOffset, destinationNode.Data, destinationOffset, length);
                DateTime now = DateTime.UtcNow;
                ApplyTimestampUpdates(sourceNode, sourceTimestampUpdates, now);
                ApplyTimestampUpdates(destinationNode, destinationTimestampUpdates, now);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            GetHandle(handle);
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryFileHandle memoryHandle = GetHandle(handle);

            lock (_Sync)
            {
                return Task.FromResult(BuildInformation(memoryHandle.Node));
            }
        }

        /// <inheritdoc />
        public Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(change);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetHandle(handle).Node;

            lock (_Sync)
            {
                if (change.FileAttributes.HasValue)
                {
                    ProtocolFileAttributes attributes = change.FileAttributes.Value & SettableAttributes;
                    node.Attributes = node.IsDirectory ? attributes | ProtocolFileAttributes.Directory : attributes;
                }

                if (change.CreationTimeUtc.HasValue)
                {
                    node.CreationTimeUtc = change.CreationTimeUtc.Value;
                }

                if (change.LastAccessTimeUtc.HasValue)
                {
                    node.LastAccessTimeUtc = change.LastAccessTimeUtc.Value;
                }

                if (change.LastWriteTimeUtc.HasValue)
                {
                    node.LastWriteTimeUtc = change.LastWriteTimeUtc.Value;
                }

                if (change.ChangeTimeUtc.HasValue)
                {
                    node.ChangeTimeUtc = change.ChangeTimeUtc.Value;
                }
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task SetEndOfFileAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long endOfFile, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(endOfFile);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetFileNode(handle);

            lock (_Sync)
            {
                if (endOfFile > MaximumFileLength)
                {
                    throw new OpenCifsFileSystemException(NtStatus.DiskFull, "The size exceeds the maximum in-memory file length.");
                }

                ResizeLocked(node, endOfFile);
                ApplyTimestampUpdates(node, timestampUpdates, DateTime.UtcNow);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(allocationSize);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetFileNode(handle);

            lock (_Sync)
            {
                if (allocationSize > MaximumFileLength)
                {
                    throw new OpenCifsFileSystemException(NtStatus.DiskFull, "The allocation exceeds the maximum in-memory file length.");
                }

                if (allocationSize < node.Length)
                {
                    // [MS-FSA] 2.1.5.15.1: an allocation below the end of file truncates the file.
                    ResizeLocked(node, allocationSize);
                }

                SetAllocationLocked(node, Math.Max(allocationSize, node.Length));
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(destinationPath);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetHandle(handle).Node;

            lock (_Sync)
            {
                if (node.IsDeleted || node.Parent == null)
                {
                    throw new OpenCifsFileSystemException(NtStatus.AccessDenied, "The share root and deleted entries cannot be renamed.");
                }

                string? parentPath = OpenCifsServerPathUtilities.GetParent(destinationPath);
                string leafName = OpenCifsServerPathUtilities.GetLeafName(destinationPath);
                OpenCifsServerInMemoryNode? destinationParent = parentPath == null ? null : Resolve(parentPath);

                if (destinationPath.Length == 0 || destinationParent == null || !destinationParent.IsDirectory)
                {
                    throw new OpenCifsFileSystemException(NtStatus.ObjectPathNotFound, "The rename destination parent does not exist.");
                }

                for (OpenCifsServerInMemoryNode? ancestor = destinationParent; ancestor != null; ancestor = ancestor.Parent)
                {
                    if (ReferenceEquals(ancestor, node))
                    {
                        throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "A directory cannot be moved beneath itself.");
                    }
                }

                if (destinationParent.Children!.TryGetValue(leafName, out OpenCifsServerInMemoryNode? existing) && !ReferenceEquals(existing, node))
                {
                    if (!replaceIfExists || existing.IsDirectory)
                    {
                        throw new OpenCifsFileSystemException(NtStatus.ObjectNameCollision, "The rename destination exists.");
                    }

                    RemoveLocked(existing);
                }

                node.Parent.Children!.Remove(node.Name);
                node.Name = leafName;
                node.Parent = destinationParent;
                destinationParent.Children[leafName] = node;
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetHandle(handle).Node;

            lock (_Sync)
            {
                if (node.IsDeleted)
                {
                    return Task.CompletedTask;
                }

                if (node.Parent == null)
                {
                    throw new OpenCifsFileSystemException(NtStatus.AccessDenied, "The share root cannot be deleted.");
                }

                if (node.IsDirectory && node.Children!.Count != 0)
                {
                    throw new OpenCifsFileSystemException(NtStatus.DirectoryNotEmpty, "The directory is not empty.");
                }

                RemoveLocked(node);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryFileHandle memoryHandle = GetHandle(handle);

            if (!memoryHandle.IsDirectory)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "The handle does not refer to a directory.");
            }

            lock (_Sync)
            {
                int startIndex = 0;

                if (request.ResumeToken == null || memoryHandle.EnumerationSnapshot == null || !TryParseResumeToken(request.ResumeToken, memoryHandle.EnumerationSnapshotId, out startIndex))
                {
                    memoryHandle.EnumerationSnapshot = new List<OpenCifsServerInMemoryNode>(memoryHandle.Node.Children!.Values);
                    memoryHandle.EnumerationSnapshotId = Guid.NewGuid().ToString("N");
                    startIndex = 0;
                }

                List<OpenCifsServerInMemoryNode> snapshot = memoryHandle.EnumerationSnapshot;
                List<OpenCifsDirectoryEntry> entries = new List<OpenCifsDirectoryEntry>();
                int index = startIndex;

                while (index < snapshot.Count && entries.Count < request.MaximumEntries)
                {
                    OpenCifsServerInMemoryNode child = snapshot[index];
                    index++;

                    if (child.IsDeleted || !ReferenceEquals(child.Parent, memoryHandle.Node))
                    {
                        continue;
                    }

                    entries.Add(new OpenCifsDirectoryEntry(child.Name, BuildInformation(child)));
                }

                string? resumeToken = index < snapshot.Count
                    ? memoryHandle.EnumerationSnapshotId + ":" + index.ToString(CultureInfo.InvariantCulture)
                    : null;
                return Task.FromResult(new OpenCifsDirectoryPage(entries, resumeToken));
            }
        }

        /// <inheritdoc />
        public Task<byte[]?> GetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetHandle(handle).Node;

            lock (_Sync)
            {
                return Task.FromResult(node.SecurityDescriptor == null ? null : (byte[]?)node.SecurityDescriptor.Clone());
            }
        }

        /// <inheritdoc />
        public Task SetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, byte[] securityDescriptor, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(securityDescriptor);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerInMemoryNode node = GetHandle(handle).Node;

            lock (_Sync)
            {
                node.SecurityDescriptor = (byte[])securityDescriptor.Clone();
            }

            return Task.CompletedTask;
        }

        private const long MinimumCapacityBytes = 1024L * 1024L;
        private const long MaximumFileLength = int.MaxValue;
        private const ProtocolFileAttributes SettableAttributes =
            ProtocolFileAttributes.ReadOnly |
            ProtocolFileAttributes.Hidden |
            ProtocolFileAttributes.System |
            ProtocolFileAttributes.Archive |
            ProtocolFileAttributes.Temporary |
            ProtocolFileAttributes.Offline |
            ProtocolFileAttributes.NotContentIndexed;

        private readonly object _Sync = new object();
        private readonly OpenCifsFileSystemCapabilities _Capabilities;
        private readonly StringComparer _NameComparer;
        private readonly OpenCifsServerInMemoryNode _Root;
        private readonly DateTime _VolumeCreationTimeUtc;
        private readonly uint _VolumeSerialNumber;
        private ulong _NextFileId = 1;
        private long _UsedBytes;
        private byte[] _DefaultSecurityDescriptor;

        private OpenCifsFileSystemCreateResult CreateLocked(OpenCifsFileSystemCreateRequest request)
        {
            OpenCifsServerInMemoryNode? existing = Resolve(request.Path);
            OpenCifsServerInMemoryNode? parent = null;
            string leafName = OpenCifsServerPathUtilities.GetLeafName(request.Path);

            if (request.Path.Length != 0)
            {
                string? parentPath = OpenCifsServerPathUtilities.GetParent(request.Path);
                parent = parentPath == null ? null : Resolve(parentPath);

                if (parent == null || !parent.IsDirectory)
                {
                    return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectPathNotFound);
                }
            }

            DateTime now = DateTime.UtcNow;
            Smb2CreateAction createAction;

            if (request.IsDirectory)
            {
                if (existing != null && !existing.IsDirectory)
                {
                    return OpenCifsFileSystemCreateResult.Failure(request.Disposition == Smb2CreateDisposition.Create ? NtStatus.ObjectNameCollision : NtStatus.NotADirectory);
                }

                switch (request.Disposition)
                {
                    case Smb2CreateDisposition.Create:
                        if (existing != null)
                        {
                            return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameCollision);
                        }

                        existing = AddChildLocked(parent!, leafName, isDirectory: true, (request.FileAttributes & SettableAttributes) | ProtocolFileAttributes.Directory, now, request.SecurityDescriptor);
                        createAction = Smb2CreateAction.Created;
                        break;
                    case Smb2CreateDisposition.Open:
                        if (existing == null)
                        {
                            return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                        }

                        createAction = Smb2CreateAction.Opened;
                        break;
                    case Smb2CreateDisposition.OpenIf:
                        if (existing == null)
                        {
                            existing = AddChildLocked(parent!, leafName, isDirectory: true, (request.FileAttributes & SettableAttributes) | ProtocolFileAttributes.Directory, now, request.SecurityDescriptor);
                            createAction = Smb2CreateAction.Created;
                        }
                        else
                        {
                            createAction = Smb2CreateAction.Opened;
                        }

                        break;
                    default:
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.InvalidParameter);
                }

                return OpenCifsFileSystemCreateResult.Success(new OpenCifsServerInMemoryFileHandle(existing), createAction, BuildInformation(existing));
            }

            if (existing != null && existing.IsDirectory)
            {
                return OpenCifsFileSystemCreateResult.Failure(NtStatus.FileIsADirectory);
            }

            bool truncate;

            switch (request.Disposition)
            {
                case Smb2CreateDisposition.Supersede:
                    createAction = existing == null ? Smb2CreateAction.Created : Smb2CreateAction.Superseded;
                    truncate = existing != null;
                    break;
                case Smb2CreateDisposition.Open:
                    if (existing == null)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                    }

                    createAction = Smb2CreateAction.Opened;
                    truncate = false;
                    break;
                case Smb2CreateDisposition.Create:
                    if (existing != null)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameCollision);
                    }

                    createAction = Smb2CreateAction.Created;
                    truncate = false;
                    break;
                case Smb2CreateDisposition.OpenIf:
                    createAction = existing == null ? Smb2CreateAction.Created : Smb2CreateAction.Opened;
                    truncate = false;
                    break;
                case Smb2CreateDisposition.Overwrite:
                    if (existing == null)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                    }

                    createAction = Smb2CreateAction.Overwritten;
                    truncate = true;
                    break;
                case Smb2CreateDisposition.OverwriteIf:
                    createAction = existing == null ? Smb2CreateAction.Created : Smb2CreateAction.Overwritten;
                    truncate = existing != null;
                    break;
                default:
                    return OpenCifsFileSystemCreateResult.Failure(NtStatus.InvalidParameter);
            }

            if (existing == null)
            {
                if (request.AllocationSize > CapacityBytes - _UsedBytes)
                {
                    return OpenCifsFileSystemCreateResult.Failure(NtStatus.DiskFull);
                }

                existing = AddChildLocked(parent!, leafName, isDirectory: false, request.FileAttributes & SettableAttributes, now, request.SecurityDescriptor);
                SetAllocationLocked(existing, request.AllocationSize);
            }
            else if (truncate)
            {
                ResizeLocked(existing, 0);
                SetAllocationLocked(existing, Math.Min(request.AllocationSize, CapacityBytes - _UsedBytes));
                existing.Attributes = request.FileAttributes & SettableAttributes;
                existing.LastWriteTimeUtc = now;
                existing.ChangeTimeUtc = now;
            }

            return OpenCifsFileSystemCreateResult.Success(new OpenCifsServerInMemoryFileHandle(existing), createAction, BuildInformation(existing));
        }

        private OpenCifsServerInMemoryNode AddChildLocked(OpenCifsServerInMemoryNode parent, string name, bool isDirectory, ProtocolFileAttributes attributes, DateTime now, byte[]? securityDescriptor)
        {
            OpenCifsServerInMemoryNode node = new OpenCifsServerInMemoryNode
            {
                FileId = _NextFileId++,
                Name = name,
                IsDirectory = isDirectory,
                Parent = parent,
                Children = isDirectory ? new SortedDictionary<string, OpenCifsServerInMemoryNode>(_NameComparer) : null,
                Attributes = attributes,
                CreationTimeUtc = now,
                LastAccessTimeUtc = now,
                LastWriteTimeUtc = now,
                ChangeTimeUtc = now,
                SecurityDescriptor = BuildInitialDescriptorLocked(securityDescriptor)
            };
            parent.Children![name] = node;
            return node;
        }

        private byte[] BuildInitialDescriptorLocked(byte[]? requested)
        {
            if (requested == null)
            {
                return _DefaultSecurityDescriptor;
            }

            SelfRelativeSecurityDescriptor descriptor = SelfRelativeSecurityDescriptor.Parse(requested);
            SelfRelativeSecurityDescriptor defaults = SelfRelativeSecurityDescriptor.Parse(_DefaultSecurityDescriptor);

            if (descriptor.Owner == null)
            {
                descriptor.Owner = defaults.Owner;
                descriptor.Control |= SecurityDescriptorControl.OwnerDefaulted;
            }

            if (descriptor.Group == null)
            {
                descriptor.Group = defaults.Group;
                descriptor.Control |= SecurityDescriptorControl.GroupDefaulted;
            }

            if ((descriptor.Control & SecurityDescriptorControl.DaclPresent) == 0 && (defaults.Control & SecurityDescriptorControl.DaclPresent) != 0)
            {
                descriptor.Dacl = defaults.Dacl;
                descriptor.Control |= SecurityDescriptorControl.DaclPresent | SecurityDescriptorControl.DaclDefaulted;
            }

            return descriptor.ToByteArray();
        }

        private static byte[] CreateBuiltInDefaultDescriptor()
        {
            // O:BA G:BU D:(A;OICI;FA;;;WD) in [MS-DTYP] 2.5.1 SDDL terms.
            byte[] administrators = CreateBuiltInSid(544);
            byte[] users = CreateBuiltInSid(545);
            byte[] everyone = new byte[] { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            int aceSize = 8 + everyone.Length;
            byte[] dacl = new byte[8 + aceSize];
            dacl[0] = 2;
            BinaryPrimitives.WriteUInt16LittleEndian(dacl.AsSpan(2, 2), (ushort)dacl.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(dacl.AsSpan(4, 2), 1);
            dacl[8] = 0x00; // ACCESS_ALLOWED_ACE_TYPE
            dacl[9] = 0x03; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            BinaryPrimitives.WriteUInt16LittleEndian(dacl.AsSpan(10, 2), (ushort)aceSize);
            BinaryPrimitives.WriteUInt32LittleEndian(dacl.AsSpan(12, 4), 0x001F01FFU); // FILE_ALL_ACCESS
            everyone.CopyTo(dacl, 16);
            SelfRelativeSecurityDescriptor descriptor = new SelfRelativeSecurityDescriptor
            {
                Control = SecurityDescriptorControl.SelfRelative | SecurityDescriptorControl.DaclPresent,
                Owner = administrators,
                Group = users,
                Dacl = dacl
            };
            return descriptor.ToByteArray();
        }

        private static byte[] CreateBuiltInSid(uint relativeIdentifier)
        {
            // S-1-5-32-<rid>: Revision 1, two subauthorities, SECURITY_NT_AUTHORITY, SECURITY_BUILTIN_DOMAIN_RID.
            byte[] sid = new byte[16];
            sid[0] = 1;
            sid[1] = 2;
            sid[7] = 5;
            BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(8, 4), 32);
            BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(12, 4), relativeIdentifier);
            return sid;
        }

        private void RemoveLocked(OpenCifsServerInMemoryNode node)
        {
            node.Parent?.Children!.Remove(node.Name);
            node.IsDeleted = true;
            _UsedBytes -= node.AllocationSize;
            node.AllocationSize = 0;
            node.Data = Array.Empty<byte>();
            node.Length = 0;
        }

        private void ResizeLocked(OpenCifsServerInMemoryNode node, long length)
        {
            if (length > node.AllocationSize)
            {
                SetAllocationLocked(node, length);
            }

            if (length > node.Data.Length)
            {
                long newCapacity = Math.Max(length, Math.Min(MaximumFileLength, Math.Max(4096L, (long)node.Data.Length * 2L)));
                byte[] grown = new byte[newCapacity];
                node.Data.AsSpan(0, (int)node.Length).CopyTo(grown);
                node.Data = grown;
            }
            else if (length < node.Length)
            {
                node.Data.AsSpan((int)length, (int)(node.Length - length)).Clear();
            }

            node.Length = length;

            if (node.AllocationSize > length && length == 0)
            {
                SetAllocationLocked(node, 0);
            }
        }

        private void SetAllocationLocked(OpenCifsServerInMemoryNode node, long allocationSize)
        {
            long delta = allocationSize - node.AllocationSize;

            if (delta > 0 && _UsedBytes + delta > CapacityBytes)
            {
                throw new OpenCifsFileSystemException(NtStatus.DiskFull, "The in-memory file system capacity is exhausted.");
            }

            _UsedBytes += delta;
            node.AllocationSize = allocationSize;
        }

        private OpenCifsServerInMemoryNode? Resolve(string path)
        {
            if (path.Length == 0)
            {
                return _Root;
            }

            OpenCifsServerInMemoryNode current = _Root;
            string[] components = path.Split(OpenCifsServerPathUtilities.Separator);

            for (int index = 0; index < components.Length; index++)
            {
                if (!current.IsDirectory || !current.Children!.TryGetValue(components[index], out OpenCifsServerInMemoryNode? child))
                {
                    return null;
                }

                current = child;
            }

            return current;
        }

        private static void ApplyTimestampUpdates(OpenCifsServerInMemoryNode node, OpenCifsFileTimestampUpdates updates, DateTime now)
        {
            if ((updates & OpenCifsFileTimestampUpdates.LastAccess) != 0)
            {
                node.LastAccessTimeUtc = now;
            }

            if ((updates & OpenCifsFileTimestampUpdates.LastWrite) != 0)
            {
                node.LastWriteTimeUtc = now;
            }

            if ((updates & OpenCifsFileTimestampUpdates.Change) != 0)
            {
                node.ChangeTimeUtc = now;
            }
        }

        private static OpenCifsFileInformation BuildInformation(OpenCifsServerInMemoryNode node)
        {
            return new OpenCifsFileInformation
            {
                FileId = node.FileId,
                IsDirectory = node.IsDirectory,
                FileAttributes = node.IsDirectory ? node.Attributes | ProtocolFileAttributes.Directory : node.Attributes,
                CreationTimeUtc = node.CreationTimeUtc,
                LastAccessTimeUtc = node.LastAccessTimeUtc,
                LastWriteTimeUtc = node.LastWriteTimeUtc,
                ChangeTimeUtc = node.ChangeTimeUtc,
                EndOfFile = node.IsDirectory ? 0 : node.Length,
                AllocationSize = node.IsDirectory ? 0 : Math.Max(node.AllocationSize, node.Length),
                NumberOfLinks = node.IsDeleted ? 0U : 1U
            };
        }

        private static OpenCifsServerInMemoryFileHandle GetHandle(IOpenCifsFileHandle handle)
        {
            ArgumentNullException.ThrowIfNull(handle);

            if (handle is not OpenCifsServerInMemoryFileHandle memoryHandle)
            {
                throw new ArgumentException("The handle was not created by this file system.", nameof(handle));
            }

            if (memoryHandle.IsClosed)
            {
                throw new OpenCifsFileSystemException(NtStatus.FileClosed, "The handle is closed.");
            }

            return memoryHandle;
        }

        private static OpenCifsServerInMemoryNode GetFileNode(IOpenCifsFileHandle handle)
        {
            OpenCifsServerInMemoryFileHandle memoryHandle = GetHandle(handle);

            if (memoryHandle.IsDirectory)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "The handle does not refer to a file.");
            }

            return memoryHandle.Node;
        }

        private static void ValidateOffset(long offset)
        {
            if (offset < 0)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "Offsets and sizes cannot be negative.");
            }
        }

        private static bool TryParseResumeToken(string token, string? snapshotId, out int index)
        {
            index = 0;
            int separator = token.IndexOf(':');

            if (snapshotId == null || separator <= 0 || !string.Equals(token.Substring(0, separator), snapshotId, StringComparison.Ordinal))
            {
                return false;
            }

            return int.TryParse(token.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out index) && index >= 0;
        }
    }
}
