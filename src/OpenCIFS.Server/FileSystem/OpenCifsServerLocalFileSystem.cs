namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;
    using SystemFileAttributes = System.IO.FileAttributes;

    /// <summary>
    /// <see cref="IOpenCifsFileSystem" /> over a directory on a local disk. This is the file system behind
    /// <see cref="OpenCifsServerBuilder.AddFileSystemShare" />.
    /// </summary>
    /// <remarks>
    /// <para>
    /// File identifiers are assigned by this instance the first time it sees a path and follow the file through
    /// renames made through the server. They are not persisted, so they change when the server restarts, and a rename
    /// made outside the server gives the file a new identifier.
    /// </para>
    /// <para>
    /// Timestamps: the instance tracks the four SMB timestamps per file so that every connection reports identical
    /// values, ChangeTime is kept here (local file systems do not let it be set), and last-write and last-access
    /// updates are applied through the open handle so that the operating system keeps them when the handle closes.
    /// Declared allocation sizes are tracked the same way. Thread safety: safe for concurrent use.
    /// </para>
    /// <para>
    /// Symbolic links and junctions under the root: before every host call the path is resolved as the operating
    /// system would resolve it, the root included. A link whose target stays inside the root is followed and is
    /// reported as the entry it points at; a path that resolves outside the root (through a link anywhere in it, a
    /// chain of links, a dangling link, or a loop) fails with STATUS_ACCESS_DENIED, and directory enumeration omits such
    /// links. The check and the host call are separate steps, so a process on the host that replaces a directory with
    /// a link between them is not stopped; see docs/security.md.
    /// </para>
    /// </remarks>
    public sealed class OpenCifsServerLocalFileSystem : IOpenCifsFileSystem
    {
        /// <summary>
        /// Initialize a local file system rooted at <paramref name="rootPath" />.
        /// </summary>
        /// <param name="rootPath">Directory that becomes the share root. Relative paths resolve against the current directory.</param>
        /// <param name="createRootIfMissing">Whether to create the root directory when it does not exist. Default: <c>true</c>.</param>
        /// <param name="isCaseSensitive">
        /// Whether names are case-sensitive. <c>null</c> (the default) probes the root directory once; when the probe
        /// cannot run, the operating system default applies (case-sensitive on Linux, case-insensitive elsewhere).
        /// </param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="rootPath" /> is null or whitespace.</exception>
        /// <exception cref="ArgumentException">Thrown when <paramref name="rootPath" /> cannot be resolved.</exception>
        /// <remarks>
        /// When the root does not exist and <paramref name="createRootIfMissing" /> is false, construction succeeds and
        /// every operation fails as the missing directory dictates (for example STATUS_OBJECT_PATH_NOT_FOUND), so a share
        /// can be registered before its storage is mounted.
        /// </remarks>
        public OpenCifsServerLocalFileSystem(string rootPath, bool createRootIfMissing = true, bool? isCaseSensitive = null)
        {
            if (string.IsNullOrWhiteSpace(rootPath))
            {
                throw new ArgumentNullException(nameof(rootPath), "RootPath cannot be null or whitespace.");
            }

            try
            {
                RootPath = Path.GetFullPath(rootPath);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                throw new ArgumentException("RootPath could not be resolved to a filesystem location.", nameof(rootPath), exception);
            }

            // On Windows every host call uses the extended-length form, which the file system receives without Win32
            // normalization (see OpenCifsServerLocalHostPath).
            _HostRootPath = OperatingSystem.IsWindows() ? OpenCifsServerLocalHostPath.ToExtendedLength(RootPath) : RootPath;
            CreateRootIfMissing = createRootIfMissing;

            if (createRootIfMissing)
            {
                Directory.CreateDirectory(RootPath);
            }

            _Capabilities = new OpenCifsFileSystemCapabilities
            {
                IsCaseSensitive = isCaseSensitive ?? ProbeCaseSensitivity(RootPath),
                PreservesCase = true,
                SupportsUnicodeNames = true,
                SupportsOpenByFileId = false,
                SupportsNamedStreams = false,
                SupportsLocking = true,
                SupportsNotifications = true,
                FileSystemName = DetectFileSystemName(RootPath)
            };
            _PathComparer = _Capabilities.IsCaseSensitive ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;
            _IdsByPath = new Dictionary<string, ulong>(_PathComparer);
        }

        /// <summary>
        /// Fully resolved share root directory.
        /// </summary>
        public string RootPath { get; }

        /// <summary>
        /// Whether the root directory was created when missing.
        /// </summary>
        public bool CreateRootIfMissing { get; }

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
            OpenCifsFileSystemVolumeInformation information = new OpenCifsFileSystemVolumeInformation();
            information.SectorsPerAllocationUnit = Math.Max(1U, _Capabilities.ClusterSize / information.BytesPerSector);
            string volumeRoot = Path.GetPathRoot(RootPath) ?? RootPath;
            DriveInfo? drive = TryGetDriveInfo(volumeRoot);
            ulong bytesPerAllocationUnit = (ulong)information.BytesPerSector * information.SectorsPerAllocationUnit;

            if (drive != null)
            {
                try
                {
                    if (drive.IsReady)
                    {
                        information.VolumeLabel = drive.VolumeLabel ?? string.Empty;
                        information.TotalAllocationUnits = unchecked((ulong)Math.Max(0L, drive.TotalSize / (long)bytesPerAllocationUnit));
                        information.CallerAvailableAllocationUnits = unchecked((ulong)Math.Max(0L, drive.AvailableFreeSpace / (long)bytesPerAllocationUnit));
                        // Space reserved for the superuser is not available to SMB clients either, so both values report
                        // what this process can allocate.
                        information.ActualAvailableAllocationUnits = information.CallerAvailableAllocationUnits;
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }

            DateTime creationTimeUtc;

            try
            {
                creationTimeUtc = Directory.GetCreationTimeUtc(volumeRoot);
            }
            catch (IOException)
            {
                creationTimeUtc = DateTime.UnixEpoch;
            }
            catch (UnauthorizedAccessException)
            {
                creationTimeUtc = DateTime.UnixEpoch;
            }

            information.VolumeCreationTimeUtc = ClampFileTime(creationTimeUtc);
            information.VolumeSerialNumber = ComputeOpaqueVolumeSerialNumber(volumeRoot);
            return Task.FromResult(information);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(path);
            cancellationToken.ThrowIfCancellationRequested();
            string fullPath = ResolveFullPath(path);

            if (Directory.Exists(fullPath))
            {
                return Task.FromResult<OpenCifsFileInformation?>(BuildInformation(path, fullPath, isDirectory: true));
            }

            if (File.Exists(fullPath))
            {
                return Task.FromResult<OpenCifsFileInformation?>(BuildInformation(path, fullPath, isDirectory: false));
            }

            return Task.FromResult<OpenCifsFileInformation?>(null);
        }

        /// <inheritdoc />
        public Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            string fullPath = ResolveFullPath(request.Path);
            bool existsDirectory = Directory.Exists(fullPath);
            bool existsFile = !existsDirectory && File.Exists(fullPath);

            if (request.Path.Length != 0)
            {
                string? parent = Path.GetDirectoryName(fullPath);

                if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent))
                {
                    return Task.FromResult(OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectPathNotFound));
                }
            }

            if (request.IsDirectory)
            {
                return Task.FromResult(CreateDirectory(request, fullPath, existsDirectory, existsFile));
            }

            if (existsDirectory)
            {
                return Task.FromResult(OpenCifsFileSystemCreateResult.Failure(NtStatus.FileIsADirectory));
            }

            return Task.FromResult(CreateFile(request, fullPath, existsFile));
        }

        /// <inheritdoc />
        public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            localHandle.IsClosed = true;
            localHandle.EnumerationSnapshot = null;

            try
            {
                localHandle.Stream?.Dispose();
            }
            catch (IOException)
            {
            }

            localHandle.Stream = null;
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public async Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            FileStream stream = GetStream(handle);
            ValidateOffset(offset);
            cancellationToken.ThrowIfCancellationRequested();
            stream.Position = offset;
            int bytesRead = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            ApplyTimestampUpdates(GetHandle(handle), timestampUpdates);
            return bytesRead;
        }

        /// <inheritdoc />
        public async Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            FileStream stream = GetStream(handle);
            ValidateOffset(offset);
            cancellationToken.ThrowIfCancellationRequested();
            stream.Position = offset;
            await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);

            if (localHandle.WriteThrough)
            {
                stream.Flush(flushToDisk: true);
            }

            EnsureDeclaredAllocationSize(localHandle.FileId, stream.Length);
            ApplyTimestampUpdates(localHandle, timestampUpdates);
        }

        /// <inheritdoc />
        public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);

            if (localHandle.Stream != null)
            {
                localHandle.Stream.Flush(flushToDisk: true);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            string relativePath = GetCurrentPath(localHandle);
            return Task.FromResult(BuildInformation(relativePath, ResolveFullPath(relativePath), localHandle.IsDirectory, localHandle));
        }

        /// <inheritdoc />
        public Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(change);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            string relativePath = GetCurrentPath(localHandle);
            string fullPath = ResolveFullPath(relativePath);
            OpenCifsServerLocalTrackedTimes times = GetOrCreateTrackedTimes(localHandle.FileId, fullPath, localHandle.IsDirectory);

            if (change.FileAttributes.HasValue)
            {
                WriteAttributes(fullPath, localHandle.FileId, localHandle.IsDirectory, change.FileAttributes.Value, throwOnFailure: true);
            }

            if (change.CreationTimeUtc.HasValue)
            {
                SetTime(localHandle, fullPath, change.CreationTimeUtc.Value, TimeField.Creation);
                _DosAttributes.WriteCreationTime(fullPath, change.CreationTimeUtc.Value);
                lock (_Sync)
                {
                    times.CreationTimeUtc = change.CreationTimeUtc.Value;
                }
            }

            if (change.LastAccessTimeUtc.HasValue)
            {
                SetTime(localHandle, fullPath, change.LastAccessTimeUtc.Value, TimeField.LastAccess);
                lock (_Sync)
                {
                    times.LastAccessTimeUtc = change.LastAccessTimeUtc.Value;
                }
            }

            if (change.LastWriteTimeUtc.HasValue)
            {
                SetTime(localHandle, fullPath, change.LastWriteTimeUtc.Value, TimeField.LastWrite);
                lock (_Sync)
                {
                    times.LastWriteTimeUtc = change.LastWriteTimeUtc.Value;
                }
            }

            if (change.ChangeTimeUtc.HasValue)
            {
                lock (_Sync)
                {
                    times.ChangeTimeUtc = change.ChangeTimeUtc.Value;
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
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            FileStream stream = GetStream(handle);
            stream.SetLength(endOfFile);
            EnsureDeclaredAllocationSize(localHandle.FileId, endOfFile);
            ApplyTimestampUpdates(localHandle, timestampUpdates);
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ValidateOffset(allocationSize);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            FileStream stream = GetStream(handle);

            if (allocationSize < stream.Length)
            {
                // [MS-FSA] 2.1.5.15.1: an allocation below the end of file truncates the file.
                stream.SetLength(allocationSize);
            }

            lock (_Sync)
            {
                _DeclaredAllocationSizes[localHandle.FileId] = Math.Max(allocationSize, stream.Length);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(destinationPath);
            cancellationToken.ThrowIfCancellationRequested();

            if (destinationPath.Length == 0)
            {
                throw new OpenCifsFileSystemException(NtStatus.AccessDenied, "The share root cannot be a rename destination.");
            }

            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            string sourcePath = GetCurrentPath(localHandle);
            string sourceFullPath = ResolveFullPath(sourcePath);
            string destinationFullPath = ResolveFullPath(destinationPath);
            bool caseOnlyRename = string.Equals(sourceFullPath, destinationFullPath, StringComparison.OrdinalIgnoreCase);

            if (string.Equals(sourceFullPath, destinationFullPath, StringComparison.Ordinal))
            {
                return Task.CompletedTask;
            }

            if (localHandle.IsDirectory)
            {
                if (caseOnlyRename && !_Capabilities.IsCaseSensitive)
                {
                    string temporaryPath = sourceFullPath + ".opencifs-rename-" + Guid.NewGuid().ToString("N");
                    Directory.Move(sourceFullPath, temporaryPath);
                    Directory.Move(temporaryPath, destinationFullPath);
                }
                else
                {
                    Directory.Move(sourceFullPath, destinationFullPath);
                }
            }
            else
            {
                if (!caseOnlyRename && File.Exists(destinationFullPath))
                {
                    if (!replaceIfExists)
                    {
                        throw new OpenCifsFileSystemException(NtStatus.ObjectNameCollision, "The rename destination exists.");
                    }

                    TryClearReadOnly(destinationFullPath);
                }

                File.Move(sourceFullPath, destinationFullPath, overwrite: replaceIfExists && !caseOnlyRename);
            }

            lock (_Sync)
            {
                if (!caseOnlyRename && _IdsByPath.TryGetValue(destinationPath, out ulong replacedId) && replacedId != localHandle.FileId)
                {
                    ForgetPath_NoLock(destinationPath);
                }

                MovePath_NoLock(sourcePath, destinationPath, localHandle.IsDirectory);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);
            string relativePath = GetCurrentPath(localHandle);
            string fullPath = ResolveFullPath(relativePath);

            if (localHandle.Stream != null)
            {
                localHandle.Stream.Dispose();
                localHandle.Stream = null;
            }

            if (localHandle.IsDirectory)
            {
                if (Directory.Exists(fullPath))
                {
                    Directory.Delete(fullPath, recursive: false);
                }
            }
            else if (File.Exists(fullPath))
            {
                TryClearReadOnly(fullPath);
                File.Delete(fullPath);
            }

            lock (_Sync)
            {
                ForgetPath_NoLock(relativePath);
            }

            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(context);
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);

            if (!localHandle.IsDirectory)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "The handle does not refer to a directory.");
            }

            string relativePath = GetCurrentPath(localHandle);
            string fullPath = ResolveFullPath(relativePath);
            int startIndex = 0;

            if (request.ResumeToken == null || localHandle.EnumerationSnapshot == null || !TryParseResumeToken(request.ResumeToken, localHandle.EnumerationSnapshotId, out startIndex))
            {
                List<string> names = new List<string>();

                foreach (FileSystemInfo entry in new DirectoryInfo(fullPath).EnumerateFileSystemInfos())
                {
                    names.Add(entry.Name);
                }

                names.Sort(StringComparer.OrdinalIgnoreCase);
                localHandle.EnumerationSnapshot = names;
                localHandle.EnumerationSnapshotId = Guid.NewGuid().ToString("N");
                startIndex = 0;
            }

            List<string> snapshot = localHandle.EnumerationSnapshot;
            List<OpenCifsDirectoryEntry> entries = new List<OpenCifsDirectoryEntry>();
            int index = startIndex;

            while (index < snapshot.Count && entries.Count < request.MaximumEntries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string name = snapshot[index];
                index++;
                string childRelativePath = OpenCifsServerPathUtilities.CombineRelative(relativePath, name);
                string childFullPath = Path.Combine(fullPath, name);

                if (!IsEntryContained(childFullPath))
                {
                    // A link that leaves the share is not listed, so its target's name, size and times stay hidden.
                    continue;
                }

                if (Directory.Exists(childFullPath))
                {
                    entries.Add(new OpenCifsDirectoryEntry(name, BuildInformation(childRelativePath, childFullPath, isDirectory: true)));
                }
                else if (File.Exists(childFullPath))
                {
                    entries.Add(new OpenCifsDirectoryEntry(name, BuildInformation(childRelativePath, childFullPath, isDirectory: false)));
                }
            }

            string? resumeToken = index < snapshot.Count
                ? localHandle.EnumerationSnapshotId + ":" + index.ToString(CultureInfo.InvariantCulture)
                : null;
            return Task.FromResult(new OpenCifsDirectoryPage(entries, resumeToken));
        }

        private readonly object _Sync = new object();
        private readonly OpenCifsFileSystemCapabilities _Capabilities;
        private readonly string _HostRootPath;
        private readonly StringComparer _PathComparer;
        private readonly Dictionary<string, ulong> _IdsByPath;
        private readonly Dictionary<ulong, string> _PathsById = new Dictionary<ulong, string>();
        private readonly Dictionary<ulong, OpenCifsServerLocalTrackedTimes> _TrackedTimes = new Dictionary<ulong, OpenCifsServerLocalTrackedTimes>();
        private readonly Dictionary<ulong, long> _DeclaredAllocationSizes = new Dictionary<ulong, long>();
        private readonly OpenCifsServerDosAttributeStore _DosAttributes = new OpenCifsServerDosAttributeStore();
        private ulong _NextFileId = 1;

        private enum TimeField
        {
            Creation,
            LastAccess,
            LastWrite
        }

        private OpenCifsFileSystemCreateResult CreateDirectory(OpenCifsFileSystemCreateRequest request, string fullPath, bool existsDirectory, bool existsFile)
        {
            if (existsFile)
            {
                return OpenCifsFileSystemCreateResult.Failure(request.Disposition == Smb2CreateDisposition.Create ? NtStatus.ObjectNameCollision : NtStatus.NotADirectory);
            }

            Smb2CreateAction createAction;

            switch (request.Disposition)
            {
                case Smb2CreateDisposition.Create:
                    if (existsDirectory)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameCollision);
                    }

                    Directory.CreateDirectory(fullPath);
                    createAction = Smb2CreateAction.Created;
                    break;
                case Smb2CreateDisposition.Open:
                    if (!existsDirectory)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                    }

                    createAction = Smb2CreateAction.Opened;
                    break;
                case Smb2CreateDisposition.OpenIf:
                    if (!existsDirectory)
                    {
                        Directory.CreateDirectory(fullPath);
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

            ulong fileId = GetOrAssignFileId(request.Path);

            if (createAction == Smb2CreateAction.Created)
            {
                ResetTrackedState(fileId);
                PinCreationTime(fileId, fullPath, isDirectory: true);

                if (request.FileAttributes != ProtocolFileAttributes.None)
                {
                    WriteAttributes(fullPath, fileId, isDirectory: true, request.FileAttributes, throwOnFailure: false);
                }
            }

            OpenCifsServerLocalFileHandle handle = new OpenCifsServerLocalFileHandle
            {
                FileId = fileId,
                IsDirectory = true
            };
            return OpenCifsFileSystemCreateResult.Success(handle, createAction, BuildInformation(request.Path, fullPath, isDirectory: true, handle));
        }

        private OpenCifsFileSystemCreateResult CreateFile(OpenCifsFileSystemCreateRequest request, string fullPath, bool exists)
        {
            FileMode fileMode;
            Smb2CreateAction createAction;

            switch (request.Disposition)
            {
                case Smb2CreateDisposition.Supersede:
                    fileMode = FileMode.Create;
                    createAction = exists ? Smb2CreateAction.Superseded : Smb2CreateAction.Created;
                    break;
                case Smb2CreateDisposition.Open:
                    if (!exists)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                    }

                    fileMode = FileMode.Open;
                    createAction = Smb2CreateAction.Opened;
                    break;
                case Smb2CreateDisposition.Create:
                    if (exists)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameCollision);
                    }

                    fileMode = FileMode.CreateNew;
                    createAction = Smb2CreateAction.Created;
                    break;
                case Smb2CreateDisposition.OpenIf:
                    fileMode = FileMode.OpenOrCreate;
                    createAction = exists ? Smb2CreateAction.Opened : Smb2CreateAction.Created;
                    break;
                case Smb2CreateDisposition.Overwrite:
                    if (!exists)
                    {
                        return OpenCifsFileSystemCreateResult.Failure(NtStatus.ObjectNameNotFound);
                    }

                    fileMode = FileMode.Truncate;
                    createAction = Smb2CreateAction.Overwritten;
                    break;
                case Smb2CreateDisposition.OverwriteIf:
                    fileMode = FileMode.Create;
                    createAction = exists ? Smb2CreateAction.Overwritten : Smb2CreateAction.Created;
                    break;
                default:
                    return OpenCifsFileSystemCreateResult.Failure(NtStatus.InvalidParameter);
            }

            // Windows refuses to truncate or replace a file whose HIDDEN or SYSTEM attribute the caller does not restate
            // (CreateFile with CREATE_ALWAYS or TRUNCATE_EXISTING fails with ERROR_ACCESS_DENIED), and FileStream cannot
            // restate them. The server has already applied that rule to the attributes the client sent ([MS-FSA]
            // 2.1.5.1.2), so the host attributes are lifted for the call and the requested ones written after it.
            SystemFileAttributes? liftedAttributes = exists && (fileMode == FileMode.Create || fileMode == FileMode.Truncate)
                ? LiftHiddenAndSystemForOverwrite(fullPath)
                : null;
            FileStream? stream = null;
            NtStatus openFailure = NtStatus.Success;

            try
            {
                stream = new FileStream(fullPath, fileMode, DetermineFileAccess(request.GrantedAccess != 0 ? request.GrantedAccess : request.DesiredAccess, fileMode), FileShare.ReadWrite | FileShare.Delete);
            }
            catch (DirectoryNotFoundException)
            {
                openFailure = NtStatus.ObjectPathNotFound;
            }
            catch (FileNotFoundException)
            {
                openFailure = NtStatus.ObjectNameNotFound;
            }
            catch (UnauthorizedAccessException)
            {
                openFailure = NtStatus.AccessDenied;
            }
            catch (IOException)
            {
                openFailure = File.Exists(fullPath) && fileMode == FileMode.CreateNew ? NtStatus.ObjectNameCollision : NtStatus.AccessDenied;
            }

            if (stream == null)
            {
                RestoreLiftedAttributes(fullPath, liftedAttributes);
                return OpenCifsFileSystemCreateResult.Failure(openFailure);
            }

            ulong fileId = GetOrAssignFileId(request.Path);
            OpenCifsServerLocalFileHandle handle = new OpenCifsServerLocalFileHandle
            {
                FileId = fileId,
                IsDirectory = false,
                Stream = stream,
                WriteThrough = (request.CreateOptions & Smb2CreateOptions.WriteThrough) != 0
            };

            if (createAction == Smb2CreateAction.Created)
            {
                ResetTrackedState(fileId);
                PinCreationTime(fileId, fullPath, isDirectory: false);
            }

            if (createAction != Smb2CreateAction.Opened)
            {
                try
                {
                    WriteAttributes(fullPath, fileId, isDirectory: false, request.FileAttributes, throwOnFailure: true);
                }
                catch (Exception exception) when (exception is UnauthorizedAccessException || exception is IOException)
                {
                    stream.Dispose();

                    if (createAction == Smb2CreateAction.Created)
                    {
                        TryDeleteFile(fullPath);
                        lock (_Sync)
                        {
                            ForgetPath_NoLock(request.Path);
                        }
                    }
                    else
                    {
                        RestoreLiftedAttributes(fullPath, liftedAttributes);
                    }

                    return OpenCifsFileSystemCreateResult.Failure(NtStatus.AccessDenied);
                }

                lock (_Sync)
                {
                    _DeclaredAllocationSizes[fileId] = Math.Max(request.AllocationSize, 0L);
                }
            }

            if (createAction == Smb2CreateAction.Overwritten || createAction == Smb2CreateAction.Superseded)
            {
                // Truncating an existing file is a modification: advance the last-write and change times even when no
                // data is written afterwards (for example an empty overwrite).
                ApplyTimestampUpdates(handle, OpenCifsFileTimestampUpdates.LastWrite | OpenCifsFileTimestampUpdates.Change);
            }

            return OpenCifsFileSystemCreateResult.Success(handle, createAction, BuildInformation(request.Path, fullPath, isDirectory: false, handle));
        }

        private static FileAccess DetermineFileAccess(uint desiredAccess, FileMode fileMode)
        {
            const uint genericAll = 0x10000000U;
            const uint genericRead = 0x80000000U;
            const uint genericWrite = 0x40000000U;
            const uint fileReadData = 0x00000001U;
            const uint fileWriteData = 0x00000002U;
            const uint fileAppendData = 0x00000004U;
            const uint maximumAllowed = 0x02000000U;
            bool canRead = (desiredAccess & (genericAll | genericRead | fileReadData | maximumAllowed)) != 0;
            bool canWrite = (desiredAccess & (genericAll | genericWrite | fileWriteData | fileAppendData | maximumAllowed)) != 0;

            if (fileMode == FileMode.Truncate || fileMode == FileMode.Create || fileMode == FileMode.CreateNew)
            {
                // Truncating or creating requires a writable handle on the host even when the client only asked for
                // attribute access; the server has already authorized the disposition.
                return canRead ? FileAccess.ReadWrite : FileAccess.Write;
            }

            if (canRead && canWrite)
            {
                return FileAccess.ReadWrite;
            }

            if (canWrite)
            {
                return FileAccess.Write;
            }

            return FileAccess.Read;
        }

        private OpenCifsServerLocalFileHandle GetHandle(IOpenCifsFileHandle handle)
        {
            ArgumentNullException.ThrowIfNull(handle);

            if (handle is not OpenCifsServerLocalFileHandle localHandle)
            {
                throw new ArgumentException("The handle was not created by this file system.", nameof(handle));
            }

            if (localHandle.IsClosed)
            {
                throw new OpenCifsFileSystemException(NtStatus.FileClosed, "The handle is closed.");
            }

            return localHandle;
        }

        private FileStream GetStream(IOpenCifsFileHandle handle)
        {
            OpenCifsServerLocalFileHandle localHandle = GetHandle(handle);

            if (localHandle.IsDirectory || localHandle.Stream == null)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "The handle does not refer to an open file.");
            }

            return localHandle.Stream;
        }

        private static void ValidateOffset(long offset)
        {
            if (offset < 0)
            {
                throw new OpenCifsFileSystemException(NtStatus.InvalidParameter, "Offsets and sizes cannot be negative.");
            }
        }

        private string ResolveFullPath(string relativePath)
        {
            if (relativePath.Length == 0)
            {
                return _HostRootPath;
            }

            string candidate;

            if (OperatingSystem.IsWindows())
            {
                // Win32 normalization would turn "a." into "a" and "CON" into the console device, so the name is
                // appended to the extended-length root as it is. Only a caller of this class directly passes "..".
                if (!OpenCifsServerLocalHostPath.TryCombine(_HostRootPath, relativePath, out candidate))
                {
                    throw new OpenCifsFileSystemException(NtStatus.ObjectPathNotFound, "The path resolves outside the share root.");
                }
            }
            else
            {
                candidate = Path.GetFullPath(Path.Combine(RootPath, relativePath.Replace('\\', Path.DirectorySeparatorChar)));
            }

            string rootPrefix = _HostRootPath.EndsWith(Path.DirectorySeparatorChar) ? _HostRootPath : _HostRootPath + Path.DirectorySeparatorChar;

            if (!candidate.StartsWith(rootPrefix, StringComparison.Ordinal))
            {
                // The server resolves "." and ".." before a path reaches the store ([MS-FSCC] 2.1.5.1, [MS-SMB2]
                // 3.3.5.9), so only a caller of this class directly can get here.
                throw new OpenCifsFileSystemException(NtStatus.ObjectPathNotFound, "The path resolves outside the share root.");
            }

            if (!IsContained(candidate))
            {
                // A symbolic link (or junction) on the way resolves outside the share. Such a link is not part of the
                // share's object store, so it is refused like an object the caller has no access to ([MS-FSA] 2.1.5.1);
                // see docs/security.md.
                throw new OpenCifsFileSystemException(NtStatus.AccessDenied, "The path resolves outside the share root through a symbolic link.");
            }

            return candidate;
        }

        /// <summary>
        /// Whether <paramref name="fullPath" />, with every symbolic link on the way resolved as the operating system
        /// would resolve it, is the share root or below it. The root is resolved the same way, so a root reached
        /// through a link (macOS /var, for example) compares correctly.
        /// </summary>
        private bool IsContained(string fullPath)
        {
            if (!OpenCifsServerLocalPathResolver.TryResolve(_HostRootPath, out string resolvedRoot) ||
                !OpenCifsServerLocalPathResolver.TryResolve(fullPath, out string resolvedPath))
            {
                return false;
            }

            if (OperatingSystem.IsWindows())
            {
                // A link target has no extended-length prefix even when the path that led to it had one.
                resolvedRoot = OpenCifsServerLocalHostPath.StripExtendedLength(resolvedRoot);
                resolvedPath = OpenCifsServerLocalHostPath.StripExtendedLength(resolvedPath);
            }

            StringComparison comparison = _Capabilities.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
            return OpenCifsServerLocalPathResolver.IsWithin(resolvedPath, resolvedRoot, comparison);
        }

        /// <summary>
        /// <see cref="IsContained" /> for an entry of a directory already known to be inside the share: an entry that
        /// is not a link is inside, so only links are resolved.
        /// </summary>
        private bool IsEntryContained(string childFullPath)
        {
            try
            {
                if (new FileInfo(childFullPath).LinkTarget == null)
                {
                    return true;
                }
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException)
            {
                return false;
            }

            return IsContained(childFullPath);
        }

        private string GetCurrentPath(OpenCifsServerLocalFileHandle handle)
        {
            lock (_Sync)
            {
                if (_PathsById.TryGetValue(handle.FileId, out string? path))
                {
                    return path;
                }
            }

            throw new OpenCifsFileSystemException(NtStatus.FileDeleted, "The file behind the handle no longer exists.");
        }

        private ulong GetOrAssignFileId(string relativePath)
        {
            lock (_Sync)
            {
                if (_IdsByPath.TryGetValue(relativePath, out ulong fileId))
                {
                    return fileId;
                }

                fileId = _NextFileId++;
                _IdsByPath[relativePath] = fileId;
                _PathsById[fileId] = relativePath;
                return fileId;
            }
        }

        private void ResetTrackedState(ulong fileId)
        {
            lock (_Sync)
            {
                _TrackedTimes.Remove(fileId);
                _DeclaredAllocationSizes.Remove(fileId);
            }

            _DosAttributes.Forget(fileId);
        }

        private void ForgetPath_NoLock(string relativePath)
        {
            List<string> removedPaths = new List<string>();

            foreach (KeyValuePair<string, ulong> entry in _IdsByPath)
            {
                if (_PathComparer.Equals(entry.Key, relativePath) ||
                    OpenCifsServerPathUtilities.IsDescendantOf(entry.Key, relativePath, _Capabilities.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase))
                {
                    removedPaths.Add(entry.Key);
                }
            }

            for (int index = 0; index < removedPaths.Count; index++)
            {
                if (_IdsByPath.Remove(removedPaths[index], out ulong fileId))
                {
                    _PathsById.Remove(fileId);
                    _TrackedTimes.Remove(fileId);
                    _DeclaredAllocationSizes.Remove(fileId);
                    _DosAttributes.Forget(fileId);
                }
            }
        }

        private void MovePath_NoLock(string sourcePath, string destinationPath, bool isDirectory)
        {
            List<KeyValuePair<string, ulong>> moved = new List<KeyValuePair<string, ulong>>();
            StringComparison comparison = _Capabilities.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

            foreach (KeyValuePair<string, ulong> entry in _IdsByPath)
            {
                if (_PathComparer.Equals(entry.Key, sourcePath))
                {
                    moved.Add(new KeyValuePair<string, ulong>(destinationPath, entry.Value));
                }
                else if (isDirectory && OpenCifsServerPathUtilities.IsDescendantOf(entry.Key, sourcePath, comparison))
                {
                    moved.Add(new KeyValuePair<string, ulong>(destinationPath + entry.Key.Substring(sourcePath.Length), entry.Value));
                }
            }

            for (int index = 0; index < moved.Count; index++)
            {
                string oldPath = _PathsById[moved[index].Value];
                _IdsByPath.Remove(oldPath);
            }

            for (int index = 0; index < moved.Count; index++)
            {
                _IdsByPath[moved[index].Key] = moved[index].Value;
                _PathsById[moved[index].Value] = moved[index].Key;
            }
        }

        private OpenCifsFileInformation BuildInformation(string relativePath, string fullPath, bool isDirectory, OpenCifsServerLocalFileHandle? handle = null)
        {
            ulong fileId = handle?.FileId ?? GetOrAssignFileId(relativePath);
            OpenCifsServerLocalTrackedTimes times = GetOrCreateTrackedTimes(fileId, fullPath, isDirectory);
            OpenCifsFileInformation information = new OpenCifsFileInformation
            {
                FileId = fileId,
                IsDirectory = isDirectory
            };

            lock (_Sync)
            {
                information.CreationTimeUtc = times.CreationTimeUtc;
                information.LastAccessTimeUtc = times.LastAccessTimeUtc;
                information.LastWriteTimeUtc = times.LastWriteTimeUtc;
                information.ChangeTimeUtc = times.ChangeTimeUtc;
            }

            if (isDirectory)
            {
                DirectoryInfo directoryInfo = new DirectoryInfo(fullPath);
                information.FileAttributes = directoryInfo.Exists
                    ? ReadAttributes(fullPath, fileId, directoryInfo.Attributes) | ProtocolFileAttributes.Directory
                    : ProtocolFileAttributes.Directory;
                return information;
            }

            long length;
            SystemFileAttributes attributes;

            if (handle?.Stream != null)
            {
                length = handle.Stream.Length;
                attributes = File.Exists(fullPath) ? File.GetAttributes(fullPath) : SystemFileAttributes.Normal;
            }
            else
            {
                FileInfo fileInfo = new FileInfo(fullPath);
                length = fileInfo.Exists ? fileInfo.Length : 0;
                attributes = fileInfo.Exists ? fileInfo.Attributes : SystemFileAttributes.Normal;
            }

            information.EndOfFile = length;
            information.FileAttributes = ReadAttributes(fullPath, fileId, attributes);

            lock (_Sync)
            {
                information.AllocationSize = _DeclaredAllocationSizes.TryGetValue(fileId, out long declared)
                    ? Math.Max(declared, length)
                    : length;
            }

            return information;
        }

        private void EnsureDeclaredAllocationSize(ulong fileId, long endOfFile)
        {
            lock (_Sync)
            {
                if (_DeclaredAllocationSizes.TryGetValue(fileId, out long declared) && declared >= endOfFile)
                {
                    return;
                }

                _DeclaredAllocationSizes[fileId] = endOfFile;
            }
        }

        private void PinCreationTime(ulong fileId, string fullPath, bool isDirectory)
        {
            // Linux file systems without a birth time derive "creation" from times that later writes change, so the
            // value reported for a file this server created is kept alongside the DOS attributes.
            OpenCifsServerLocalTrackedTimes times = GetOrCreateTrackedTimes(fileId, fullPath, isDirectory);
            DateTime creationTimeUtc;

            lock (_Sync)
            {
                creationTimeUtc = times.CreationTimeUtc;
            }

            _DosAttributes.WriteCreationTime(fullPath, creationTimeUtc);
        }

        private OpenCifsServerLocalTrackedTimes GetOrCreateTrackedTimes(ulong fileId, string fullPath, bool isDirectory)
        {
            lock (_Sync)
            {
                if (_TrackedTimes.TryGetValue(fileId, out OpenCifsServerLocalTrackedTimes? existing))
                {
                    return existing;
                }
            }

            FileSystemInfo info = isDirectory ? new DirectoryInfo(fullPath) : new FileInfo(fullPath);
            OpenCifsServerLocalTrackedTimes times = new OpenCifsServerLocalTrackedTimes();

            if (info.Exists)
            {
                times.CreationTimeUtc = _DosAttributes.TryReadCreationTime(fullPath) ?? info.CreationTimeUtc;
                times.LastAccessTimeUtc = info.LastAccessTimeUtc;
                times.LastWriteTimeUtc = info.LastWriteTimeUtc;
                times.ChangeTimeUtc = info.LastWriteTimeUtc;
            }
            else
            {
                times.CreationTimeUtc = DateTime.FromFileTimeUtc(0);
                times.LastAccessTimeUtc = DateTime.FromFileTimeUtc(0);
                times.LastWriteTimeUtc = DateTime.FromFileTimeUtc(0);
                times.ChangeTimeUtc = DateTime.FromFileTimeUtc(0);
            }

            lock (_Sync)
            {
                if (_TrackedTimes.TryGetValue(fileId, out OpenCifsServerLocalTrackedTimes? raced))
                {
                    return raced;
                }

                _TrackedTimes[fileId] = times;
                return times;
            }
        }

        private void ApplyTimestampUpdates(OpenCifsServerLocalFileHandle handle, OpenCifsFileTimestampUpdates updates)
        {
            if (updates == OpenCifsFileTimestampUpdates.None)
            {
                return;
            }

            string relativePath = GetCurrentPath(handle);
            string fullPath = ResolveFullPath(relativePath);
            OpenCifsServerLocalTrackedTimes times = GetOrCreateTrackedTimes(handle.FileId, fullPath, handle.IsDirectory);
            DateTime now = DateTime.UtcNow;

            if ((updates & OpenCifsFileTimestampUpdates.LastAccess) != 0)
            {
                SetTime(handle, fullPath, now, TimeField.LastAccess);
                lock (_Sync)
                {
                    times.LastAccessTimeUtc = now;
                }
            }

            if ((updates & OpenCifsFileTimestampUpdates.LastWrite) != 0)
            {
                SetTime(handle, fullPath, now, TimeField.LastWrite);
                lock (_Sync)
                {
                    times.LastWriteTimeUtc = now;
                }
            }

            if ((updates & OpenCifsFileTimestampUpdates.Change) != 0)
            {
                lock (_Sync)
                {
                    times.ChangeTimeUtc = now;
                }
            }
        }

        private static void SetTime(OpenCifsServerLocalFileHandle handle, string fullPath, DateTime utcValue, TimeField field)
        {
            // Stamp the time through the handle that wrote the data when it can. NTFS treats a time set on a handle as
            // explicitly set for that handle and does not overwrite it with its own clock when the handle is later
            // flushed or closed; a separate path-based handle let NTFS replace it at close, so the time on disk drifted
            // from the value clients had already observed.
            FileStream? stream = handle.Stream;

            if (stream != null && stream.CanWrite && !stream.SafeFileHandle.IsClosed)
            {
                try
                {
                    switch (field)
                    {
                        case TimeField.Creation:
                            File.SetCreationTimeUtc(stream.SafeFileHandle, utcValue);
                            return;
                        case TimeField.LastAccess:
                            File.SetLastAccessTimeUtc(stream.SafeFileHandle, utcValue);
                            return;
                        default:
                            File.SetLastWriteTimeUtc(stream.SafeFileHandle, utcValue);
                            return;
                    }
                }
                catch (UnauthorizedAccessException)
                {
                }
                catch (IOException)
                {
                }
                catch (PlatformNotSupportedException)
                {
                }
            }

            try
            {
                switch (field)
                {
                    case TimeField.Creation:
                        if (handle.IsDirectory)
                        {
                            Directory.SetCreationTimeUtc(fullPath, utcValue);
                        }
                        else
                        {
                            File.SetCreationTimeUtc(fullPath, utcValue);
                        }

                        return;
                    case TimeField.LastAccess:
                        if (handle.IsDirectory)
                        {
                            Directory.SetLastAccessTimeUtc(fullPath, utcValue);
                        }
                        else
                        {
                            File.SetLastAccessTimeUtc(fullPath, utcValue);
                        }

                        return;
                    default:
                        if (handle.IsDirectory)
                        {
                            Directory.SetLastWriteTimeUtc(fullPath, utcValue);
                        }
                        else
                        {
                            File.SetLastWriteTimeUtc(fullPath, utcValue);
                        }

                        return;
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Read-only files reject time changes on some platforms; the tracked value still reflects the change.
            }
            catch (IOException)
            {
            }
        }

        private void WriteAttributes(string fullPath, ulong fileId, bool isDirectory, ProtocolFileAttributes attributes, bool throwOnFailure)
        {
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    SystemFileAttributes mapped = OpenCifsServerLocalFileAttributeMapper.ToSystem(attributes);
                    File.SetAttributes(fullPath, isDirectory ? mapped | SystemFileAttributes.Directory : mapped);
                    return;
                }

                // Linux and macOS have no native DOS attributes: the full set goes to user.DOSATTRIB, and read-only also
                // clears the write permission bits of a file so local programs see it. Changing an extended attribute
                // needs write permission, so read-only is lifted before and applied after the attribute is written.
                bool readOnly = (attributes & ProtocolFileAttributes.ReadOnly) != 0;

                if (!isDirectory && !readOnly)
                {
                    SetNativeReadOnly(fullPath, readOnly: false);
                }

                _DosAttributes.Write(fullPath, fileId, attributes);

                if (!isDirectory && readOnly)
                {
                    SetNativeReadOnly(fullPath, readOnly: true);
                }
            }
            catch (Exception exception) when (!throwOnFailure && (exception is UnauthorizedAccessException || exception is IOException))
            {
            }
        }

        private static SystemFileAttributes? LiftHiddenAndSystemForOverwrite(string fullPath)
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            try
            {
                SystemFileAttributes current = File.GetAttributes(fullPath);
                SystemFileAttributes lifted = current & ~(SystemFileAttributes.Hidden | SystemFileAttributes.System);

                if (lifted == current)
                {
                    return null;
                }

                File.SetAttributes(fullPath, lifted == 0 ? SystemFileAttributes.Normal : lifted);
                return current;
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException || exception is IOException)
            {
                // The open that follows fails with the status the host gives, as it would have without this step.
                return null;
            }
        }

        private static void RestoreLiftedAttributes(string fullPath, SystemFileAttributes? liftedAttributes)
        {
            if (!liftedAttributes.HasValue)
            {
                return;
            }

            try
            {
                File.SetAttributes(fullPath, liftedAttributes.Value);
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException || exception is IOException)
            {
            }
        }

        private static void SetNativeReadOnly(string fullPath, bool readOnly)
        {
            SystemFileAttributes current = File.GetAttributes(fullPath);
            SystemFileAttributes desired = readOnly ? current | SystemFileAttributes.ReadOnly : current & ~SystemFileAttributes.ReadOnly;

            if (desired != current)
            {
                File.SetAttributes(fullPath, desired);
            }
        }

        private ProtocolFileAttributes ReadAttributes(string fullPath, ulong fileId, SystemFileAttributes native)
        {
            if (!OperatingSystem.IsWindows())
            {
                ProtocolFileAttributes? stored = _DosAttributes.TryRead(fullPath, fileId);

                if (stored.HasValue)
                {
                    return stored.Value;
                }
            }

            // A symbolic link inside the share is followed, not served as a reparse point (the store has no reparse
            // data to return), so FILE_ATTRIBUTE_REPARSE_POINT is not reported for it ([MS-FSCC] 2.6).
            return OpenCifsServerLocalFileAttributeMapper.ToProtocol(native) & ~(ProtocolFileAttributes.Directory | ProtocolFileAttributes.ReparsePoint);
        }

        private static void TryClearReadOnly(string fullPath)
        {
            try
            {
                SystemFileAttributes attributes = File.GetAttributes(fullPath);

                if ((attributes & SystemFileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(fullPath, attributes & ~SystemFileAttributes.ReadOnly);
                }
            }
            catch (UnauthorizedAccessException)
            {
            }
            catch (IOException)
            {
            }
        }

        private static void TryDeleteFile(string fullPath)
        {
            try
            {
                TryClearReadOnly(fullPath);
                File.Delete(fullPath);
            }
            catch (UnauthorizedAccessException)
            {
            }
            catch (IOException)
            {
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

        private static DriveInfo? TryGetDriveInfo(string volumeRoot)
        {
            try
            {
                return new DriveInfo(volumeRoot);
            }
            catch (ArgumentException)
            {
                return null;
            }
            catch (IOException)
            {
                return null;
            }
        }

        private static string DetectFileSystemName(string rootPath)
        {
            DriveInfo? drive = TryGetDriveInfo(Path.GetPathRoot(rootPath) ?? rootPath);

            if (drive != null)
            {
                try
                {
                    if (drive.IsReady && !string.IsNullOrWhiteSpace(drive.DriveFormat))
                    {
                        return drive.DriveFormat;
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }

            return "NTFS";
        }

        private static bool ProbeCaseSensitivity(string rootPath)
        {
            string probeName = ".opencifs-case-probe-" + Guid.NewGuid().ToString("N");
            string lowerPath = Path.Combine(rootPath, probeName.ToLowerInvariant());
            string upperPath = Path.Combine(rootPath, probeName.ToUpperInvariant());

            try
            {
                using (new FileStream(lowerPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                }

                try
                {
                    return !File.Exists(upperPath);
                }
                finally
                {
                    File.Delete(lowerPath);
                }
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException)
            {
                return OperatingSystem.IsLinux();
            }
        }

        private static DateTime ClampFileTime(DateTime utcValue)
        {
            if (utcValue.Kind != DateTimeKind.Utc)
            {
                utcValue = utcValue.ToUniversalTime();
            }

            DateTime minimum = DateTime.FromFileTimeUtc(0);
            return utcValue < minimum ? minimum : utcValue;
        }

        private static uint ComputeOpaqueVolumeSerialNumber(string volumeRoot)
        {
            string normalizedVolumeRoot = volumeRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToUpperInvariant();
            uint hash = 2166136261;

            for (int index = 0; index < normalizedVolumeRoot.Length; index++)
            {
                hash ^= normalizedVolumeRoot[index];
                hash *= 16777619;
            }

            return hash;
        }
    }
}
