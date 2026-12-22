namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    public sealed partial class OpenCifsServerHost
    {
        private const uint InvalidDesiredAccessMask = 0x0CE0FE00U;
        private const int AllocationSizeContextDataLength = 8;
        private const uint FileAllAccess = 0x001F01FFU;
        private const uint ReadOnlyClearedAccess = 0x00000046U;

        private const ProtocolFileAttributes SettableFileAttributes =
            ProtocolFileAttributes.ReadOnly |
            ProtocolFileAttributes.Hidden |
            ProtocolFileAttributes.System |
            ProtocolFileAttributes.Archive |
            ProtocolFileAttributes.Temporary |
            ProtocolFileAttributes.Offline |
            ProtocolFileAttributes.NotContentIndexed;

        /// <summary>
        /// Handle an SMB2 create request ([MS-SMB2] 3.3.5.9).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Create request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Create result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2CreateResponse>> HandleCreateAsync(ulong sessionId, uint treeId, Smb2CreateRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            await ReleaseExpiredDurableOpensAsync(cancellationToken).ConfigureAwait(false);

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord, out ServerTreeRecord? treeRecord) || sessionRecord == null || treeRecord == null)
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2CreateResponse());
            }

            NtStatus requestStatus = OpenCifsServerRequestChecks.CheckCreate(request);

            if (requestStatus != NtStatus.Success)
            {
                return CreateOperationResult(requestStatus, new Smb2CreateResponse());
            }

            if (TryMatchDfsReferral(treeRecord.ShareName, request.Name, out _, out _))
            {
                return CreateOperationResult(NtStatus.PathNotCovered, new Smb2CreateResponse());
            }

            Smb2CreateContext[] createContexts;

            try
            {
                createContexts = Smb2CreateContextCodec.Decode(request.CreateContexts);
            }
            catch (ProtocolEncodingException)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            bool durableHandleRequested = false;
            Smb2DurableHandleRequestV2Context? durableHandleRequestV2Context = null;
            Smb2DurableHandleReconnectContext? durableHandleReconnectContext = null;
            Smb2DurableHandleReconnectV2Context? durableHandleReconnectV2Context = null;
            Smb2CreateRequestLeaseContext? leaseRequestContext = null;
            long requestedAllocationSize = 0;
            bool maximalAccessRequested = false;
            bool diskIdRequested = false;

            for (int index = 0; index < createContexts.Length; index++)
            {
                Smb2CreateContext createContext = createContexts[index];

                if (IsCreateContextName(createContext, "TWrp"))
                {
                    // [MS-SMB2] 3.3.5.9.4: no previous version exists for the timestamp because the file systems expose
                    // no snapshots.
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                }

                if (IsCreateContextName(createContext, "QFid"))
                {
                    diskIdRequested = true;
                    continue;
                }

                if (IsCreateContextName(createContext, "MxAc"))
                {
                    maximalAccessRequested = true;
                    continue;
                }

                if (IsCreateContextName(createContext, "AlSi"))
                {
                    // [MS-SMB2] 2.2.13.2.6: an 8-byte AllocationSize for a newly created or overwritten file.
                    if (createContext.Data.Length != AllocationSizeContextDataLength)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                    }

                    requestedAllocationSize = BitConverter.ToInt64(createContext.Data, 0);

                    if (requestedAllocationSize < 0)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                    }

                    continue;
                }

                if (Smb2DurableHandleRequestContext.IsMatch(createContext))
                {
                    durableHandleRequested = true;
                    continue;
                }

                if (Smb2DurableHandleReconnectContext.IsMatch(createContext))
                {
                    durableHandleReconnectContext = Smb2DurableHandleReconnectContext.ReadFrom(createContext);
                    continue;
                }

                if (Smb2DurableHandleRequestV2Context.IsMatch(createContext))
                {
                    durableHandleRequested = true;
                    durableHandleRequestV2Context = Smb2DurableHandleRequestV2Context.ReadFrom(createContext);
                    continue;
                }

                if (Smb2DurableHandleReconnectV2Context.IsMatch(createContext))
                {
                    durableHandleReconnectV2Context = Smb2DurableHandleReconnectV2Context.ReadFrom(createContext);
                    continue;
                }

                if (Smb2CreateRequestLeaseContext.IsMatch(createContext))
                {
                    leaseRequestContext = Smb2CreateRequestLeaseContext.ReadFrom(createContext);
                    continue;
                }
            }

            if (treeRecord.IsNamedPipeShare)
            {
                return HandleNamedPipeCreate(sessionRecord, treeRecord, request, createContexts);
            }

            IOpenCifsFileSystem fileSystem = treeRecord.FileSystem!;

            if ((durableHandleRequestV2Context != null || durableHandleReconnectV2Context != null) &&
                (_NegotiatedDialect == null || _NegotiatedDialect.Value < SmbDialect.Smb30))
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (durableHandleRequestV2Context != null && (durableHandleRequestV2Context.Flags & Smb2DurableHandleFlags.Persistent) != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (durableHandleReconnectV2Context != null && (durableHandleReconnectV2Context.Flags & Smb2DurableHandleFlags.Persistent) != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            bool isShareRootOpenRequest = IsShareRootOpenRequest(request);

            if (request.Name.Length == 0 && !isShareRootOpenRequest)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (!TryResolveSharePath(request.Name, fileSystem, out string relativePath, out bool hasTrailingSeparator, out NtStatus pathStatus))
            {
                return CreateOperationResult(pathStatus, new Smb2CreateResponse());
            }

            string fullPath = OpenCifsServerPathUtilities.CombineLogical(treeRecord.ShareName, relativePath);

            if (durableHandleReconnectContext != null)
            {
                return await HandleDurableReconnectCreateAsync(
                    sessionRecord,
                    treeRecord,
                    request,
                    fullPath,
                    durableHandleReconnectContext.PersistentFileId,
                    durableCreateGuid: null,
                    leaseRequestContext,
                    cancellationToken).ConfigureAwait(false);
            }

            if (durableHandleReconnectV2Context != null)
            {
                return await HandleDurableReconnectCreateAsync(
                    sessionRecord,
                    treeRecord,
                    request,
                    fullPath,
                    durableHandleReconnectV2Context.PersistentFileId,
                    durableHandleReconnectV2Context.CreateGuid,
                    leaseRequestContext,
                    cancellationToken).ConfigureAwait(false);
            }

            if (Options.RequestCallbacks?.CreateCallback != null)
            {
                NtStatus? callbackStatus = Options.RequestCallbacks.CreateCallback(new OpenCifsServerCreateContext
                {
                    SessionId = sessionId,
                    TreeId = treeId,
                    ShareName = treeRecord.ShareName,
                    Path = relativePath,
                    Request = request
                });

                if (callbackStatus.HasValue && callbackStatus.Value != NtStatus.Success)
                {
                    return CreateOperationResult(callbackStatus.Value, new Smb2CreateResponse());
                }
            }

            // [MS-FSA] 2.1.5.1: parameter validation that precedes any name lookup.
            if ((request.DesiredAccess & InvalidDesiredAccessMask) != 0 || request.DesiredAccess == 0)
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2CreateResponse());
            }

            bool deleteOnClose = (request.CreateOptions & Smb2CreateOptions.DeleteOnClose) != 0;

            if (deleteOnClose && !CanDelete(request.DesiredAccess))
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            OpenCifsServerCallerContext callerContext = CreateCallerContext(sessionRecord, treeId, treeRecord.ShareName);
            OpenCifsFileInformation? existing;

            try
            {
                existing = await fileSystem.LookupAsync(callerContext, relativePath, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
            }

            bool existsDirectory = existing != null && existing.IsDirectory;
            bool existsFile = existing != null && !existing.IsDirectory;
            bool isDirectoryRequest = isShareRootOpenRequest ||
                (request.CreateOptions & Smb2CreateOptions.DirectoryFile) != 0 ||
                (existsDirectory && (request.CreateOptions & Smb2CreateOptions.NonDirectoryFile) == 0);

            if (!isDirectoryRequest && existsDirectory)
            {
                return CreateOperationResult(NtStatus.FileIsADirectory, new Smb2CreateResponse());
            }

            if (isDirectoryRequest && existsFile)
            {
                NtStatus status = request.CreateDisposition == Smb2CreateDisposition.Create
                    ? NtStatus.ObjectNameCollision
                    : NtStatus.NotADirectory;
                return CreateOperationResult(status, new Smb2CreateResponse());
            }

            if (hasTrailingSeparator && !isDirectoryRequest)
            {
                // [MS-FSA] 2.1.5.1: a trailing backslash names a directory.
                return CreateOperationResult(NtStatus.ObjectNameInvalid, new Smb2CreateResponse());
            }

            if (relativePath.Length != 0)
            {
                OpenCifsFileInformation? parent;

                try
                {
                    parent = await fileSystem.LookupAsync(callerContext, OpenCifsServerPathUtilities.GetParent(relativePath) ?? string.Empty, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                }

                if (parent == null || !parent.IsDirectory)
                {
                    return CreateOperationResult(NtStatus.ObjectPathNotFound, new Smb2CreateResponse());
                }
            }

            bool exists = isDirectoryRequest ? existsDirectory : existsFile;
            ulong? existingFileId = exists ? existing!.FileId : null;
            bool canWrite = CanWrite(request.DesiredAccess);
            bool canRead = CanRead(request.DesiredAccess);
            bool canWriteData = CanWriteData(request.DesiredAccess);
            bool canReadData = CanReadData(request.DesiredAccess);
            bool canDelete = CanDelete(request.DesiredAccess);
            bool leaseRequested = !isDirectoryRequest &&
                request.RequestedOplockLevel == Smb2OplockLevel.Lease &&
                leaseRequestContext != null &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb21;
            OpenCifsServerLeaseRecord? existingLeaseRecord = null;
            Smb2LeaseState grantedLeaseState = Smb2LeaseState.None;
            bool leaseBreakInProgress = false;
            StringComparison pathComparison = GetPathComparison(fileSystem);

            if (leaseRequested)
            {
                _SharedState.TryGetLeaseRecord(_NegotiatedClientGuid, leaseRequestContext!.LeaseKey, out existingLeaseRecord);

                if (existingLeaseRecord != null &&
                    !string.Equals(existingLeaseRecord.FullPath, fullPath, pathComparison))
                {
                    return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                }

                grantedLeaseState = DetermineGrantedCreateLeaseState(fileSystem, existingFileId, existingLeaseRecord, NormalizeLeaseState(leaseRequestContext.LeaseState));
                leaseBreakInProgress = existingLeaseRecord != null && existingLeaseRecord.IsBreaking;
            }

            Smb2OplockLevel grantedOplockLevel = leaseRequested
                ? Smb2OplockLevel.Lease
                : DetermineGrantedCreateOplockLevel(request, isDirectoryRequest, fileSystem, existingFileId);

            // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: creating, overwriting or superseding adds FILE_WRITE_DATA (or DELETE) to
            // the access checked against the file's security, not to the access the client must request. The seam keeps
            // no security descriptors, so those checks pass.

            if (!TryValidateCreateOpenSemantics(fileSystem, existingFileId, fullPath, request.DesiredAccess, request.ShareAccess, out NtStatus openStatus))
            {
                return CreateOperationResult(openStatus, new Smb2CreateResponse());
            }

            NtStatus semanticStatus = ValidateCreateAgainstExistingFile(request, isDirectoryRequest, isShareRootOpenRequest, exists, existing, deleteOnClose);

            if (semanticStatus != NtStatus.Success)
            {
                return CreateOperationResult(semanticStatus, new Smb2CreateResponse());
            }

            OpenCifsFileSystemCreateRequest fileSystemRequest = new OpenCifsFileSystemCreateRequest
            {
                Path = relativePath,
                Disposition = request.CreateDisposition,
                CreateOptions = request.CreateOptions,
                IsDirectory = isDirectoryRequest,
                DesiredAccess = request.DesiredAccess,
                ShareAccess = request.ShareAccess,
                FileAttributes = NormalizeCreateFileAttributes(request.FileAttributes, isDirectoryRequest, existing),
                AllocationSize = 0
            };
            OpenCifsFileSystemCreateResult createResult;

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(isDirectoryRequest ? OpenCifsServerTelemetry.StorageCreateDirectory : OpenCifsServerTelemetry.StorageOpen))
            {
                try
                {
                    createResult = await fileSystem.CreateAsync(callerContext, fileSystemRequest, cancellationToken).ConfigureAwait(false);
                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                }
            }

            if (createResult.Status != NtStatus.Success || createResult.Handle == null || createResult.Information == null)
            {
                return CreateOperationResult(createResult.Status == NtStatus.Success ? NtStatus.InternalError : createResult.Status, new Smb2CreateResponse());
            }

            Smb2CreateAction createAction = createResult.CreateAction;
            OpenCifsFileInformation information = createResult.Information;

            if (requestedAllocationSize > 0 && !information.IsDirectory && createAction != Smb2CreateAction.Opened)
            {
                // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2.1: the new or overwritten file starts with the requested allocation.
                try
                {
                    await fileSystem.SetAllocationSizeAsync(callerContext, createResult.Handle, requestedAllocationSize, cancellationToken).ConfigureAwait(false);
                    information = await fileSystem.GetInformationAsync(callerContext, createResult.Handle, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    await fileSystem.CloseAsync(callerContext, createResult.Handle, cancellationToken).ConfigureAwait(false);
                    return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                }
            }
            bool appliedCreateFileAttributes = !isDirectoryRequest && createAction != Smb2CreateAction.Opened;
            bool durableHandleGranted = durableHandleRequested &&
                !isDirectoryRequest &&
                (grantedOplockLevel == Smb2OplockLevel.Batch ||
                 (leaseRequested && leaseRequestContext != null && LeaseStateSupportsDurableReconnect(leaseRequestContext.LeaseState)));
            bool durableHandleV2Granted = durableHandleGranted && durableHandleRequestV2Context != null;
            uint grantedDurableTimeoutMs = durableHandleGranted
                ? GetGrantedDurableHandleTimeoutMs(durableHandleRequestV2Context?.Timeout ?? 0)
                : 0;
            ulong fileId = _SharedState.AllocateFileId();
            OpenState openState = new OpenState();
            openState.Bind(fileId, fileId, request.Name.Length == 0 ? "\\" : request.Name);
            openState.SetOplockLevel(grantedOplockLevel);
            openState.SetDurable(
                durableHandleGranted,
                durableHandleV2Granted,
                durableHandleRequestV2Context?.CreateGuid ?? Guid.Empty,
                grantedDurableTimeoutMs,
                isPersistent: false);
            OpenCifsServerLeaseRecord? attachedLeaseRecord = null;

            if (leaseRequested && leaseRequestContext != null)
            {
                attachedLeaseRecord = existingLeaseRecord ?? _SharedState.GetOrAddLeaseRecord(_NegotiatedClientGuid, leaseRequestContext.LeaseKey, fullPath);
                attachedLeaseRecord.FullPath = fullPath;
                attachedLeaseRecord.LeaseState = grantedLeaseState;

                if (!leaseBreakInProgress)
                {
                    attachedLeaseRecord.PendingBreakLeaseState = grantedLeaseState;
                }

                attachedLeaseRecord.OpenCount++;
                openState.SetLease(attachedLeaseRecord.LeaseKey, grantedLeaseState);
            }

            ServerOpenRecord openRecord = new ServerOpenRecord
            {
                OwnerHost = this,
                SessionId = sessionId,
                TreeId = treeId,
                ShareName = treeRecord.ShareName,
                FileSystem = fileSystem,
                Handle = createResult.Handle,
                CallerContext = callerContext,
                FileId = information.FileId,
                RelativePath = relativePath,
                FullPath = fullPath,
                DesiredAccess = request.DesiredAccess,
                Mode = (uint)request.CreateOptions & OpenModeMask,
                ShareAccess = request.ShareAccess,
                CanRead = canRead,
                CanWrite = canWrite,
                CanReadData = canReadData,
                CanWriteData = canWriteData,
                CanDelete = canDelete,
                IsDirectory = isDirectoryRequest,
                GrantedOplockLevel = grantedOplockLevel,
                PendingOplockBreakLevel = grantedOplockLevel,
                LeaseRecord = attachedLeaseRecord,
                State = openState
            };
            sessionRecord.Opens[fileId] = openRecord;

            if (attachedLeaseRecord != null)
            {
                UpdateLeaseStateForTrackedOpens(attachedLeaseRecord);
            }

            if (deleteOnClose)
            {
                // [MS-FSA] 2.1.5.1.2.1: the checks a delete would make are applied now; the file becomes delete-pending
                // when this open is closed ([MS-FSA] 2.1.5.4), so other opens succeed until then.
                NtStatus deleteStatus = await CheckCanDeleteAsync(openRecord, cancellationToken).ConfigureAwait(false);

                if (deleteStatus != NtStatus.Success)
                {
                    await CloseOpenRecordAsync(sessionRecord, fileId, cancellationToken).ConfigureAwait(false);
                    return CreateOperationResult(deleteStatus, new Smb2CreateResponse());
                }

                openRecord.DeleteOnClose = true;
            }

            FileMetadata metadata = ToFileMetadata(information);
            List<Smb2CreateContext> responseCreateContexts = new List<Smb2CreateContext>();

            if (durableHandleGranted)
            {
                responseCreateContexts.Add(durableHandleV2Granted
                    ? new Smb2DurableHandleResponseV2Context
                    {
                        Timeout = grantedDurableTimeoutMs,
                        Flags = Smb2DurableHandleFlags.None
                    }.ToCreateContext()
                    : Smb2DurableHandleResponseContext.Create());
            }

            if (maximalAccessRequested)
            {
                responseCreateContexts.Add(CreateMaximalAccessResponseContext(metadata.FileAttributes, information.IsDirectory));
            }

            if (diskIdRequested)
            {
                // [MS-SMB2] 2.2.14.2.9, 3.3.5.9.9: DiskFileId carries the stable file ID; VolumeId is the volume serial
                // number the file system reports.
                // The open already exists, so a volume that cannot be queried leaves VolumeId zero instead of failing it.
                byte[] diskId = new byte[32];
                BitConverter.TryWriteBytes(diskId.AsSpan(0, 8), information.FileId);

                try
                {
                    OpenCifsFileSystemVolumeInformation volume = await fileSystem.GetVolumeInformationAsync(callerContext, cancellationToken).ConfigureAwait(false);
                    BitConverter.TryWriteBytes(diskId.AsSpan(16, 4), volume.VolumeSerialNumber);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                }
                responseCreateContexts.Add(new Smb2CreateContext
                {
                    Name = new byte[] { (byte)'Q', (byte)'F', (byte)'i', (byte)'d' },
                    Data = diskId
                });
            }

            if (attachedLeaseRecord != null)
            {
                responseCreateContexts.Add(new Smb2CreateResponseLeaseContext
                {
                    LeaseKey = attachedLeaseRecord.LeaseKey,
                    LeaseState = attachedLeaseRecord.LeaseState,
                    LeaseFlags = leaseBreakInProgress ? Smb2LeaseFlags.BreakInProgress : Smb2LeaseFlags.None
                }.ToCreateContext());
            }

            Smb2CreateResponse response = new Smb2CreateResponse
            {
                OplockLevel = grantedOplockLevel,
                Flags = 0,
                CreateAction = createAction,
                CreationTime = metadata.CreationTime,
                LastAccessTime = metadata.LastAccessTime,
                LastWriteTime = metadata.LastWriteTime,
                ChangeTime = metadata.ChangeTime,
                AllocationSize = metadata.AllocationSize,
                EndOfFile = metadata.EndOfFile,
                FileAttributes = metadata.FileAttributes,
                PersistentFileId = fileId,
                VolatileFileId = fileId,
                CreateContexts = responseCreateContexts.Count == 0
                    ? Array.Empty<byte>()
                    : Smb2CreateContextCodec.Encode(responseCreateContexts)
            };

            Smb2CreateResponseValidator.Validate(response);

            if (createAction == Smb2CreateAction.Created)
            {
                PublishNameChangeNotification(fullPath, isDirectoryRequest, FileNotifyAction.Added);
            }
            else if (createAction == Smb2CreateAction.Overwritten || createAction == Smb2CreateAction.Superseded)
            {
                PublishModifiedNotification(
                    fullPath,
                    FileNotifyChangeFilter.Size |
                    FileNotifyChangeFilter.LastWrite |
                    FileNotifyChangeFilter.Creation |
                    (appliedCreateFileAttributes ? FileNotifyChangeFilter.Attributes : FileNotifyChangeFilter.None));
            }

            if (!isDirectoryRequest)
            {
                QueueOplockBreakNotificationsForConflictingOpens(openRecord);
                QueueLeaseBreakNotificationsForConflictingOpens(openRecord);
            }

            return CreateOperationResult(NtStatus.Success, response);
        }

        private static bool TryResolveSharePath(string name, IOpenCifsFileSystem fileSystem, out string relativePath, out bool hasTrailingSeparator, out NtStatus status)
        {
            string candidate = name;
            hasTrailingSeparator = candidate.Length > 1 && (candidate[candidate.Length - 1] == '\\' || candidate[candidate.Length - 1] == '/');

            // [MS-FSCC] 2.1.5.3: "name::$DATA" names the default (unnamed) data stream of "name".
            if (candidate.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase))
            {
                candidate = candidate.Substring(0, candidate.Length - "::$DATA".Length);
            }

            if (!OpenCifsServerPathUtilities.TryNormalizeRelativePath(candidate, fileSystem.Capabilities.MaximumComponentNameLength, out relativePath, out status))
            {
                return false;
            }

            if (relativePath.IndexOf(':') >= 0 && !fileSystem.Capabilities.SupportsNamedStreams)
            {
                // A stream name on a file system without named streams is not a valid name ([MS-FSA] 2.1.5.1).
                status = NtStatus.ObjectNameInvalid;
                return false;
            }

            status = NtStatus.Success;
            return true;
        }

        private static NtStatus ValidateCreateAgainstExistingFile(Smb2CreateRequest request, bool isDirectoryRequest, bool isShareRootOpenRequest, bool exists, OpenCifsFileInformation? existing, bool deleteOnClose)
        {
            bool overwrite = request.CreateDisposition == Smb2CreateDisposition.Supersede ||
                request.CreateDisposition == Smb2CreateDisposition.Overwrite ||
                request.CreateDisposition == Smb2CreateDisposition.OverwriteIf;

            if (!exists)
            {
                if (request.CreateDisposition == Smb2CreateDisposition.Open || request.CreateDisposition == Smb2CreateDisposition.Overwrite)
                {
                    return NtStatus.ObjectNameNotFound;
                }

                if (isDirectoryRequest && overwrite)
                {
                    return NtStatus.InvalidParameter;
                }

                if (isDirectoryRequest && (request.FileAttributes & ProtocolFileAttributes.Temporary) != 0)
                {
                    // [MS-FSA] 2.1.5.1.1: a new directory cannot be temporary.
                    return NtStatus.InvalidParameter;
                }

                if (deleteOnClose && (request.FileAttributes & ProtocolFileAttributes.ReadOnly) != 0)
                {
                    // [MS-FSA] 2.1.5.1.1.
                    return NtStatus.CannotDelete;
                }

                return NtStatus.Success;
            }

            if (request.CreateDisposition == Smb2CreateDisposition.Create)
            {
                return NtStatus.ObjectNameCollision;
            }

            ProtocolFileAttributes attributes = existing!.FileAttributes;

            if (isDirectoryRequest)
            {
                if (overwrite)
                {
                    // [MS-FSA] 2.1.5.1.2: existing directories cannot be overwritten or superseded.
                    return isShareRootOpenRequest || request.Name.Length == 0 ? NtStatus.AccessDenied : NtStatus.ObjectNameCollision;
                }

                if (deleteOnClose && (attributes & ProtocolFileAttributes.ReadOnly) != 0)
                {
                    return NtStatus.CannotDelete;
                }

                return NtStatus.Success;
            }

            if (overwrite)
            {
                // [MS-FSA] 2.1.5.1.2: overwriting a hidden or system file must restate those attributes.
                if ((attributes & ProtocolFileAttributes.Hidden) != 0 && (request.FileAttributes & ProtocolFileAttributes.Hidden) == 0)
                {
                    return NtStatus.AccessDenied;
                }

                if ((attributes & ProtocolFileAttributes.System) != 0 && (request.FileAttributes & ProtocolFileAttributes.System) == 0)
                {
                    return NtStatus.AccessDenied;
                }
            }

            if ((attributes & ProtocolFileAttributes.ReadOnly) != 0)
            {
                // [MS-FSA] 2.1.5.1.2.1: no write or append access, and no overwrite, on a read-only file.
                if (overwrite || CanWriteData(request.DesiredAccess))
                {
                    return NtStatus.AccessDenied;
                }

                if (deleteOnClose)
                {
                    return NtStatus.CannotDelete;
                }
            }

            return NtStatus.Success;
        }

        private static ProtocolFileAttributes NormalizeCreateFileAttributes(ProtocolFileAttributes requested, bool isDirectoryRequest, OpenCifsFileInformation? existing)
        {
            // [MS-FSA] 2.1.5.1.1 and 2.1.5.1.2: only directly settable attributes are kept; data files are archived.
            ProtocolFileAttributes attributes = requested & SettableFileAttributes;

            if (isDirectoryRequest)
            {
                return attributes == ProtocolFileAttributes.None ? ProtocolFileAttributes.None : attributes | ProtocolFileAttributes.Directory;
            }

            attributes |= ProtocolFileAttributes.Archive;

            if (existing != null && (existing.FileAttributes & ProtocolFileAttributes.Encrypted) != 0)
            {
                attributes |= ProtocolFileAttributes.Encrypted;
            }

            return attributes;
        }

        private async Task<OpenCifsServerOperationResult<Smb2CreateResponse>> HandleDurableReconnectCreateAsync(
            ServerSessionRecord sessionRecord,
            ServerTreeRecord treeRecord,
            Smb2CreateRequest request,
            string fullPath,
            ulong persistentFileId,
            Guid? durableCreateGuid,
            Smb2CreateRequestLeaseContext? leaseRequestContext,
            CancellationToken cancellationToken)
        {
            OpenCifsServerOperationResult<Smb2CreateResponse> result = await HandleDurableReconnectCreateCoreAsync(
                sessionRecord,
                treeRecord,
                request,
                fullPath,
                persistentFileId,
                durableCreateGuid,
                leaseRequestContext,
                cancellationToken).ConfigureAwait(false);
            OpenCifsServerTelemetry.RecordDurableReconnect(result.Status);
            return result;
        }

        private async Task<OpenCifsServerOperationResult<Smb2CreateResponse>> HandleDurableReconnectCreateCoreAsync(
            ServerSessionRecord sessionRecord,
            ServerTreeRecord treeRecord,
            Smb2CreateRequest request,
            string fullPath,
            ulong persistentFileId,
            Guid? durableCreateGuid,
            Smb2CreateRequestLeaseContext? leaseRequestContext,
            CancellationToken cancellationToken)
        {
            if (request.Name.Length == 0 ||
                (request.CreateOptions & Smb2CreateOptions.DirectoryFile) != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (!_SharedState.TryTakeDetachedDurableOpen(persistentFileId, out OpenCifsServerDurableOpenRecord? durableOpenRecord) ||
                durableOpenRecord == null)
            {
                return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
            }

            bool reconnectAccepted = false;

            try
            {
                if (!string.Equals(durableOpenRecord.DurableOwnerUserName, sessionRecord.UserName, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(durableOpenRecord.DurableOwnerUserDomain, sessionRecord.UserDomain, StringComparison.OrdinalIgnoreCase))
                {
                    return CreateOperationResult(NtStatus.AccessDenied, new Smb2CreateResponse());
                }

                if (!string.Equals(durableOpenRecord.ShareName, treeRecord.ShareName, StringComparison.OrdinalIgnoreCase) ||
                    !ReferenceEquals(durableOpenRecord.FileSystem, treeRecord.FileSystem) ||
                    !string.Equals(durableOpenRecord.FullPath, fullPath, GetPathComparison(durableOpenRecord.FileSystem)))
                {
                    return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                }

                if (durableOpenRecord.Handle == null)
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                }

                if (durableOpenRecord.UsesDurableHandleV2)
                {
                    if (!durableCreateGuid.HasValue || durableCreateGuid.Value == Guid.Empty)
                    {
                        return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                    }

                    if (durableOpenRecord.DurableCreateGuid != durableCreateGuid.Value)
                    {
                        return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                    }
                }
                else if (durableCreateGuid.HasValue)
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                }

                OpenCifsServerLeaseRecord? attachedLeaseRecord = durableOpenRecord.LeaseRecord;

                if ((attachedLeaseRecord == null) != (leaseRequestContext == null))
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                }

                if (attachedLeaseRecord != null)
                {
                    if (attachedLeaseRecord.ClientGuid != _NegotiatedClientGuid ||
                        leaseRequestContext == null ||
                        !attachedLeaseRecord.LeaseKey.AsSpan().SequenceEqual(leaseRequestContext.LeaseKey) ||
                        !LeaseStateSupportsDurableReconnect(attachedLeaseRecord.LeaseState))
                    {
                        return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                    }
                }
                else if (durableOpenRecord.GrantedOplockLevel != Smb2OplockLevel.Batch)
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                }

                OpenCifsServerCallerContext callerContext = CreateCallerContext(sessionRecord, treeRecord.State.TreeId, treeRecord.ShareName);
                OpenCifsFileInformation information;

                try
                {
                    information = await durableOpenRecord.FileSystem.GetInformationAsync(callerContext, durableOpenRecord.Handle, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                }

                ulong newVolatileFileId = _SharedState.AllocateFileId();
                OpenState openState = new OpenState();
                openState.Bind(durableOpenRecord.PersistentFileId, newVolatileFileId, durableOpenRecord.RelativePath);
                openState.SetDeletePending(durableOpenRecord.IsDeletePending);
                openState.SetOplockLevel(durableOpenRecord.GrantedOplockLevel);
                openState.SetDurable(
                    true,
                    durableOpenRecord.UsesDurableHandleV2,
                    durableOpenRecord.DurableCreateGuid,
                    durableOpenRecord.DurableTimeoutMs,
                    durableOpenRecord.IsPersistent);
                bool leaseBreakInProgress = attachedLeaseRecord != null && attachedLeaseRecord.IsBreaking;

                if (attachedLeaseRecord != null)
                {
                    attachedLeaseRecord.FullPath = fullPath;
                    attachedLeaseRecord.LeaseState = DetermineGrantedCreateLeaseState(durableOpenRecord.FileSystem, durableOpenRecord.FileId, attachedLeaseRecord, attachedLeaseRecord.LeaseState);

                    if (!leaseBreakInProgress)
                    {
                        attachedLeaseRecord.PendingBreakLeaseState = attachedLeaseRecord.LeaseState;
                    }

                    openState.SetLease(attachedLeaseRecord.LeaseKey, attachedLeaseRecord.LeaseState);
                }

                ServerOpenRecord openRecord = new ServerOpenRecord
                {
                    OwnerHost = this,
                    SessionId = sessionRecord.State.SessionId,
                    TreeId = treeRecord.State.TreeId,
                    ShareName = treeRecord.ShareName,
                    FileSystem = durableOpenRecord.FileSystem,
                    Handle = durableOpenRecord.Handle,
                    CallerContext = callerContext,
                    FileId = durableOpenRecord.FileId,
                    RelativePath = durableOpenRecord.ShareRelativePath,
                    FullPath = durableOpenRecord.FullPath,
                    DesiredAccess = durableOpenRecord.DesiredAccess,
                    ShareAccess = durableOpenRecord.ShareAccess,
                    CanRead = durableOpenRecord.CanRead,
                    CanWrite = durableOpenRecord.CanWrite,
                    CanReadData = durableOpenRecord.CanReadData,
                    CanWriteData = durableOpenRecord.CanWriteData,
                    CanDelete = durableOpenRecord.CanDelete,
                    IsDirectory = false,
                    GrantedOplockLevel = durableOpenRecord.GrantedOplockLevel,
                    PendingOplockBreakLevel = durableOpenRecord.GrantedOplockLevel,
                    LeaseRecord = attachedLeaseRecord,
                    State = openState,
                    SuppressAccessTimeUpdates = durableOpenRecord.SuppressAccessTimeUpdates,
                    SuppressModificationTimeUpdates = durableOpenRecord.SuppressModificationTimeUpdates,
                    SuppressChangeTimeUpdates = durableOpenRecord.SuppressChangeTimeUpdates
                };

                for (int index = 0; index < durableOpenRecord.Locks.Count; index++)
                {
                    OpenCifsServerDetachedByteRangeLock detachedLock = durableOpenRecord.Locks[index];
                    openRecord.Locks.Add(new ServerByteRangeLock
                    {
                        OwnerVolatileFileId = newVolatileFileId,
                        Offset = detachedLock.Offset,
                        Length = detachedLock.Length,
                        IsShared = detachedLock.IsShared
                    });
                }

                durableOpenRecord.Handle = null;
                sessionRecord.Opens[newVolatileFileId] = openRecord;

                if (attachedLeaseRecord != null)
                {
                    UpdateLeaseStateForTrackedOpens(attachedLeaseRecord);
                }

                FileMetadata metadata = ToFileMetadata(information);
                List<Smb2CreateContext> responseCreateContexts = new List<Smb2CreateContext>
                {
                    durableOpenRecord.UsesDurableHandleV2
                        ? new Smb2DurableHandleResponseV2Context
                        {
                            Timeout = durableOpenRecord.DurableTimeoutMs,
                            Flags = durableOpenRecord.IsPersistent ? Smb2DurableHandleFlags.Persistent : Smb2DurableHandleFlags.None
                        }.ToCreateContext()
                        : Smb2DurableHandleResponseContext.Create()
                };

                if (attachedLeaseRecord != null)
                {
                    responseCreateContexts.Add(new Smb2CreateResponseLeaseContext
                    {
                        LeaseKey = attachedLeaseRecord.LeaseKey,
                        LeaseState = attachedLeaseRecord.LeaseState,
                        LeaseFlags = leaseBreakInProgress ? Smb2LeaseFlags.BreakInProgress : Smb2LeaseFlags.None
                    }.ToCreateContext());
                }

                Smb2CreateResponse response = new Smb2CreateResponse
                {
                    OplockLevel = durableOpenRecord.GrantedOplockLevel,
                    Flags = 0,
                    CreateAction = Smb2CreateAction.Opened,
                    CreationTime = metadata.CreationTime,
                    LastAccessTime = metadata.LastAccessTime,
                    LastWriteTime = metadata.LastWriteTime,
                    ChangeTime = metadata.ChangeTime,
                    AllocationSize = metadata.AllocationSize,
                    EndOfFile = metadata.EndOfFile,
                    FileAttributes = metadata.FileAttributes,
                    PersistentFileId = durableOpenRecord.PersistentFileId,
                    VolatileFileId = newVolatileFileId,
                    CreateContexts = Smb2CreateContextCodec.Encode(responseCreateContexts)
                };
                Smb2CreateResponseValidator.Validate(response);
                reconnectAccepted = true;
                return CreateOperationResult(NtStatus.Success, response);
            }
            finally
            {
                if (!reconnectAccepted)
                {
                    _SharedState.PutDetachedDurableOpen(durableOpenRecord);
                }
            }
        }

        private OpenCifsServerOperationResult<Smb2CreateResponse> HandleNamedPipeCreate(
            ServerSessionRecord sessionRecord,
            ServerTreeRecord treeRecord,
            Smb2CreateRequest request,
            IReadOnlyList<Smb2CreateContext> createContexts)
        {
            if ((request.CreateOptions & Smb2CreateOptions.DirectoryFile) != 0 ||
                request.Name.Length == 0 ||
                request.RequestedOplockLevel != Smb2OplockLevel.None ||
                createContexts.Count != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (request.CreateDisposition != Smb2CreateDisposition.Open &&
                request.CreateDisposition != Smb2CreateDisposition.OpenIf)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            string normalizedPipeName = request.Name.Replace('/', '\\').Trim('\\');

            if (normalizedPipeName.Length == 0 ||
                normalizedPipeName.IndexOf('\\') >= 0 ||
                !_NamedPipeEndpoints.TryGetValue(normalizedPipeName, out OpenCifsServerNamedPipeEndpoint? endpoint) ||
                endpoint == null)
            {
                return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
            }

            ulong fileId = _SharedState.AllocateFileId();
            OpenState openState = new OpenState();
            openState.Bind(fileId, fileId, normalizedPipeName);
            ServerOpenRecord openRecord = new ServerOpenRecord
            {
                OwnerHost = this,
                SessionId = sessionRecord.State.SessionId,
                TreeId = treeRecord.State.TreeId,
                ShareName = treeRecord.ShareName,
                DesiredAccess = request.DesiredAccess,
                ShareAccess = request.ShareAccess,
                CanRead = CanRead(request.DesiredAccess),
                CanWrite = CanWrite(request.DesiredAccess),
                CanReadData = CanReadData(request.DesiredAccess),
                CanWriteData = CanWriteData(request.DesiredAccess),
                CanDelete = CanDelete(request.DesiredAccess),
                IsDirectory = false,
                State = openState,
                IsNamedPipeEndpoint = true,
                NamedPipeEndpoint = endpoint,
                RelativePath = normalizedPipeName,
                FullPath = OpenCifsServerPathUtilities.CombineLogical(IpcShareName, normalizedPipeName)
            };
            sessionRecord.Opens[fileId] = openRecord;

            ulong currentFileTime = ToFileTimeUtc(DateTimeOffset.UtcNow);
            Smb2CreateResponse response = new Smb2CreateResponse
            {
                OplockLevel = Smb2OplockLevel.None,
                Flags = 0,
                CreateAction = Smb2CreateAction.Opened,
                CreationTime = currentFileTime,
                LastAccessTime = currentFileTime,
                LastWriteTime = currentFileTime,
                ChangeTime = currentFileTime,
                AllocationSize = 0,
                EndOfFile = 0,
                FileAttributes = ProtocolFileAttributes.Normal,
                PersistentFileId = fileId,
                VolatileFileId = fileId,
                CreateContexts = Array.Empty<byte>()
            };
            Smb2CreateResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        private bool TryValidateCreateOpenSemantics(IOpenCifsFileSystem fileSystem, ulong? fileId, string fullPath, uint desiredAccess, uint shareAccess, out NtStatus status)
        {
            if (HasDeletePendingConflict(fileSystem, fileId, fullPath))
            {
                status = NtStatus.DeletePending;
                return false;
            }

            if (!fileId.HasValue)
            {
                status = NtStatus.Success;
                return true;
            }

            bool requestRead = CanReadData(desiredAccess) || (desiredAccess & (FileExecute | GenericExecute)) != 0;
            bool requestWrite = CanWriteData(desiredAccess);
            bool requestDelete = CanDelete(desiredAccess);

            if (!requestRead && !requestWrite && !requestDelete)
            {
                status = NtStatus.Success;
                return true;
            }

            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(fileSystem, fileId.Value);

            // [MS-FSA] 2.1.5.1.2.2: every existing open must share what the new open asks for, and the new open must
            // share what every existing open holds. Only FILE_READ_DATA, FILE_EXECUTE, FILE_WRITE_DATA,
            // FILE_APPEND_DATA and DELETE take part; an open holding only attribute or control access never conflicts.
            for (int index = 0; index < matchingOpens.Count; index++)
            {
                ServerOpenRecord openRecord = matchingOpens[index];

                if (IsShareAccessConflict(requestRead, requestWrite, requestDelete, shareAccess, openRecord.ShareAccess, openRecord.CanReadData || (openRecord.DesiredAccess & (FileExecute | GenericExecute)) != 0, openRecord.CanWriteData, openRecord.CanDelete))
                {
                    status = NtStatus.SharingViolation;
                    return false;
                }
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                OpenCifsServerDurableOpenRecord durableOpenRecord = detachedDurableOpens[index];

                if (!IsSameFile(durableOpenRecord.FileSystem, durableOpenRecord.FileId, fileSystem, fileId.Value))
                {
                    continue;
                }

                if (IsShareAccessConflict(requestRead, requestWrite, requestDelete, shareAccess, durableOpenRecord.ShareAccess, durableOpenRecord.CanReadData, durableOpenRecord.CanWriteData, durableOpenRecord.CanDelete))
                {
                    status = NtStatus.SharingViolation;
                    return false;
                }
            }

            status = NtStatus.Success;
            return true;
        }

        private static bool IsShareAccessConflict(
            bool requestRead,
            bool requestWrite,
            bool requestDelete,
            uint requestShareAccess,
            uint existingShareAccess,
            bool existingRead,
            bool existingWrite,
            bool existingDelete)
        {
            if (!existingRead && !existingWrite && !existingDelete)
            {
                return false;
            }

            return (requestRead && (existingShareAccess & FileShareRead) == 0) ||
                (requestWrite && (existingShareAccess & FileShareWrite) == 0) ||
                (requestDelete && (existingShareAccess & FileShareDelete) == 0) ||
                (existingRead && (requestShareAccess & FileShareRead) == 0) ||
                (existingWrite && (requestShareAccess & FileShareWrite) == 0) ||
                (existingDelete && (requestShareAccess & FileShareDelete) == 0);
        }

        private Smb2OplockLevel DetermineGrantedCreateOplockLevel(Smb2CreateRequest request, bool isDirectoryRequest, IOpenCifsFileSystem fileSystem, ulong? fileId)
        {
            if (isDirectoryRequest)
            {
                return Smb2OplockLevel.None;
            }

            bool hasOtherOpens = fileId.HasValue && HasOpenRecordsForFile(fileSystem, fileId.Value);

            if (request.RequestedOplockLevel == Smb2OplockLevel.Batch)
            {
                return hasOtherOpens ? Smb2OplockLevel.None : Smb2OplockLevel.Batch;
            }

            if (request.RequestedOplockLevel == Smb2OplockLevel.Exclusive)
            {
                return hasOtherOpens ? Smb2OplockLevel.None : Smb2OplockLevel.Exclusive;
            }

            return Smb2OplockLevel.None;
        }

        private Smb2LeaseState DetermineGrantedCreateLeaseState(IOpenCifsFileSystem? fileSystem, ulong? fileId, OpenCifsServerLeaseRecord? existingLeaseRecord, Smb2LeaseState requestedLeaseState)
        {
            Smb2LeaseState normalizedRequestedState = NormalizeLeaseState(requestedLeaseState);

            if (existingLeaseRecord != null)
            {
                if (existingLeaseRecord.IsBreaking)
                {
                    return existingLeaseRecord.LeaseState;
                }

                if (HasConflictingOpenForLease(fileSystem, fileId, existingLeaseRecord))
                {
                    return Smb2LeaseState.None;
                }

                return normalizedRequestedState == Smb2LeaseState.None
                    ? existingLeaseRecord.LeaseState
                    : normalizedRequestedState;
            }

            return HasConflictingOpenForLease(fileSystem, fileId, excludedLeaseRecord: null)
                ? Smb2LeaseState.None
                : normalizedRequestedState;
        }

        private bool HasConflictingOpenForLease(IOpenCifsFileSystem? fileSystem, ulong? fileId, OpenCifsServerLeaseRecord? excludedLeaseRecord)
        {
            if (fileSystem == null || !fileId.HasValue)
            {
                return false;
            }

            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(fileSystem, fileId.Value);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                if (excludedLeaseRecord != null && ReferenceEquals(matchingOpens[index].LeaseRecord, excludedLeaseRecord))
                {
                    continue;
                }

                return true;
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                if (IsSameFile(detachedDurableOpens[index].FileSystem, detachedDurableOpens[index].FileId, fileSystem, fileId.Value))
                {
                    return true;
                }
            }

            return false;
        }

        private void QueueOplockBreakNotificationsForConflictingOpens(ServerOpenRecord excludedOpenRecord)
        {
            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(excludedOpenRecord.FileSystem!, excludedOpenRecord.FileId);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                ServerOpenRecord openRecord = matchingOpens[index];

                if (ReferenceEquals(openRecord, excludedOpenRecord) ||
                    openRecord.IsDirectory ||
                    (openRecord.GrantedOplockLevel != Smb2OplockLevel.Exclusive && openRecord.GrantedOplockLevel != Smb2OplockLevel.Batch) ||
                    openRecord.IsOplockBreakInProgress)
                {
                    continue;
                }

                QueueOplockBreakNotification(openRecord, Smb2OplockLevel.None);
            }
        }

        private void QueueLeaseBreakNotificationsForConflictingOpens(ServerOpenRecord excludedOpenRecord)
        {
            HashSet<OpenCifsServerLeaseRecord> dispatchedLeases = new HashSet<OpenCifsServerLeaseRecord>();
            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(excludedOpenRecord.FileSystem!, excludedOpenRecord.FileId);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                ServerOpenRecord openRecord = matchingOpens[index];
                OpenCifsServerLeaseRecord? leaseRecord = openRecord.LeaseRecord;

                if (leaseRecord == null ||
                    ReferenceEquals(openRecord, excludedOpenRecord) ||
                    ReferenceEquals(leaseRecord, excludedOpenRecord.LeaseRecord) ||
                    leaseRecord.LeaseState == Smb2LeaseState.None ||
                    leaseRecord.IsBreaking ||
                    !dispatchedLeases.Add(leaseRecord))
                {
                    continue;
                }

                QueueLeaseBreakNotification(openRecord, leaseRecord, Smb2LeaseState.None);
            }
        }

        private bool HasDeletePendingConflict(IOpenCifsFileSystem fileSystem, ulong? fileId, string fullPath)
        {
            StringComparison comparison = GetPathComparison(fileSystem);

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (!openRecord.State.IsDeletePending || !ReferenceEquals(openRecord.FileSystem, fileSystem))
                        {
                            continue;
                        }

                        if (fileId.HasValue && openRecord.FileId == fileId.Value)
                        {
                            return true;
                        }

                        if (openRecord.IsDirectory && OpenCifsServerPathUtilities.IsDescendantOf(fullPath, openRecord.FullPath, comparison))
                        {
                            return true;
                        }
                    }
                }
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                OpenCifsServerDurableOpenRecord durableOpenRecord = detachedDurableOpens[index];

                if (durableOpenRecord.IsDeletePending && fileId.HasValue && IsSameFile(durableOpenRecord.FileSystem, durableOpenRecord.FileId, fileSystem, fileId.Value))
                {
                    return true;
                }
            }

            return false;
        }

        private List<ServerOpenRecord> GetOpenRecordsForFile(IOpenCifsFileSystem fileSystem, ulong fileId)
        {
            List<ServerOpenRecord> matchingOpens = new List<ServerOpenRecord>();

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (IsSameFile(openRecord.FileSystem, openRecord.FileId, fileSystem, fileId))
                        {
                            matchingOpens.Add(openRecord);
                        }
                    }
                }
            }

            return matchingOpens;
        }

        private bool HasOpenRecordsForFile(IOpenCifsFileSystem fileSystem, ulong fileId)
        {
            if (GetOpenRecordsForFile(fileSystem, fileId).Count != 0)
            {
                return true;
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                if (IsSameFile(detachedDurableOpens[index].FileSystem, detachedDurableOpens[index].FileId, fileSystem, fileId))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsCreateContextName(Smb2CreateContext createContext, string name)
        {
            byte[] contextName = createContext.Name;

            if (contextName.Length != name.Length)
            {
                return false;
            }

            for (int index = 0; index < contextName.Length; index++)
            {
                if (contextName[index] != (byte)name[index])
                {
                    return false;
                }
            }

            return true;
        }

        private static Smb2CreateContext CreateMaximalAccessResponseContext(ProtocolFileAttributes attributes, bool isDirectory)
        {
            // [MS-SMB2] 2.2.14.2.5, 3.3.5.9.5: QueryStatus and MaximalAccess. Without security descriptors every right
            // in FILE_ALL_ACCESS is granted, less the write rights [MS-FSA] 2.1.5.1.2.1 removes from a read-only file.
            uint maximalAccess = FileAllAccess;

            if (!isDirectory && (attributes & ProtocolFileAttributes.ReadOnly) != 0)
            {
                maximalAccess &= ~ReadOnlyClearedAccess;
            }

            byte[] data = new byte[8];
            BitConverter.TryWriteBytes(data.AsSpan(4, 4), maximalAccess);
            return new Smb2CreateContext
            {
                Name = new byte[] { (byte)'M', (byte)'x', (byte)'A', (byte)'c' },
                Data = data
            };
        }

        private static bool IsShareRootOpenRequest(Smb2CreateRequest request)
        {
            return request.Name.Length == 0 &&
                (request.CreateOptions & Smb2CreateOptions.NonDirectoryFile) == 0 &&
                (request.CreateDisposition == Smb2CreateDisposition.Open || request.CreateDisposition == Smb2CreateDisposition.OpenIf);
        }
    }
}
