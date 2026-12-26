namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    public sealed partial class OpenCifsServerHost
    {
        private const uint InvalidDesiredAccessMask = 0x0CE0FE00U;
        private const int AllocationSizeContextDataLength = 8;
        private const int AppInstanceIdContextDataLength = 20;
        private const int AppInstanceVersionContextDataLength = 24;

        // [MS-SMB2] 2.2.13.2: SMB2_CREATE_APP_INSTANCE_ID and SMB2_CREATE_APP_INSTANCE_VERSION context names.
        private static readonly byte[] AppInstanceIdContextName = new byte[] { 0x45, 0xBC, 0xA6, 0x6A, 0xEF, 0xA7, 0xF7, 0x4A, 0x90, 0x08, 0xFA, 0x46, 0x2E, 0x14, 0x4D, 0x74 };
        private static readonly byte[] AppInstanceVersionContextName = new byte[] { 0xB9, 0x82, 0xD0, 0xB7, 0x3B, 0x56, 0x07, 0x4F, 0xA0, 0x7B, 0x52, 0x4A, 0x81, 0x16, 0xA0, 0x10 };

        private const ProtocolFileAttributes SettableFileAttributes =
            ProtocolFileAttributes.ReadOnly |
            ProtocolFileAttributes.Hidden |
            ProtocolFileAttributes.System |
            ProtocolFileAttributes.Archive |
            ProtocolFileAttributes.Temporary |
            ProtocolFileAttributes.Offline |
            ProtocolFileAttributes.NotContentIndexed;

        private bool IsOpenLimitReached(ServerSessionRecord sessionRecord, uint treeId)
        {
            int sessionOpens = sessionRecord.Opens.Count;

            if (sessionOpens >= Options.MaximumOpensPerSession)
            {
                return true;
            }

            // Every open of the tree is an open of the session, so the tree's count matters only below the session's.
            if (sessionOpens < Options.MaximumOpensPerTreeConnect)
            {
                return false;
            }

            int treeOpens = 0;

            foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
            {
                if (openRecord.TreeId == treeId)
                {
                    treeOpens++;
                }
            }

            return treeOpens >= Options.MaximumOpensPerTreeConnect;
        }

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
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2CreateResponse());
            }

            // [MS-SMB2] 3.3.5.9: a CREATE beyond OpenCifsServerOptions.MaximumOpensPerSession or
            // MaximumOpensPerTreeConnect fails with STATUS_INSUFFICIENT_RESOURCES.
            if (IsOpenLimitReached(sessionRecord, treeId))
            {
                WriteDiagnostic("CREATE refused with STATUS_INSUFFICIENT_RESOURCES: the session or tree connect has reached its open limit.");
                return CreateOperationResult(NtStatus.InsufficientResources, new Smb2CreateResponse());
            }

            // [MS-SMB2] 3.3.5.9.7, 3.3.5.9.12: a durable reconnect reclaims an existing open, so its DesiredAccess (zero
            // from smbtorture and Windows clients) is not checked against [MS-FSA] 2.1.5.1.
            NtStatus requestStatus = OpenCifsServerRequestChecks.CheckCreate(request, HasDurableReconnectContext(request.CreateContexts));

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
            bool durableHandleV1Requested = false;
            Smb2DurableHandleRequestV2Context? durableHandleRequestV2Context = null;
            Smb2DurableHandleReconnectContext? durableHandleReconnectContext = null;
            Smb2DurableHandleReconnectV2Context? durableHandleReconnectV2Context = null;
            OpenCifsServerLeaseRequest? leaseRequestContext = null;
            bool invalidLeaseContextLength = false;
            long requestedAllocationSize = 0;
            bool maximalAccessRequested = false;
            bool diskIdRequested = false;
            byte[]? securityDescriptorContext = null;
            OpenCifsServerAppInstance? appInstance = null;
            bool appInstanceVersionPresent = false;
            ulong appInstanceVersionHigh = 0;
            ulong appInstanceVersionLow = 0;
            DateTime? snapshotTimestampUtc = null;

            for (int index = 0; index < createContexts.Length; index++)
            {
                Smb2CreateContext createContext = createContexts[index];

                if (Smb2CreateTimewarpContext.IsMatch(createContext))
                {
                    NtStatus timewarpStatus = ReadTimewarpContext(createContext, treeRecord.FileSystem, out DateTime requestedSnapshot);

                    if (timewarpStatus != NtStatus.Success)
                    {
                        return CreateOperationResult(timewarpStatus, new Smb2CreateResponse());
                    }

                    snapshotTimestampUtc = requestedSnapshot;
                    continue;
                }

                if (IsCreateContextName(createContext, "QFid"))
                {
                    diskIdRequested = true;
                    continue;
                }

                if (IsCreateContextName(createContext, AppInstanceIdContextName))
                {
                    // [MS-SMB2] 2.2.13.2.13: StructureSize (20), Reserved, AppInstanceId (16 bytes).
                    if (createContext.Data.Length < AppInstanceIdContextDataLength)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                    }

                    appInstance = new OpenCifsServerAppInstance { Id = new Guid(createContext.Data.AsSpan(4, 16)) };
                    continue;
                }

                if (IsCreateContextName(createContext, AppInstanceVersionContextName))
                {
                    // [MS-SMB2] 2.2.13.2.15: StructureSize (24), Reserved, Padding, AppInstanceVersionHigh and Low.
                    if (createContext.Data.Length < AppInstanceVersionContextDataLength)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                    }

                    appInstanceVersionPresent = true;
                    appInstanceVersionHigh = BinaryPrimitives.ReadUInt64LittleEndian(createContext.Data.AsSpan(8, 8));
                    appInstanceVersionLow = BinaryPrimitives.ReadUInt64LittleEndian(createContext.Data.AsSpan(16, 8));
                    continue;
                }

                if (IsCreateContextName(createContext, "SecD"))
                {
                    // [MS-SMB2] 2.2.13.2.2: the Data is a self-relative SECURITY_DESCRIPTOR, used for a created file.
                    securityDescriptorContext = createContext.Data;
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
                    durableHandleV1Requested = true;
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
                    leaseRequestContext = OpenCifsServerLeaseRequest.FromVersion1(Smb2CreateRequestLeaseContext.ReadFrom(createContext));
                    continue;
                }

                if (Smb2CreateRequestLeaseV2Context.IsMatch(createContext))
                {
                    // [MS-SMB2] 3.3.5.9.11: the V2 context is for the SMB 3.x dialect family; for SMB 2.1 the server
                    // ignores it, so the lease request is ignored as if no lease context were present.
                    if (_NegotiatedDialect.HasValue && _NegotiatedDialect.Value >= SmbDialect.Smb30)
                    {
                        leaseRequestContext = OpenCifsServerLeaseRequest.FromVersion2(Smb2CreateRequestLeaseV2Context.ReadFrom(createContext));
                    }

                    continue;
                }

                if (Smb2CreateRequestLeaseContext.HasLeaseContextName(createContext))
                {
                    invalidLeaseContextLength = true;
                    continue;
                }
            }

            // [MS-SMB2] 3.3.5.9 "Oplock Acquisition": an "RqLs" context that is neither 0x20 nor 0x34 bytes fails a lease
            // request with STATUS_INVALID_PARAMETER.
            if (invalidLeaseContextLength &&
                request.RequestedOplockLevel == Smb2OplockLevel.Lease &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb21)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            if (treeRecord.IsNamedPipeShare)
            {
                return HandleNamedPipeCreate(sessionRecord, treeRecord, request, createContexts);
            }

            IOpenCifsFileSystem fileSystem = treeRecord.FileSystem!;

            if ((durableHandleRequestV2Context != null || durableHandleReconnectV2Context != null) &&
                (_NegotiatedDialect == null || _NegotiatedDialect.Value < SmbDialect.Smb30))
            {
                // [MS-SMB2] 3.3.5.9.10, 3.3.5.9.12: the V2 durable contexts belong to the SMB 3.x dialect family; on
                // an SMB 2.x connection they are ignored, as Windows servers do.
                durableHandleRequestV2Context = null;
                durableHandleReconnectV2Context = null;
                durableHandleRequested = durableHandleV1Requested;
            }

            // [MS-SMB2] 3.3.5.9.10: SMB2_DHANDLE_FLAG_PERSISTENT makes the open persistent only on a continuously
            // available share of a server with SMB2_GLOBAL_CAP_PERSISTENT_HANDLES; otherwise the open is durable and
            // the response leaves the flag clear.

            // [MS-SMB2] 3.3.5.9.7, 3.3.5.9.12: a reconnect does no "Path Name Validation"; the name is compared with the
            // open's only where those sections say so, so a name that does not resolve is simply not the open's name.
            // The version is part of that name: an open of a version is reclaimed with the same TWrp context.
            if (durableHandleReconnectContext != null || durableHandleReconnectV2Context != null)
            {
                string? reconnectPath = TryResolveSharePath(request.Name, fileSystem, out string reconnectRelativePath, out _, out _)
                    ? CombineFullPath(treeRecord.ShareName, reconnectRelativePath, snapshotTimestampUtc)
                    : null;

                if (durableHandleReconnectContext != null)
                {
                    // [MS-SMB2] 3.3.5.9.7 step 2: a V2 durable context beside SMB2_CREATE_DURABLE_HANDLE_RECONNECT is
                    // STATUS_INVALID_PARAMETER; step 1: SMB2_CREATE_DURABLE_HANDLE_REQUEST is ignored.
                    if (durableHandleRequestV2Context != null || durableHandleReconnectV2Context != null)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
                    }

                    return await HandleDurableReconnectCreateAsync(
                        sessionRecord,
                        treeRecord,
                        request,
                        reconnectPath,
                        durableHandleReconnectContext.PersistentFileId,
                        new OpenCifsServerDurableReconnectRequest { IsVersion2 = false },
                        leaseRequestContext,
                        cancellationToken).ConfigureAwait(false);
                }

                return await HandleDurableReconnectCreateAsync(
                    sessionRecord,
                    treeRecord,
                    request,
                    reconnectPath,
                    durableHandleReconnectV2Context!.PersistentFileId,
                    new OpenCifsServerDurableReconnectRequest
                    {
                        IsVersion2 = true,
                        CreateGuid = durableHandleReconnectV2Context.CreateGuid,
                        PersistentRequested = (durableHandleReconnectV2Context.Flags & Smb2DurableHandleFlags.Persistent) != 0,
                        HasOtherDurableContext = durableHandleV1Requested || durableHandleRequestV2Context != null
                    },
                    leaseRequestContext,
                    cancellationToken).ConfigureAwait(false);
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

            string fullPath = CombineFullPath(treeRecord.ShareName, relativePath, snapshotTimestampUtc);

            // [MS-SMB2] 3.3.5.9.13: the contexts belong to the SMB 3.x dialect family, and the version context to 3.1.1.
            if (appInstance != null && (!_NegotiatedDialect.HasValue || _NegotiatedDialect.Value < SmbDialect.Smb30))
            {
                appInstance = null;
            }

            if (appInstance != null)
            {
                if (appInstanceVersionPresent && _NegotiatedDialect!.Value >= SmbDialect.Smb311)
                {
                    appInstance.HasVersion = true;
                    appInstance.VersionHigh = appInstanceVersionHigh;
                    appInstance.VersionLow = appInstanceVersionLow;
                }

                NtStatus appInstanceStatus = await CloseOpensOfAppInstanceAsync(fileSystem, treeRecord.ShareName, fullPath, appInstance, cancellationToken).ConfigureAwait(false);

                if (appInstanceStatus != NtStatus.Success)
                {
                    return CreateOperationResult(appInstanceStatus, new Smb2CreateResponse());
                }
            }

            if (Options.RequestCallbacks?.CreateCallback != null)
            {
                NtStatus? callbackStatus = Options.RequestCallbacks.CreateCallback(new OpenCifsServerCreateContext
                {
                    SessionId = sessionId,
                    TreeId = treeId,
                    ShareName = treeRecord.ShareName,
                    Path = relativePath,
                    SnapshotTimestampUtc = snapshotTimestampUtc,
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

            // [MS-SMB2] 3.3.5.9 "Open Execution": the requested access is checked against the share's access
            // (TreeConnect.MaximalAccess) before the object store is asked, so a refused open learns nothing about the
            // name; FILE_DELETE_ON_CLOSE needs DELETE on the share (SHOULD<309>).
            uint treeMaximalAccess = treeRecord.MaximalAccess;
            NtStatus shareAccessStatus = OpenCifsServerAccessCheck.CheckDesiredAccess(request.DesiredAccess, treeMaximalAccess);

            if (shareAccessStatus == NtStatus.Success && deleteOnClose && (treeMaximalAccess & OpenCifsShareAccessMask.Delete) == 0)
            {
                shareAccessStatus = NtStatus.AccessDenied;
            }

            if (shareAccessStatus != NtStatus.Success)
            {
                WriteDiagnostic("CREATE '" + request.Name + "' refused with " + shareAccessStatus + ": desired access 0x" + request.DesiredAccess.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + " is not within the tree connect's maximal access 0x" + treeMaximalAccess.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + ".");
                return CreateOperationResult(shareAccessStatus, new Smb2CreateResponse());
            }

            OpenCifsServerCallerContext callerContext = CreateCallerContext(sessionRecord, treeId, treeRecord.ShareName);
            OpenCifsFileInformation? existing;

            try
            {
                existing = await LookupAsync(fileSystem, callerContext, relativePath, snapshotTimestampUtc, cancellationToken).ConfigureAwait(false);

                if (snapshotTimestampUtc.HasValue)
                {
                    NtStatus snapshotStatus = await CheckSnapshotCreateAsync(fileSystem, callerContext, relativePath, snapshotTimestampUtc.Value, existing, request.CreateDisposition, cancellationToken).ConfigureAwait(false);

                    if (snapshotStatus != NtStatus.Success)
                    {
                        return CreateOperationResult(snapshotStatus, new Smb2CreateResponse());
                    }
                }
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

            ulong? parentFileId = null;

            if (relativePath.Length != 0)
            {
                OpenCifsFileInformation? parent;

                try
                {
                    parent = await LookupAsync(fileSystem, callerContext, OpenCifsServerPathUtilities.GetParent(relativePath) ?? string.Empty, snapshotTimestampUtc, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                }

                if (parent == null || !parent.IsDirectory)
                {
                    return CreateOperationResult(NtStatus.ObjectPathNotFound, new Smb2CreateResponse());
                }

                parentFileId = parent.FileId;
            }

            bool exists = isDirectoryRequest ? existsDirectory : existsFile;

            if (snapshotTimestampUtc.HasValue && !exists && request.CreateDisposition == Smb2CreateDisposition.OpenIf)
            {
                // [MS-FSA] 2.1.5.1 Phase 6: a name that is not found cannot be created on a read-only volume.
                return CreateOperationResult(NtStatus.MediaWriteProtected, new Smb2CreateResponse());
            }

            NtStatus securityDescriptorStatus = PrepareCreateSecurityDescriptor(fileSystem, securityDescriptorContext, exists, out byte[]? createSecurityDescriptor);

            if (securityDescriptorStatus != NtStatus.Success)
            {
                return CreateOperationResult(securityDescriptorStatus, new Smb2CreateResponse());
            }

            ulong? existingFileId = exists ? existing!.FileId : null;
            // [MS-FSA] 2.1.5.1.2.1: MAXIMUM_ALLOWED leaves out the write rights on a read-only file, and on every file and
            // directory of a read-only volume. An open that names those rights gets them: writing through it fails with
            // STATUS_MEDIA_WRITE_PROTECTED (2.1.5.4), as on a Windows snapshot.
            bool isReadOnlyFile = snapshotTimestampUtc.HasValue || (exists && !isDirectoryRequest && (existing!.FileAttributes & ProtocolFileAttributes.ReadOnly) != 0);
            uint grantedAccess = OpenCifsServerAccessCheck.ComputeGrantedAccess(request.DesiredAccess, treeMaximalAccess, isReadOnlyFile);
            bool canWrite = CanWrite(grantedAccess);
            bool canRead = CanRead(grantedAccess);
            bool canWriteData = CanWriteData(grantedAccess);
            bool canReadData = CanReadData(grantedAccess);
            bool canDelete = CanDelete(grantedAccess);
            // [MS-SMB2] 3.3.5.9.8, 3.3.5.9.11: a directory open is leased only when the server supports directory
            // leasing on this connection (SMB2_GLOBAL_CAP_DIRECTORY_LEASING, 3.3.5.4).
            bool leaseRequested = (!isDirectoryRequest || IsDirectoryLeasingNegotiated) &&
                request.RequestedOplockLevel == Smb2OplockLevel.Lease &&
                leaseRequestContext != null &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb21;
            StringComparison pathComparison = GetPathComparison(fileSystem);

            bool leaseContextPresent = request.RequestedOplockLevel == Smb2OplockLevel.Lease &&
                leaseRequestContext != null &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb21;

            // The lease-key check comes before the decision not to lease directories, so a directory open that names
            // another file's lease key fails too.
            if (leaseContextPresent &&
                _SharedState.TryGetLeaseRecord(_NegotiatedClientGuid, leaseRequestContext!.LeaseKey, out OpenCifsServerLeaseRecord? existingLeaseRecord) &&
                existingLeaseRecord != null &&
                !existingLeaseRecord.FileDeleteOnClose &&
                !string.Equals(existingLeaseRecord.FullPath, fullPath, pathComparison))
            {
                // [MS-SMB2] 3.3.5.9.8: a lease key names one file.
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2CreateResponse());
            }

            // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: creating, overwriting or superseding adds FILE_WRITE_DATA (or DELETE) to
            // the access checked against the file's security, not to the access the client must request. The seam keeps
            // no security descriptors, so those checks pass.

            if (HasDeletePendingAncestor(fileSystem, fullPath))
            {
                return CreateOperationResult(NtStatus.DeletePending, new Smb2CreateResponse());
            }

            NtStatus semanticStatus = ValidateCreateAgainstExistingFile(request, OpenCifsServerAccessCheck.GetExplicitAccess(request.DesiredAccess), isDirectoryRequest, isShareRootOpenRequest, exists, existing, deleteOnClose);

            if (semanticStatus == NtStatus.Success && deleteOnClose && snapshotTimestampUtc.HasValue)
            {
                // [MS-FSA] 2.1.5.1.2.1: FILE_DELETE_ON_CLOSE on a read-only volume.
                semanticStatus = NtStatus.CannotDelete;
            }

            if (semanticStatus != NtStatus.Success)
            {
                if (semanticStatus == NtStatus.ObjectNameNotFound || semanticStatus == NtStatus.ObjectNameCollision || !existingFileId.HasValue)
                {
                    return CreateOperationResult(semanticStatus, new Smb2CreateResponse());
                }

                // A delete-pending file fails every open with STATUS_DELETE_PENDING before the attribute checks.
                OpenCifsSharedFileState existingState = await _SharedState.GetFileStateAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, existingFileId.Value, snapshotTimestampUtc), cancellationToken).ConfigureAwait(false);
                return CreateOperationResult(existingState.IsDeletePending ? NtStatus.DeletePending : semanticStatus, new Smb2CreateResponse());
            }

            // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: creating, overwriting or superseding needs FILE_ADD_FILE (or
            // FILE_ADD_SUBDIRECTORY), FILE_WRITE_DATA or DELETE, checked against the share's file security.
            NtStatus dispositionAccessStatus = OpenCifsServerAccessCheck.CheckDispositionAccess(request.CreateDisposition, exists, isDirectoryRequest, treeMaximalAccess);

            if (dispositionAccessStatus != NtStatus.Success)
            {
                WriteDiagnostic("CREATE '" + request.Name + "' refused with " + dispositionAccessStatus + ": disposition " + request.CreateDisposition + " needs access the tree connect's maximal access 0x" + treeMaximalAccess.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + " does not include.");
                return CreateOperationResult(dispositionAccessStatus, new Smb2CreateResponse());
            }

            ulong fileId = _SharedState.AllocateFileId();
            OpenCifsServerLeaseRecord? attachedLeaseRecord = leaseRequested && leaseRequestContext != null
                ? _SharedState.AttachLeaseOpen(_NegotiatedClientGuid, leaseRequestContext, fullPath)
                : null;
            ServerOpenRecord openRecord = new ServerOpenRecord
            {
                OwnerHost = this,
                AppInstance = appInstance,
                CreateOptions = request.CreateOptions,
                SessionId = sessionId,
                TreeId = treeId,
                ShareName = treeRecord.ShareName,
                FileSystem = fileSystem,
                CallerContext = callerContext,
                FileId = existingFileId ?? 0,
                RelativePath = relativePath,
                FullPath = fullPath,
                SnapshotTimestampUtc = snapshotTimestampUtc,

                // Reading a version changes nothing, its last access time included.
                SuppressAccessTimeUpdates = snapshotTimestampUtc.HasValue,
                GrantedAccess = grantedAccess,
                TreeMaximalAccess = treeMaximalAccess,
                Mode = (uint)request.CreateOptions & OpenModeMask,
                ShareAccess = request.ShareAccess,
                CanRead = canRead,
                CanWrite = canWrite,
                CanReadData = canReadData,
                CanWriteData = canWriteData,
                CanDelete = canDelete,
                IsDirectory = isDirectoryRequest,
                GrantedOplockLevel = leaseRequested ? Smb2OplockLevel.Lease : Smb2OplockLevel.None,
                PendingOplockBreakLevel = leaseRequested ? Smb2OplockLevel.Lease : Smb2OplockLevel.None,
                LeaseRecord = attachedLeaseRecord,
                LeaseRequestIsVersion2 = attachedLeaseRecord != null && leaseRequestContext!.IsVersion2,
                SharedOpenId = CreateSharedOpenId(fileId),
                ParentFileId = parentFileId,
                ParentLeaseKey = GetParentOplockKey(leaseRequestContext, leaseContextPresent)
            };
            Smb2LeaseState requestedLeaseState = leaseRequestContext != null ? NormalizeLeaseState(leaseRequestContext.LeaseState) : Smb2LeaseState.None;
            bool registered = false;
            IOpenCifsFileHandle? createdHandle = null;

            try
            {
                // Breaks may reach this open before the CREATE response leaves; they lower its grant instead
                // (IsFinalized).
                RegisterLocalOpen(openRecord);

                if (existingFileId.HasValue)
                {
                    NtStatus reserveStatus = await ReserveSharedOpenAsync(
                        openRecord,
                        OpenCifsServerSharedState.GetFileKey(fileSystem, existingFileId.Value, snapshotTimestampUtc),
                        request.CreateDisposition,
                        request.RequestedOplockLevel,
                        requestedLeaseState,
                        allowBreaks: true,
                        cancellationToken).ConfigureAwait(false);

                    if (reserveStatus != NtStatus.Success)
                    {
                        return CreateOperationResult(reserveStatus, new Smb2CreateResponse());
                    }
                }

                OpenCifsFileSystemCreateRequest fileSystemRequest = new OpenCifsFileSystemCreateRequest
                {
                    Path = relativePath,
                    Disposition = request.CreateDisposition,
                    CreateOptions = request.CreateOptions,
                    IsDirectory = isDirectoryRequest,
                    DesiredAccess = request.DesiredAccess,
                    GrantedAccess = grantedAccess,
                    ShareAccess = request.ShareAccess,
                    FileAttributes = NormalizeCreateFileAttributes(request.FileAttributes, isDirectoryRequest, existing),
                    AllocationSize = 0,
                    SecurityDescriptor = createSecurityDescriptor,
                    SnapshotTimestampUtc = snapshotTimestampUtc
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

                createdHandle = createResult.Handle;
                Smb2CreateAction createAction = createResult.CreateAction;
                OpenCifsFileInformation information = createResult.Information;

                if (openRecord.FileKey == null || openRecord.FileId != information.FileId)
                {
                    // A new file, or one another client replaced meanwhile: record the open under the file it got.
                    if (openRecord.FileKey != null)
                    {
                        await RemoveSharedOpenAsync(openRecord.SharedOpenId, openRecord.FileKey, deleteOnClose: false).ConfigureAwait(false);
                        openRecord.FileKey = null;
                        RegisterLocalOpen(openRecord);
                    }

                    openRecord.FileId = information.FileId;
                    NtStatus reserveStatus = await ReserveSharedOpenAsync(
                        openRecord,
                        OpenCifsServerSharedState.GetFileKey(fileSystem, information.FileId, snapshotTimestampUtc),
                        request.CreateDisposition,
                        request.RequestedOplockLevel,
                        requestedLeaseState,
                        allowBreaks: createAction == Smb2CreateAction.Opened,
                        cancellationToken).ConfigureAwait(false);

                    if (reserveStatus != NtStatus.Success)
                    {
                        return CreateOperationResult(reserveStatus, new Smb2CreateResponse());
                    }
                }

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
                        return CreateOperationResult(MapStorageException(exception), new Smb2CreateResponse());
                    }
                }

                bool appliedCreateFileAttributes = !isDirectoryRequest && createAction != Smb2CreateAction.Opened;
                Smb2OplockLevel grantedOplockLevel;
                Smb2LeaseState grantedLeaseState = Smb2LeaseState.None;
                bool leaseBreakInProgress = false;

                if (attachedLeaseRecord != null)
                {
                    lock (attachedLeaseRecord)
                    {
                        grantedLeaseState = attachedLeaseRecord.LeaseState;
                        leaseBreakInProgress = attachedLeaseRecord.IsBreaking;
                    }
                }

                lock (openRecord.CachingSync)
                {
                    grantedOplockLevel = openRecord.GrantedOplockLevel;
                }

                bool durableHandleGranted = durableHandleRequested &&
                    !isDirectoryRequest &&
                    (grantedOplockLevel == Smb2OplockLevel.Batch ||
                     (attachedLeaseRecord != null && LeaseStateSupportsDurableReconnect(grantedLeaseState)));
                bool durableHandleV2Granted = durableHandleGranted && durableHandleRequestV2Context != null;
                uint grantedDurableTimeoutMs = durableHandleGranted
                    ? GetGrantedDurableHandleTimeoutMs(durableHandleRequestV2Context?.Timeout ?? 0)
                    : 0;
                OpenState openState = new OpenState();
                openState.Bind(fileId, fileId, request.Name.Length == 0 ? "\\" : request.Name);
                openState.SetOplockLevel(grantedOplockLevel);
                openState.SetDurable(
                    durableHandleGranted,
                    durableHandleV2Granted,
                    durableHandleRequestV2Context?.CreateGuid ?? Guid.Empty,
                    grantedDurableTimeoutMs,
                    isPersistent: false);

                if (attachedLeaseRecord != null)
                {
                    openState.SetLease(attachedLeaseRecord.LeaseKey, grantedLeaseState);
                }

                openRecord.Handle = createResult.Handle;
                openRecord.State = openState;
                sessionRecord.Opens[fileId] = openRecord;
                registered = true;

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

                    if (openRecord.IsDirectory)
                    {
                        // [MS-FSA] 2.1.5.1.2: a directory opened with FILE_DELETE_ON_CLOSE is marked deleted for change
                        // notification, so a CHANGE_NOTIFY on this open completes with STATUS_DELETE_PENDING (2.1.5.11).
                        openRecord.ChangeNotifyDirectoryMarkedDeleted = true;
                    }

                    if (attachedLeaseRecord != null)
                    {
                        // [MS-SMB2] 3.3.5.9.8, 3.3.5.9.11: a delete-on-close open sets Lease.FileDeleteOnClose, after
                        // which the lease key may name another file.
                        lock (attachedLeaseRecord)
                        {
                            attachedLeaseRecord.FileDeleteOnClose = true;
                        }
                    }
                }

                FileMetadata metadata = ToFileMetadata(information, fileSystem);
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
                    responseCreateContexts.Add(CreateMaximalAccessResponseContext(treeMaximalAccess, metadata.FileAttributes, information.IsDirectory, snapshotTimestampUtc.HasValue));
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

                // From here on the client knows the grant: later breaks are sent as notifications.
                lock (openRecord.CachingSync)
                {
                    grantedOplockLevel = openRecord.GrantedOplockLevel;
                    openRecord.IsFinalized = true;
                }

                if (attachedLeaseRecord != null)
                {
                    lock (attachedLeaseRecord)
                    {
                        grantedLeaseState = attachedLeaseRecord.LeaseState;
                        leaseBreakInProgress = attachedLeaseRecord.IsBreaking;
                        attachedLeaseRecord.IsGranted = true;
                    }

                    openRecord.State.SetLease(attachedLeaseRecord.LeaseKey, grantedLeaseState);
                    responseCreateContexts.Add(CreateLeaseResponseContext(attachedLeaseRecord, leaseRequestContext!, grantedLeaseState, leaseBreakInProgress));
                }

                openRecord.State.SetOplockLevel(grantedOplockLevel);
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
                    // [MS-FSA] 2.1.5.1.1: inserting the new link into the parent's DirectoryList breaks the parent's
                    // oplock (2.1.4.12, Operation OPEN, Flags PARENT_OBJECT).
                    await BreakParentDirectoryLeasesAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    PublishNameChangeNotification(fullPath, isDirectoryRequest, FileNotifyAction.Added);
                }
                else if (createAction == Smb2CreateAction.Overwritten || createAction == Smb2CreateAction.Superseded)
                {
                    // [MS-FSA] 2.1.5.1.2.1: overwriting or superseding truncates the file and replaces its attributes,
                    // which changes its entry in the parent directory as setting FileEndOfFileInformation does
                    // (2.1.5.15.5): the parent's oplock is checked with PARENT_OBJECT (2.1.4.12, footnote <42>: Windows 8
                    // and later treat OPEN as a parent-object operation).
                    await BreakParentDirectoryLeasesAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    PublishModifiedNotification(
                        fullPath,
                        FileNotifyChangeFilter.Size |
                        FileNotifyChangeFilter.LastWrite |
                        FileNotifyChangeFilter.Creation |
                        (appliedCreateFileAttributes ? FileNotifyChangeFilter.Attributes : FileNotifyChangeFilter.None));
                }

                return CreateOperationResult(NtStatus.Success, response);
            }
            finally
            {
                if (!registered)
                {
                    lock (openRecord.CachingSync)
                    {
                        openRecord.IsClosed = true;
                    }

                    await RemoveSharedOpenAsync(openRecord.SharedOpenId, openRecord.FileKey, deleteOnClose: false).ConfigureAwait(false);

                    if (attachedLeaseRecord != null)
                    {
                        _SharedState.DetachLeaseOpen(attachedLeaseRecord);
                    }

                    if (createdHandle != null)
                    {
                        try
                        {
                            await fileSystem.CloseAsync(callerContext, createdHandle, CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (Exception exception) when (IsStorageException(exception))
                        {
                            WriteDiagnostic("Closing a file-system handle failed: " + exception.Message);
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Lease response context in the form of the request: SMB2_CREATE_RESPONSE_LEASE for an
        /// SMB2_CREATE_REQUEST_LEASE ([MS-SMB2] 3.3.5.9.8) and SMB2_CREATE_RESPONSE_LEASE_V2, with the lease's epoch and
        /// parent lease key, for an SMB2_CREATE_REQUEST_LEASE_V2 ([MS-SMB2] 3.3.5.9.11).
        /// </summary>
        private static Smb2CreateContext CreateLeaseResponseContext(OpenCifsServerLeaseRecord leaseRecord, OpenCifsServerLeaseRequest leaseRequest, Smb2LeaseState leaseState, bool breakInProgress)
        {
            Smb2LeaseFlags flags = breakInProgress ? Smb2LeaseFlags.BreakInProgress : Smb2LeaseFlags.None;

            if (!leaseRequest.IsVersion2)
            {
                return new Smb2CreateResponseLeaseContext
                {
                    LeaseKey = leaseRecord.LeaseKey,
                    LeaseState = leaseState,
                    LeaseFlags = flags
                }.ToCreateContext();
            }

            ushort epoch;
            byte[]? parentLeaseKey;

            lock (leaseRecord)
            {
                epoch = leaseRecord.Epoch;
                parentLeaseKey = leaseRecord.ParentLeaseKey;
            }

            if (parentLeaseKey != null)
            {
                flags |= Smb2LeaseFlags.ParentLeaseKeySet;
            }

            return new Smb2CreateResponseLeaseV2Context
            {
                LeaseKey = leaseRecord.LeaseKey,
                LeaseState = leaseState,
                LeaseFlags = flags,
                ParentLeaseKey = parentLeaseKey ?? new byte[16],
                Epoch = epoch
            }.ToCreateContext();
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

        private static NtStatus ValidateCreateAgainstExistingFile(Smb2CreateRequest request, uint explicitAccess, bool isDirectoryRequest, bool isShareRootOpenRequest, bool exists, OpenCifsFileInformation? existing, bool deleteOnClose)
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
                // [MS-FSA] 2.1.5.1.2.1: no write or append access, and no overwrite, on a read-only file. MAXIMUM_ALLOWED
                // is not refused: it loses those rights instead (OpenCifsServerAccessCheck.ComputeGrantedAccess).
                if (overwrite || CanWriteData(explicitAccess))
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

        /// <summary>
        /// The reconnect validation of [MS-SMB2] 3.3.5.9.7 (SMB2_CREATE_DURABLE_HANDLE_RECONNECT) and 3.3.5.9.12
        /// (SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2), in the order those sections give.
        /// </summary>
        private NtStatus CheckDurableReconnect(
            OpenCifsServerDurableOpenRecord durableOpenRecord,
            ServerTreeRecord treeRecord,
            ServerSessionRecord sessionRecord,
            string? fullPath,
            OpenCifsServerDurableReconnectRequest reconnect,
            OpenCifsServerLeaseRequest? leaseRequestContext)
        {
            OpenCifsServerLeaseRecord? lease = durableOpenRecord.LeaseRecord;

            // The open lives on one share; on a tree connect to another share there is no such open.
            if (!string.Equals(durableOpenRecord.ShareName, treeRecord.ShareName, StringComparison.OrdinalIgnoreCase) ||
                !ReferenceEquals(durableOpenRecord.FileSystem, treeRecord.FileSystem) ||
                durableOpenRecord.Handle == null)
            {
                return NtStatus.ObjectNameNotFound;
            }

            // 3.3.5.9.7 step 4, 3.3.5.9.12 step 2.2: a leased open reconnects only from its ClientGuid.
            if (lease != null && lease.ClientGuid != _NegotiatedClientGuid)
            {
                return NtStatus.ObjectNameNotFound;
            }

            // Open.Lease.FileName against the request's name, for a lease whose file is not delete-on-close.
            bool leaseNameMismatch = lease != null &&
                !lease.FileDeleteOnClose &&
                (fullPath == null || !string.Equals(durableOpenRecord.FullPath, fullPath, GetPathComparison(durableOpenRecord.FileSystem)));

            if (!reconnect.IsVersion2)
            {
                // 3.3.5.9.7 step 5.
                if (leaseNameMismatch)
                {
                    return NtStatus.InvalidParameter;
                }

                // 3.3.5.9.7 steps 3 through 7 do not look at how the open was made durable, so a DHnC reconnect
                // also reclaims an open created with SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2.
            }
            else
            {
                // 3.3.5.9.12 step 2.4: Open.CreateGuid is not the request's CreateGuid (an open created with the V1
                // context has none).
                if (!durableOpenRecord.UsesDurableHandleV2 || durableOpenRecord.DurableCreateGuid != reconnect.CreateGuid)
                {
                    return NtStatus.ObjectNameNotFound;
                }
            }

            // 3.3.5.9.7 step 6, 3.3.5.9.12 steps 2.7 to 2.13: the lease or oplock the open holds.
            if ((lease == null) != (leaseRequestContext == null))
            {
                return NtStatus.ObjectNameNotFound;
            }

            if (lease != null)
            {
                if (!lease.LeaseKey.AsSpan().SequenceEqual(leaseRequestContext!.LeaseKey) ||
                    !LeaseStateSupportsDurableReconnect(lease.LeaseState))
                {
                    return NtStatus.ObjectNameNotFound;
                }
            }
            else if (durableOpenRecord.GrantedOplockLevel != Smb2OplockLevel.Batch)
            {
                return NtStatus.ObjectNameNotFound;
            }

            if (reconnect.IsVersion2)
            {
                // 3.3.5.9.12 step 2.14: SMB2_CREATE_DURABLE_HANDLE_REQUEST or SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2
                // beside the V2 reconnect.
                if (reconnect.HasOtherDurableContext)
                {
                    return NtStatus.ObjectNameNotFound;
                }

                // 3.3.5.9.12 step 2.15.
                if (leaseNameMismatch)
                {
                    return NtStatus.ObjectNameNotFound;
                }

                // 3.3.5.9.12 step 2.16: this server grants no persistent opens.
                if (reconnect.PersistentRequested && !durableOpenRecord.IsPersistent)
                {
                    return NtStatus.InvalidParameter;
                }
            }

            // 3.3.5.9.7 step 8, 3.3.5.9.12 step 2.17.
            if (!string.Equals(durableOpenRecord.DurableOwnerUserName, sessionRecord.UserName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(durableOpenRecord.DurableOwnerUserDomain, sessionRecord.UserDomain, StringComparison.OrdinalIgnoreCase))
            {
                return NtStatus.AccessDenied;
            }

            return NtStatus.Success;
        }

        private async Task<OpenCifsServerOperationResult<Smb2CreateResponse>> HandleDurableReconnectCreateAsync(
            ServerSessionRecord sessionRecord,
            ServerTreeRecord treeRecord,
            Smb2CreateRequest request,
            string? fullPath,
            ulong persistentFileId,
            OpenCifsServerDurableReconnectRequest reconnect,
            OpenCifsServerLeaseRequest? leaseRequestContext,
            CancellationToken cancellationToken)
        {
            OpenCifsServerOperationResult<Smb2CreateResponse> result = await HandleDurableReconnectCreateCoreAsync(
                sessionRecord,
                treeRecord,
                request,
                fullPath,
                persistentFileId,
                reconnect,
                leaseRequestContext,
                cancellationToken).ConfigureAwait(false);
            OpenCifsServerTelemetry.RecordDurableReconnect(result.Status);
            return result;
        }

        private async Task<OpenCifsServerOperationResult<Smb2CreateResponse>> HandleDurableReconnectCreateCoreAsync(
            ServerSessionRecord sessionRecord,
            ServerTreeRecord treeRecord,
            Smb2CreateRequest request,
            string? fullPath,
            ulong persistentFileId,
            OpenCifsServerDurableReconnectRequest reconnect,
            OpenCifsServerLeaseRequest? leaseRequestContext,
            CancellationToken cancellationToken)
        {
            // [MS-SMB2] 3.3.5.9.7 step 3, 3.3.5.9.12 steps 1 and 3: an open that is not found (or not detached:
            // Open.Session is not NULL) is STATUS_OBJECT_NAME_NOT_FOUND.
            if (!_SharedState.TryTakeDetachedDurableOpen(persistentFileId, out OpenCifsServerDurableOpenRecord? durableOpenRecord) ||
                durableOpenRecord == null)
            {
                return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
            }

            bool reconnectAccepted = false;

            try
            {
                NtStatus reconnectStatus = CheckDurableReconnect(durableOpenRecord, treeRecord, sessionRecord, fullPath, reconnect, leaseRequestContext);

                if (reconnectStatus != NtStatus.Success)
                {
                    return CreateOperationResult(reconnectStatus, new Smb2CreateResponse());
                }

                OpenCifsServerLeaseRecord? attachedLeaseRecord = durableOpenRecord.LeaseRecord;
                IOpenCifsFileHandle durableHandle = durableOpenRecord.Handle!;
                OpenCifsServerCallerContext callerContext = CreateCallerContext(sessionRecord, treeRecord.State.TreeId, treeRecord.ShareName);
                OpenCifsFileInformation information;

                try
                {
                    information = await durableOpenRecord.FileSystem.GetInformationAsync(callerContext, durableHandle, cancellationToken).ConfigureAwait(false);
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

                Smb2LeaseState reconnectedLeaseState = Smb2LeaseState.None;

                if (attachedLeaseRecord != null)
                {
                    lock (attachedLeaseRecord)
                    {
                        attachedLeaseRecord.FullPath = durableOpenRecord.FullPath;
                        reconnectedLeaseState = attachedLeaseRecord.LeaseState;
                        leaseBreakInProgress = attachedLeaseRecord.IsBreaking;
                        attachedLeaseRecord.IsGranted = true;
                    }

                    openState.SetLease(attachedLeaseRecord.LeaseKey, reconnectedLeaseState);
                }

                ServerOpenRecord openRecord = new ServerOpenRecord
                {
                    OwnerHost = this,
                    SessionId = sessionRecord.State.SessionId,
                    TreeId = treeRecord.State.TreeId,
                    ShareName = treeRecord.ShareName,
                    FileSystem = durableOpenRecord.FileSystem,
                    Handle = durableHandle,
                    CallerContext = callerContext,
                    FileId = durableOpenRecord.FileId,
                    RelativePath = durableOpenRecord.ShareRelativePath,
                    FullPath = durableOpenRecord.FullPath,
                    SnapshotTimestampUtc = durableOpenRecord.SnapshotTimestampUtc,
                    GrantedAccess = durableOpenRecord.GrantedAccess & (treeRecord.MaximalAccess | OpenCifsShareAccessMask.AccessSystemSecurity),
                    TreeMaximalAccess = treeRecord.MaximalAccess,
                    ShareAccess = durableOpenRecord.ShareAccess,
                    CanRead = durableOpenRecord.CanRead && CanRead(durableOpenRecord.GrantedAccess & treeRecord.MaximalAccess),
                    CanWrite = durableOpenRecord.CanWrite && CanWrite(durableOpenRecord.GrantedAccess & treeRecord.MaximalAccess),
                    CanReadData = durableOpenRecord.CanReadData && CanReadData(durableOpenRecord.GrantedAccess & treeRecord.MaximalAccess),
                    CanWriteData = durableOpenRecord.CanWriteData && CanWriteData(durableOpenRecord.GrantedAccess & treeRecord.MaximalAccess),
                    CanDelete = durableOpenRecord.CanDelete && CanDelete(durableOpenRecord.GrantedAccess & treeRecord.MaximalAccess),
                    IsDirectory = false,
                    GrantedOplockLevel = durableOpenRecord.GrantedOplockLevel,
                    PendingOplockBreakLevel = durableOpenRecord.GrantedOplockLevel,
                    LeaseRecord = attachedLeaseRecord,
                    State = openState,
                    SuppressAccessTimeUpdates = durableOpenRecord.SuppressAccessTimeUpdates,
                    SuppressModificationTimeUpdates = durableOpenRecord.SuppressModificationTimeUpdates,
                    SuppressChangeTimeUpdates = durableOpenRecord.SuppressChangeTimeUpdates,
                    ParentFileId = durableOpenRecord.ParentFileId,
                    ParentLeaseKey = durableOpenRecord.ParentLeaseKey,
                    WroteData = durableOpenRecord.WroteData,
                    CurrentByteOffset = durableOpenRecord.CurrentByteOffset,
                    AppInstance = durableOpenRecord.AppInstance,
                    CreateOptions = durableOpenRecord.CreateOptions,
                    DeleteOnClose = durableOpenRecord.DeleteOnClose,
                    SharedOpenId = durableOpenRecord.SharedOpenId,
                    FileKey = durableOpenRecord.FileKey,
                    IsFinalized = true
                };

                // The open keeps its store identifier, so its share mode and byte-range locks carry over
                // ([MS-SMB2] 3.3.5.9.7); only the detached mark goes.
                if (durableOpenRecord.FileKey != null)
                {
                    bool stillRecorded = false;
                    await _SharedState.UpdateFileStateAsync(
                        durableOpenRecord.FileKey,
                        state =>
                        {
                            OpenCifsSharedOpen? entry = state.FindOpen(durableOpenRecord.SharedOpenId);
                            stillRecorded = entry != null;
                            return entry == null ? null : state.WithOpen(entry.WithDetached(false));
                        },
                        cancellationToken).ConfigureAwait(false);

                    if (!stillRecorded)
                    {
                        return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2CreateResponse());
                    }
                }

                RegisterLocalOpen(openRecord);
                durableOpenRecord.Handle = null;
                sessionRecord.Opens[newVolatileFileId] = openRecord;

                if (attachedLeaseRecord != null)
                {
                    UpdateLeaseStateForTrackedOpens(attachedLeaseRecord);
                }

                FileMetadata metadata = ToFileMetadata(information, durableOpenRecord.FileSystem);
                // [MS-SMB2] 3.3.5.9.12 "Response Construction" adds only the lease context, so a DH2C reconnect response
                // has no SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2. For DHnC, SMB2_CREATE_DURABLE_HANDLE_RESPONSE is a MAY
                // (3.3.5.9.7 step 15, <340>); it is left out, as current Windows servers do.
                List<Smb2CreateContext> responseCreateContexts = new List<Smb2CreateContext>();

                if (attachedLeaseRecord != null && leaseRequestContext != null)
                {
                    responseCreateContexts.Add(CreateLeaseResponseContext(attachedLeaseRecord, leaseRequestContext, reconnectedLeaseState, leaseBreakInProgress));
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
                GrantedAccess = OpenCifsServerAccessCheck.ComputeGrantedAccess(request.DesiredAccess, treeRecord.MaximalAccess, isReadOnlyFile: false),
                TreeMaximalAccess = treeRecord.MaximalAccess,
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

        /// <summary>
        /// Whether a directory above <paramref name="fullPath" /> is delete-pending on this instance ([MS-FSA] 2.1.5.1:
        /// a file cannot be opened below a directory that is being deleted). Path-based state is instance-local; see
        /// docs/clustering.md.
        /// </summary>
        private bool HasDeletePendingAncestor(IOpenCifsFileSystem fileSystem, string fullPath)
        {
            StringComparison comparison = GetPathComparison(fileSystem);

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (openRecord.IsDirectory &&
                            openRecord.State.IsDeletePending &&
                            ReferenceEquals(openRecord.FileSystem, fileSystem) &&
                            OpenCifsServerPathUtilities.IsDescendantOf(fullPath, openRecord.FullPath, comparison))
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private List<ServerOpenRecord> GetOpenRecordsForFile(ServerOpenRecord file)
        {
            List<ServerOpenRecord> matchingOpens = new List<ServerOpenRecord>();

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (IsSameFile(openRecord.FileSystem, openRecord.FileId, openRecord.SnapshotTimestampUtc, file))
                        {
                            matchingOpens.Add(openRecord);
                        }
                    }
                }
            }

            return matchingOpens;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9.13: the opens of another client (Connection.ClientGuid differs) with the same AppInstanceId,
        /// path and share are closed as in 3.3.4.17, attached or detached; on SMB 3.1.1 an open whose
        /// application instance version is not lower than the request's fails the CREATE with STATUS_FILE_FORCED_CLOSED.
        /// </summary>
        private async Task<NtStatus> CloseOpensOfAppInstanceAsync(IOpenCifsFileSystem fileSystem, string shareName, string fullPath, OpenCifsServerAppInstance appInstance, CancellationToken cancellationToken)
        {
            StringComparison pathComparison = GetPathComparison(fileSystem);
            bool checkVersion = _NegotiatedDialect.HasValue && _NegotiatedDialect.Value >= SmbDialect.Smb311;
            List<OpenCifsServerHost> attachedHosts = new List<OpenCifsServerHost>();
            List<ServerSessionRecord> attachedSessions = new List<ServerSessionRecord>();
            List<ulong> attachedVolatileIds = new List<ulong>();
            List<OpenCifsServerDurableOpenRecord> detached = new List<OpenCifsServerDurableOpenRecord>();

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                if (host._NegotiatedClientGuid == _NegotiatedClientGuid)
                {
                    continue;
                }

                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (KeyValuePair<ulong, ServerOpenRecord> entry in sessionRecord.Opens)
                    {
                        ServerOpenRecord openRecord = entry.Value;

                        if (IsAppInstanceMatch(openRecord.AppInstance, openRecord.FileSystem, openRecord.ShareName, openRecord.FullPath, appInstance, fileSystem, shareName, fullPath, pathComparison))
                        {
                            if (checkVersion && IsAppInstanceVersionNotLower(openRecord.AppInstance!, appInstance))
                            {
                                return NtStatus.FileForcedClosed;
                            }

                            attachedHosts.Add(host);
                            attachedSessions.Add(sessionRecord);
                            attachedVolatileIds.Add(entry.Key);
                        }
                    }
                }
            }

            OpenCifsServerDurableOpenRecord[] detachedOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedOpens.Length; index++)
            {
                OpenCifsServerDurableOpenRecord durableOpenRecord = detachedOpens[index];

                if (durableOpenRecord.ClientGuid != _NegotiatedClientGuid &&
                    IsAppInstanceMatch(durableOpenRecord.AppInstance, durableOpenRecord.FileSystem, durableOpenRecord.ShareName, durableOpenRecord.FullPath, appInstance, fileSystem, shareName, fullPath, pathComparison))
                {
                    if (checkVersion && IsAppInstanceVersionNotLower(durableOpenRecord.AppInstance!, appInstance))
                    {
                        return NtStatus.FileForcedClosed;
                    }

                    detached.Add(durableOpenRecord);
                }
            }

            // The maximal access of every user includes GENERIC_READ (no security descriptors are kept; see
            // CreateMaximalAccessResponseContext), so every such open is closed.
            for (int index = 0; index < attachedHosts.Count; index++)
            {
                await attachedHosts[index].CloseOpenRecordAsync(attachedSessions[index], attachedVolatileIds[index], cancellationToken).ConfigureAwait(false);
            }

            for (int index = 0; index < detached.Count; index++)
            {
                if (_SharedState.TryTakeDetachedDurableOpen(detached[index].PersistentFileId, out OpenCifsServerDurableOpenRecord? taken) && taken != null)
                {
                    await ReleaseDetachedDurableOpenAsync(taken, cancellationToken).ConfigureAwait(false);
                }
            }

            return NtStatus.Success;
        }

        private static bool IsAppInstanceMatch(
            OpenCifsServerAppInstance? existing,
            IOpenCifsFileSystem? existingFileSystem,
            string existingShareName,
            string existingFullPath,
            OpenCifsServerAppInstance requested,
            IOpenCifsFileSystem fileSystem,
            string shareName,
            string fullPath,
            StringComparison pathComparison)
        {
            return existing != null &&
                existing.Id == requested.Id &&
                ReferenceEquals(existingFileSystem, fileSystem) &&
                string.Equals(existingShareName, shareName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(existingFullPath, fullPath, pathComparison);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9.13 (SMB 3.1.1): an open with an application instance version fails the CREATE when the
        /// request carries no version, or a version that is not higher.
        /// </summary>
        private static bool IsAppInstanceVersionNotLower(OpenCifsServerAppInstance existing, OpenCifsServerAppInstance requested)
        {
            if (!existing.HasVersion)
            {
                return false;
            }

            if (!requested.HasVersion)
            {
                return true;
            }

            return existing.VersionHigh > requested.VersionHigh ||
                (existing.VersionHigh == requested.VersionHigh && existing.VersionLow >= requested.VersionLow);
        }

        private static bool IsCreateContextName(Smb2CreateContext createContext, byte[] name)
        {
            return createContext.Name.AsSpan().SequenceEqual(name);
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

        private static Smb2CreateContext CreateMaximalAccessResponseContext(uint treeMaximalAccess, ProtocolFileAttributes attributes, bool isDirectory, bool isSnapshot)
        {
            // [MS-SMB2] 2.2.14.2.5, 3.3.5.9.5: QueryStatus and MaximalAccess. Without per-file security descriptors the
            // user has the share's access (TreeConnect.MaximalAccess) on every object, less the write rights
            // [MS-FSA] 2.1.5.1.2.1 removes from a read-only file or on a snapshot, a read-only volume.
            uint maximalAccess = OpenCifsServerAccessCheck.GetObjectMaximalAccess(treeMaximalAccess, isSnapshot || (!isDirectory && (attributes & ProtocolFileAttributes.ReadOnly) != 0));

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
    
        private static bool HasDurableReconnectContext(byte[] createContexts)
        {
            if (createContexts == null || createContexts.Length == 0)
            {
                return false;
            }

            try
            {
                Smb2CreateContext[] contexts = Smb2CreateContextCodec.Decode(createContexts);

                for (int index = 0; index < contexts.Length; index++)
                {
                    if (Smb2DurableHandleReconnectContext.IsMatch(contexts[index]) || Smb2DurableHandleReconnectV2Context.IsMatch(contexts[index]))
                    {
                        return true;
                    }
                }
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }

            return false;
        }
}
}
