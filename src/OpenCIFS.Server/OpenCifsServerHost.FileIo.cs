namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        private const uint FileDeviceFileSystem = 0x0009;
        private const uint FsctlFileLevelTrim = 0x00098208U;
        private const uint FsctlDuplicateExtentsToFile = 0x00098344U;
        private const uint FsctlDuplicateExtentsToFileEx = 0x000983E8U;
        private const uint FsctlMarkHandle = 0x000900FCU;
        private const int DuplicateExtentsDataLength = 40;
        private const int DuplicateExtentsDataExLength = 56;
        private const int MarkHandleInfoLength = 24;
        private const uint MarkHandleReadCopy = 0x00000080U;
        private const uint MarkHandleNotReadCopy = 0x00000100U;

        private const uint FsctlQuerySharedVirtualDiskSupport = 0x00090300U;
        private const uint FileWriteThrough = 0x00000002U;

        private const uint FileNoIntermediateBuffering = 0x00000008U;
        private const uint FsctlSvhdxSyncTunnelRequest = 0x00090304U;
        private const uint FsctlSvhdxAsyncTunnelRequest = 0x00090364U;

        /// <summary>
        /// Handle an SMB2 read request ([MS-SMB2] 3.3.5.12).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Read request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Read result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2ReadResponse>> HandleReadAsync(ulong sessionId, uint treeId, Smb2ReadRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleReadCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleReadCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2ReadResponse>> HandleReadCoreAsync(ulong sessionId, uint treeId, Smb2ReadRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2ReadResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2ReadResponse());
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2ReadResponse());
            }

            if (openRecord.IsDirectory)
            {
                // [MS-FSA] 2.1.5.2: a read of a directory stream is STATUS_INVALID_DEVICE_REQUEST.
                return CreateOperationResult(NtStatus.InvalidDeviceRequest, new Smb2ReadResponse());
            }

            // [MS-SMB2] 3.3.5.12: FILE_EXECUTE also allows reading the data.
            if (!openRecord.CanReadData && (openRecord.GrantedAccess & (FileExecute | GenericExecute)) == 0)
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2ReadResponse());
            }

            if (openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2ReadResponse());
            }

            // [MS-SMB2] 3.3.5.12: RDMA channels are not offered, so a non-zero Channel or channel information is invalid.
            if (request.Channel != 0 || request.ReadChannelInfo.Length != 0 || request.Length > Int32.MaxValue || request.Offset > Int64.MaxValue)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2ReadResponse());
            }

            // [MS-FSA] 2.1.5.3: ByteOffset + ByteCount above MAXLONGLONG fails with STATUS_INVALID_PARAMETER.
            if (request.Offset + request.Length > (ulong)Int64.MaxValue)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2ReadResponse());
            }

            if (request.Length > GetImplementedReadWriteSizeForCurrentDialect())
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2ReadResponse());
            }

            // [MS-FSA] 2.1.5.3: a read of zero bytes returns no data before the oplock and byte-range lock checks;
            // [MS-SMB2] 3.3.5.12 then applies MinimumCount.
            if (request.Length == 0)
            {
                return request.MinimumCount != 0
                    ? CreateOperationResult(NtStatus.EndOfFile, new Smb2ReadResponse())
                    : CreateOperationResult(NtStatus.Success, new Smb2ReadResponse { DataBuffer = Array.Empty<byte>(), DataRemaining = 0, Flags = 0 });
            }

            // [MS-FSA] 2.1.5.3: a read breaks other opens' write caching ([MS-FSA] 2.1.4.12) and fails on a conflicting
            // byte-range lock ([MS-FSA] 2.1.4.10).
            OpenCifsSharedFileState? readState = await BreakForOperationAsync(openRecord, Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);

            if (HasIoLockConflict(readState, openRecord, request.Offset, request.Length, isWrite: false))
            {
                return CreateOperationResult(NtStatus.FileLockConflict, new Smb2ReadResponse());
            }

            byte[] buffer = new byte[(int)request.Length];
            OpenCifsFileTimestampUpdates timestampUpdates = openRecord.SuppressAccessTimeUpdates ? OpenCifsFileTimestampUpdates.None : OpenCifsFileTimestampUpdates.LastAccess;
            int bytesRead;

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageRead))
            {
                try
                {
                    bytesRead = await openRecord.FileSystem!.ReadAsync(openRecord.CallerContext!, openRecord.Handle, (long)request.Offset, buffer, timestampUpdates, cancellationToken).ConfigureAwait(false);
                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    return CreateOperationResult(MapStorageException(exception), new Smb2ReadResponse());
                }
            }

            OpenCifsServerTelemetry.RecordIoBytes(bytesRead, write: false);

            // [MS-SMB2] 3.3.5.12: fewer bytes than MinimumCount, or none for a non-empty request, is STATUS_END_OF_FILE.
            if ((bytesRead == 0 && request.Length != 0) || (uint)bytesRead < request.MinimumCount)
            {
                return CreateOperationResult(NtStatus.EndOfFile, new Smb2ReadResponse());
            }

            if (bytesRead != buffer.Length)
            {
                Array.Resize(ref buffer, bytesRead);
            }

            if (timestampUpdates != OpenCifsFileTimestampUpdates.None)
            {
                PublishModifiedNotification(openRecord.FullPath, FileNotifyChangeFilter.LastAccess);
            }

            Smb2ReadResponse response = new Smb2ReadResponse
            {
                DataBuffer = buffer,
                DataRemaining = 0,
                Flags = 0
            };

            if (response.DataBuffer.Length != 0)
            {
                Smb2ReadResponseValidator.Validate(response);
            }
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 write request ([MS-SMB2] 3.3.5.13).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Write request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Write result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2WriteResponse>> HandleWriteAsync(ulong sessionId, uint treeId, Smb2WriteRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleWriteCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleWriteCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2WriteResponse>> HandleWriteCoreAsync(ulong sessionId, uint treeId, Smb2WriteRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2WriteResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2WriteResponse());
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2WriteResponse());
            }

            if (openRecord.IsDirectory)
            {
                // [MS-FSA] 2.1.5.3: a write to a directory stream is STATUS_INVALID_DEVICE_REQUEST.
                return CreateOperationResult(NtStatus.InvalidDeviceRequest, new Smb2WriteResponse());
            }

            if (!openRecord.CanWriteData)
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2WriteResponse());
            }

            if (openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2WriteResponse());
            }

            // [MS-SMB2] 3.3.5.13: RDMA channels are not offered, so a non-zero Channel or channel information is invalid.
            if (request.Channel != 0 || request.WriteChannelInfo.Length != 0 || request.DataBuffer.Length > GetImplementedReadWriteSizeForCurrentDialect() || request.Offset > Int64.MaxValue)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2WriteResponse());
            }

            if (openRecord.SnapshotTimestampUtc.HasValue)
            {
                // [MS-FSA] 2.1.5.4: "If Open.File.Volume.IsReadOnly, the operation MUST be failed with
                // STATUS_MEDIA_WRITE_PROTECTED."
                return CreateOperationResult(NtStatus.MediaWriteProtected, new Smb2WriteResponse());
            }

            // [MS-FSA] 2.1.5.4: ByteOffset + ByteCount above MAXLONGLONG fails with STATUS_INVALID_PARAMETER; a write of
            // zero bytes then succeeds with BytesWritten 0 without touching the stream.
            if (request.Offset + (ulong)request.DataBuffer.Length > (ulong)Int64.MaxValue)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2WriteResponse());
            }

            // [MS-SMB2] 3.3.5.13: on SMB 2.1 and later, SMB2_WRITEFLAG_WRITE_THROUGH (without
            // SMB2_WRITEFLAG_WRITE_UNBUFFERED on SMB 3.0.2 and 3.1.1) on an open whose CreateOptions lack
            // FILE_NO_INTERMEDIATE_BUFFERING fails with STATUS_INVALID_PARAMETER.
            bool writeThrough = (request.Flags & Smb2WriteFlags.WriteThrough) != 0 &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value != SmbDialect.Smb2002;

            bool unbufferedWrite = (request.Flags & Smb2WriteFlags.WriteUnbuffered) != 0 &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb302;

            if (writeThrough && !Options.AllowWriteThroughWithoutNoIntermediateBuffering)
            {
                if (!unbufferedWrite && ((uint)openRecord.CreateOptions & FileNoIntermediateBuffering) == 0)
                {
                    return CreateOperationResult(NtStatus.InvalidParameter, new Smb2WriteResponse());
                }
            }

            // [MS-FSA] 2.1.5.1 sets Open.Mode from CreateOptions; per 2.1.5.4 a write on an open whose Open.Mode has
            // FILE_WRITE_THROUGH also flushes the written range to disk, and an unbuffered write (Unbuffered, or
            // Open.Mode.FILE_NO_INTERMEDIATE_BUFFERING) writes it to disk. [MS-SMB2] 3.3.5.13 asks the same for
            // SMB2_WRITEFLAG_WRITE_THROUGH (SHOULD<368>) and SMB2_WRITEFLAG_WRITE_UNBUFFERED.
            bool flushAfterWrite = writeThrough ||
                unbufferedWrite ||
                ((uint)openRecord.CreateOptions & (FileWriteThrough | FileNoIntermediateBuffering)) != 0;

            if (request.DataBuffer.Length == 0)
            {
                Smb2WriteResponse emptyWriteResponse = new Smb2WriteResponse { Count = 0 };
                return CreateOperationResult(NtStatus.Success, emptyWriteResponse);
            }

            // [MS-FSA] 2.1.5.4: a write breaks other opens' read and write caching ([MS-FSA] 2.1.4.12) and fails on a
            // conflicting byte-range lock ([MS-FSA] 2.1.4.10).
            // A write of zero bytes succeeds before those checks.
            OpenCifsSharedFileState? writeState = request.DataBuffer.Length == 0
                ? null
                : await BreakForOperationAsync(openRecord, Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);

            if (writeState != null && HasIoLockConflict(writeState, openRecord, request.Offset, (ulong)request.DataBuffer.Length, isWrite: true))
            {
                return CreateOperationResult(NtStatus.FileLockConflict, new Smb2WriteResponse());
            }

            OpenCifsFileTimestampUpdates timestampUpdates = GetModificationTimestampUpdates(openRecord, updateLastWrite: true);

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageWrite))
            {
                try
                {
                    await openRecord.FileSystem!.WriteAsync(openRecord.CallerContext!, openRecord.Handle, (long)request.Offset, request.DataBuffer, timestampUpdates, cancellationToken).ConfigureAwait(false);

                    // The written data reaches underlying storage before completion.
                    if (flushAfterWrite)
                    {
                        await openRecord.FileSystem.FlushAsync(openRecord.CallerContext!, openRecord.Handle, cancellationToken).ConfigureAwait(false);
                    }

                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    return CreateOperationResult(MapStorageException(exception), new Smb2WriteResponse());
                }
            }

            OpenCifsServerTelemetry.RecordIoBytes(request.DataBuffer.Length, write: true);

            // [MS-FSA] 2.1.5.4 notes the modification (2.1.4.17); the parent's entry is updated when the open is closed.
            openRecord.WroteData = true;
            PublishModifiedNotification(openRecord.FullPath, FileNotifyChangeFilter.Size | ToChangeNotifyFilter(timestampUpdates));
            Smb2WriteResponse response = new Smb2WriteResponse
            {
                Count = (uint)request.DataBuffer.Length
            };

            Smb2WriteResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 flush request ([MS-SMB2] 3.3.5.11).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Flush request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Flush result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2FlushResponse>> HandleFlushAsync(ulong sessionId, uint treeId, Smb2FlushRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleFlushCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleFlushCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2FlushResponse>> HandleFlushCoreAsync(ulong sessionId, uint treeId, Smb2FlushRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2FlushResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2FlushResponse());
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2FlushResponse());
            }

            // [MS-SMB2] 3.3.5.11: a file open without FILE_WRITE_DATA or FILE_APPEND_DATA, or a directory open without
            // FILE_ADD_FILE or FILE_ADD_SUBDIRECTORY (the same bits), fails with STATUS_ACCESS_DENIED.
            if (!CanWriteData(openRecord.GrantedAccess))
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2FlushResponse());
            }

            if (openRecord.SnapshotTimestampUtc.HasValue)
            {
                // [MS-FSA] 2.1.5.7: a flush on a read-only volume is STATUS_MEDIA_WRITE_PROTECTED.
                return CreateOperationResult(NtStatus.MediaWriteProtected, new Smb2FlushResponse());
            }

            // A directory has no cached data to flush.
            if (openRecord.IsDirectory)
            {
                return CreateOperationResult(NtStatus.Success, new Smb2FlushResponse());
            }

            if (openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2FlushResponse());
            }

            await BreakForOperationAsync(openRecord, Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageFlush))
            {
                try
                {
                    await openRecord.FileSystem!.FlushAsync(openRecord.CallerContext!, openRecord.Handle, cancellationToken).ConfigureAwait(false);
                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    return CreateOperationResult(MapStorageException(exception), new Smb2FlushResponse());
                }
            }

            Smb2FlushResponse response = new Smb2FlushResponse();
            Smb2FlushResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 IOCTL request ([MS-SMB2] 3.3.5.15).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">IOCTL request body.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>IOCTL result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2IoctlResponse>> HandleIoctlAsync(ulong sessionId, uint treeId, Smb2IoctlRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            Smb2IoctlRequestValidator.Validate(request);
            Smb2IoctlResponse defaultResponse = CreateIoctlResponse(request);

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), defaultResponse);
            }

            if (request.Flags != Smb2IoctlFlags.IsFsctl)
            {
                return CreateOperationResult(NtStatus.NotSupported, defaultResponse);
            }

            bool wildcardFileId = IsWildcardIoctlFileId(request.PersistentFileId, request.VolatileFileId);
            bool connectionScopedFsctl = IsConnectionScopedFsctl(request.CtlCode);

            if (connectionScopedFsctl && !wildcardFileId)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            ServerOpenRecord? openRecord = null;

            if (!connectionScopedFsctl &&
                (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out openRecord) || openRecord == null))
            {
                return CreateOperationResult(NtStatus.FileClosed, defaultResponse);
            }

            if (request.InputBuffer.Length > ImplementedMaxTransactSize ||
                request.MaxInputResponse > ImplementedMaxTransactSize ||
                request.MaxOutputResponse > ImplementedMaxTransactSize)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            if (Options.RequestCallbacks?.IoctlCallback != null)
            {
                OpenCifsServerIoctlCallbackResult? callbackResult = Options.RequestCallbacks.IoctlCallback(new OpenCifsServerIoctlContext
                {
                    SessionId = sessionId,
                    TreeId = treeId,
                    ShareName = openRecord?.ShareName,
                    Path = openRecord?.RelativePath,
                    Request = request
                });

                if (callbackResult != null)
                {
                    Smb2IoctlResponse callbackResponse = callbackResult.Response ?? CreateIoctlResponse(request);
                    callbackResponse.CtlCode = request.CtlCode;
                    callbackResponse.PersistentFileId = request.PersistentFileId;
                    callbackResponse.VolatileFileId = request.VolatileFileId;
                    Smb2IoctlResponseValidator.Validate(callbackResponse);
                    return CreateOperationResult(callbackResult.Status, callbackResponse);
                }
            }

            WriteDiagnostic(
                "IOCTL request received for session " +
                sessionId.ToString() +
                ", tree " +
                treeId.ToString() +
                ", ctlCode=0x" +
                request.CtlCode.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                ", wildcardFileId=" +
                wildcardFileId +
                ".");

            switch ((FsctlCode)request.CtlCode)
            {
                case FsctlCode.DfsGetReferrals:
                case FsctlCode.DfsGetReferralsEx:
                    return HandleDfsGetReferralsIoctl(request);
                case FsctlCode.ValidateNegotiateInfo:
                    return HandleValidateNegotiateInfoIoctl(request);
                case FsctlCode.SrvEnumerateSnapshots:
                    return await HandleEnumerateSnapshotsIoctlAsync(request, openRecord!, cancellationToken).ConfigureAwait(false);
                case (FsctlCode)FsctlSrvRequestResumeKey:
                    return HandleRequestResumeKeyIoctl(request, openRecord!);
                case (FsctlCode)FsctlSrvCopyChunk:
                case (FsctlCode)FsctlSrvCopyChunkWrite:
                    return await HandleServerSideCopyIoctlAsync(sessionRecord, request, openRecord!, cancellationToken).ConfigureAwait(false);
                case FsctlCode.PipeTransceive:
                    return HandlePipeTransceiveIoctl(sessionRecord, treeId, request, openRecord);
                case (FsctlCode)FsctlQuerySharedVirtualDiskSupport:
                case (FsctlCode)FsctlSvhdxSyncTunnelRequest:
                case (FsctlCode)FsctlSvhdxAsyncTunnelRequest:
                    // [MS-SMB2] 3.3.5.15: IsSharedVHDSupported is FALSE.
                    return CreateOperationResult(NtStatus.InvalidDeviceRequest, defaultResponse);
                case (FsctlCode)FsctlFileLevelTrim:
                case (FsctlCode)FsctlDuplicateExtentsToFile:
                case (FsctlCode)FsctlDuplicateExtentsToFileEx:
                case (FsctlCode)FsctlMarkHandle:
                    return CreateOperationResult(CheckPassThroughFsctl(sessionRecord, request), defaultResponse);
                default:
                    // [MS-SMB2] 3.3.5.15: an FSCTL the server does not allow is STATUS_NOT_SUPPORTED, and one that is
                    // allowed but not supported by the file system of the handle is STATUS_INVALID_DEVICE_REQUEST. The
                    // server passes every file system FSCTL ([MS-FSCC] 2.3, device type FILE_DEVICE_FILE_SYSTEM) to the
                    // object store, which implements none of them, and [MS-FSA] 2.1.5.10 fails each one an object store
                    // does not implement with STATUS_INVALID_DEVICE_REQUEST. Server, pipe, DFS and unknown FSCTLs are
                    // not allowed.
                    return CreateOperationResult(IsFileSystemFsctl(request.CtlCode) && openRecord != null && !openRecord.IsNamedPipeEndpoint ? NtStatus.InvalidDeviceRequest : NtStatus.NotSupported, defaultResponse);
            }
        }

        /// <summary>
        /// The checks [MS-SMB2] makes before it passes an FSCTL to the object store as a pass-through operation
        /// ([MS-SMB2] 3.3.5.15.8), then the object store's answer: it implements none of these FSCTLs, so a request that
        /// passes the checks is STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.4, 2.1.5.10.5, 2.1.5.10.6,
        /// 2.1.5.10.19).
        /// </summary>
        private NtStatus CheckPassThroughFsctl(ServerSessionRecord sessionRecord, Smb2IoctlRequest request)
        {
            byte[] input = request.InputBuffer;

            switch (request.CtlCode)
            {
                case FsctlFileLevelTrim:
                    // [MS-SMB2] 3.3.5.15.14 (a server that implements the SMB 3.x dialect family): a nonzero Key is
                    // STATUS_INVALID_PARAMETER.
                    if (input.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(0, 4)) != 0)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    break;
                case FsctlDuplicateExtentsToFile:
                case FsctlDuplicateExtentsToFileEx:
                    // [MS-SMB2] 3.3.5.15.17, 3.3.5.15.18: an input shorter than SMB2_DUPLICATE_EXTENTS_DATA (40 bytes) or
                    // SMB2_DUPLICATE_EXTENTS_DATA_EX (56 bytes, SourceFileID after the 8-byte StructureSize) is
                    // STATUS_INVALID_PARAMETER, and a SourceFileID whose volatile part is not in Session.OpenTable is
                    // STATUS_INVALID_HANDLE.
                    bool extended = request.CtlCode == FsctlDuplicateExtentsToFileEx;

                    if (input.Length < (extended ? DuplicateExtentsDataExLength : DuplicateExtentsDataLength))
                    {
                        return NtStatus.InvalidParameter;
                    }

                    ulong sourceVolatile = BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(extended ? 16 : 8, 8));

                    if (!sessionRecord.Opens.ContainsKey(sourceVolatile))
                    {
                        return NtStatus.InvalidHandle;
                    }

                    break;
                case FsctlMarkHandle:
                    // [MS-SMB2] 3.3.5.15.19: an input shorter than MARK_HANDLE_INFO is STATUS_INVALID_PARAMETER; a
                    // connection below 3.1.1, or a HandleInfo that is not exactly one of MARK_HANDLE_READ_COPY and
                    // MARK_HANDLE_NOT_READ_COPY ([MS-FSCC] 2.3.39), is STATUS_NOT_SUPPORTED.
                    if (input.Length < MarkHandleInfoLength)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    uint handleInfo = BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(16, 4));

                    if (_NegotiatedDialect != SmbDialect.Smb311 || (handleInfo != MarkHandleReadCopy && handleInfo != MarkHandleNotReadCopy))
                    {
                        return NtStatus.NotSupported;
                    }

                    break;
            }

            return NtStatus.InvalidDeviceRequest;
        }

        /// <summary>
        /// Whether a control code is a file system control code: its device type (the upper 16 bits, [MS-FSCC] 2.3) is
        /// FILE_DEVICE_FILE_SYSTEM (0x0009), as for every FSCTL [MS-FSA] 2.1.5.10 lets an object store decline.
        /// </summary>
        private static bool IsFileSystemFsctl(uint ctlCode)
        {
            return (ctlCode >> 16) == FileDeviceFileSystem;
        }

        /// <summary>
        /// Handle an SMB2 close request ([MS-SMB2] 3.3.5.10).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Close request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Close result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2CloseResponse>> HandleCloseAsync(ulong sessionId, uint treeId, Smb2CloseRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2CloseResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2CloseResponse());
            }

            FileMetadata metadata = default;

            // The gate waits for requests still running on the handle; the attributes are read once they are done.
            await openRecord.Gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {
                if ((request.Flags & Smb2CloseFlags.PostQueryAttributes) != 0 && !openRecord.IsNamedPipeEndpoint && openRecord.Handle != null)
                {
                    try
                    {
                        metadata = ToFileMetadata(await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle, cancellationToken).ConfigureAwait(false), openRecord.FileSystem);
                    }
                    catch (Exception exception) when (IsStorageException(exception))
                    {
                        metadata = default;
                    }
                }
            }
            finally
            {
                openRecord.Gate.Release();
            }

            await CloseOpenRecordAsync(sessionRecord, request.VolatileFileId, cancellationToken, closedByClient: true).ConfigureAwait(false);
            // [MS-SMB2] 3.3.5.10: the response sets only SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB; other request bits are
            // ignored.
            Smb2CloseResponse response = new Smb2CloseResponse
            {
                Flags = request.Flags & Smb2CloseFlags.PostQueryAttributes,
                CreationTime = metadata.CreationTime,
                LastAccessTime = metadata.LastAccessTime,
                LastWriteTime = metadata.LastWriteTime,
                ChangeTime = metadata.ChangeTime,
                AllocationSize = metadata.AllocationSize,
                EndOfFile = metadata.EndOfFile,
                FileAttributes = metadata.FileAttributes
            };

            Smb2CloseResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 logoff request ([MS-SMB2] 3.3.5.6). Durable opens are detached for a later reconnect; every
        /// other open of the session is closed.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="request">Logoff request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Operation result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2LogoffResponse>> HandleLogoffAsync(ulong sessionId, Smb2LogoffRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            Smb2LogoffRequestValidator.Validate(request);

            // [MS-SMB2] 3.3.5.2.9: LOGOFF of a session that is not found fails with STATUS_USER_SESSION_DELETED; a
            // session whose authentication is still in progress is logged off like any other.
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord))
            {
                return new OpenCifsServerOperationResult<Smb2LogoffResponse>
                {
                    Status = NtStatus.UserSessionDeleted,
                    Response = new Smb2LogoffResponse()
                };
            }

            RetainResponseSigningKey(sessionId, sessionRecord);
            RetainResponseEncryptionKey(sessionId, sessionRecord);
            await CleanupSessionRecordAsync(sessionRecord, cancellationToken).ConfigureAwait(false);
            _Sessions.TryRemove(sessionId, out _);

            Smb2LogoffResponse response = new Smb2LogoffResponse();
            Smb2LogoffResponseValidator.Validate(response);
            return new OpenCifsServerOperationResult<Smb2LogoffResponse>
            {
                Status = NtStatus.Success,
                Response = response
            };
        }

        /// <summary>
        /// Handle an SMB2 tree-disconnect request ([MS-SMB2] 3.3.5.8). Every open of the tree connect is closed.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Tree-disconnect request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Operation result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2TreeDisconnectResponse>> HandleTreeDisconnectAsync(ulong sessionId, uint treeId, Smb2TreeDisconnectRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            Smb2TreeDisconnectRequestValidator.Validate(request);

            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) || !sessionRecord.State.IsAuthenticated)
            {
                return new OpenCifsServerOperationResult<Smb2TreeDisconnectResponse>
                {
                    Status = NtStatus.AccessDenied,
                    Response = new Smb2TreeDisconnectResponse()
                };
            }

            // [MS-SMB2] 3.3.5.2.11: a TreeId that is not found fails with STATUS_NETWORK_NAME_DELETED.
            if (!sessionRecord.Trees.TryGetValue(treeId, out ServerTreeRecord? treeRecord) || treeRecord == null)
            {
                return new OpenCifsServerOperationResult<Smb2TreeDisconnectResponse>
                {
                    Status = NtStatus.NetworkNameDeleted,
                    Response = new Smb2TreeDisconnectResponse()
                };
            }

            List<ulong> volatileFileIds = new List<ulong>();

            foreach (KeyValuePair<ulong, ServerOpenRecord> entry in sessionRecord.Opens)
            {
                if (entry.Value.TreeId == treeId)
                {
                    volatileFileIds.Add(entry.Key);
                }
            }

            // [MS-SMB2] 3.3.5.8, 3.3.4.17 and [MS-FSA] 2.1.5.5: closing the opens of the tree completes their pending CHANGE_NOTIFY
            // requests with STATUS_NOTIFY_CLEANUP.
            for (int index = 0; index < volatileFileIds.Count; index++)
            {
                await CloseOpenRecordAsync(sessionRecord, volatileFileIds[index], cancellationToken, closedByClient: true).ConfigureAwait(false);
            }

            treeRecord.State.Disconnect();
            treeRecord.State.Dispose();
            sessionRecord.Trees.TryRemove(treeId, out _);

            Smb2TreeDisconnectResponse response = new Smb2TreeDisconnectResponse();
            Smb2TreeDisconnectResponseValidator.Validate(response);
            return new OpenCifsServerOperationResult<Smb2TreeDisconnectResponse>
            {
                Status = NtStatus.Success,
                Response = response
            };
        }

        /// <summary>
        /// Release every session of the connection after the transport closed. Durable opens are detached so that a
        /// reconnect can reclaim them; other opens are closed through their file systems.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        internal async Task HandleTransportDisconnectAsync(CancellationToken cancellationToken)
        {
            // From here on this connection cannot carry a break notification ([MS-SMB2] 3.3.4.7), although its
            // sessions stay in the table until they are released below.
            _TransportDisconnected = true;
            List<ServerSessionRecord> sessionRecords = new List<ServerSessionRecord>(_Sessions.Values);

            for (int index = 0; index < sessionRecords.Count; index++)
            {
                ServerSessionRecord sessionRecord = sessionRecords[index];
                List<ulong> volatileFileIds = new List<ulong>(sessionRecord.Opens.Keys);

                for (int openIndex = 0; openIndex < volatileFileIds.Count; openIndex++)
                {
                    ulong volatileFileId = volatileFileIds[openIndex];

                    if (sessionRecord.Opens.TryGetValue(volatileFileId, out ServerOpenRecord? openRecord) &&
                        openRecord != null &&
                        CanDetachDurableOpen(openRecord))
                    {
                        await DetachDurableOpenRecordAsync(sessionRecord, volatileFileId, openRecord).ConfigureAwait(false);
                        continue;
                    }

                    await CloseOpenRecordAsync(sessionRecord, volatileFileId, cancellationToken).ConfigureAwait(false);
                }

                foreach (ServerTreeRecord treeRecord in sessionRecord.Trees.Values)
                {
                    treeRecord.State.Dispose();
                }

                sessionRecord.Trees.Clear();
                sessionRecord.State.Dispose();
            }

            _Sessions.Clear();

            lock (_ConnectionSync)
            {
                _PendingRequests.Clear();
            }

            _PendingChangeNotifySubscriptions.Clear();
            _ChangeNotifyWatches.Clear();

            while (_ReadyAsyncResponses.TryDequeue(out _))
            {
            }

            await ReleaseExpiredDurableOpensAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.5.3 step 13: after a SESSION_SETUP with a PreviousSessionId succeeds, the old session is
        /// removed from the GlobalSessionTable and its connection's SessionTable when the same user established it
        /// ([MS-SMB2] 3.3.7.1); a session of another user is left alone.
        /// </summary>
        private async Task RemovePreviousSessionAsync(ulong previousSessionId, ulong newSessionId, CancellationToken cancellationToken)
        {
            if (!_Sessions.TryGetValue(newSessionId, out ServerSessionRecord? newSessionRecord) ||
                newSessionRecord == null ||
                !newSessionRecord.State.IsAuthenticated ||
                newSessionRecord.IsGuest ||
                newSessionRecord.IsAnonymous)
            {
                return;
            }

            IReadOnlyList<OpenCifsServerHost> hosts = _SharedState.Hosts;

            for (int index = 0; index < hosts.Count; index++)
            {
                if (await hosts[index].TryReleasePreviousSessionAsync(previousSessionId, newSessionRecord.UserName, newSessionRecord.UserDomain, cancellationToken).ConfigureAwait(false))
                {
                    return;
                }
            }
        }

        /// <summary>
        /// Remove a session of this connection that a SESSION_SETUP on any connection named as its PreviousSessionId
        /// ([MS-SMB2] 3.3.5.5.3 step 13, 3.3.7.1): durable opens are detached for a reconnect, the other opens are
        /// closed (pending CHANGE_NOTIFY requests complete with STATUS_NOTIFY_CLEANUP), and requests on the
        /// SessionId then fail with STATUS_USER_SESSION_DELETED.
        /// </summary>
        /// <returns>Whether this connection held the session.</returns>
        internal async Task<bool> TryReleasePreviousSessionAsync(ulong previousSessionId, string userName, string userDomain, CancellationToken cancellationToken)
        {
            if (!_Sessions.TryGetValue(previousSessionId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return false;
            }

            if (!sessionRecord.State.IsAuthenticated ||
                sessionRecord.IsGuest ||
                sessionRecord.IsAnonymous ||
                !string.Equals(sessionRecord.UserName, userName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(sessionRecord.UserDomain, userDomain, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!_Sessions.TryRemove(previousSessionId, out _))
            {
                return true;
            }

            RetainResponseSigningKey(previousSessionId, sessionRecord);
            RetainResponseEncryptionKey(previousSessionId, sessionRecord);
            List<ulong> volatileFileIds = new List<ulong>(sessionRecord.Opens.Keys);

            for (int index = 0; index < volatileFileIds.Count; index++)
            {
                ulong volatileFileId = volatileFileIds[index];

                if (sessionRecord.Opens.TryGetValue(volatileFileId, out ServerOpenRecord? openRecord) &&
                    openRecord != null &&
                    CanDetachDurableOpen(openRecord))
                {
                    QueueCancelledChangeNotifyResponsesForOpen(volatileFileId, closedByClient: true);
                    await DetachDurableOpenRecordAsync(sessionRecord, volatileFileId, openRecord).ConfigureAwait(false);
                    continue;
                }

                await CloseOpenRecordAsync(sessionRecord, volatileFileId, cancellationToken, closedByClient: true).ConfigureAwait(false);
            }

            foreach (ServerTreeRecord treeRecord in sessionRecord.Trees.Values)
            {
                treeRecord.State.Dispose();
            }

            sessionRecord.Trees.Clear();
            sessionRecord.State.Dispose();
            return true;
        }

        private async Task DetachDurableOpenRecordAsync(ServerSessionRecord sessionRecord, ulong volatileFileId, ServerOpenRecord openRecord)
        {
            await openRecord.Gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {
                if (!sessionRecord.Opens.TryRemove(volatileFileId, out _))
                {
                    return;
                }

                Smb2OplockLevel grantedOplockLevel;

                lock (openRecord.CachingSync)
                {
                    openRecord.IsClosed = true;
                    grantedOplockLevel = openRecord.GrantedOplockLevel;
                    openRecord.OplockBreakCompletion?.TrySetResult(false);
                    CancelPendingLockWaits(openRecord);
                }

                // [MS-SMB2] 3.3.4.7: a lease break in progress whose lease has no other connected open can no longer be
                // acknowledged; end its wait now instead of at the acknowledgment timeout. The breaker then closes the
                // open if the break took handle caching away.
                OpenCifsServerLeaseRecord? breakingLease = openRecord.LeaseRecord;

                if (breakingLease != null && FindLiveLeaseOpen(breakingLease) == null)
                {
                    lock (breakingLease)
                    {
                        if (breakingLease.IsBreaking)
                        {
                            breakingLease.BreakCompletion?.TrySetResult(false);
                        }
                    }
                }

                OpenCifsServerDurableOpenRecord durableOpenRecord = new OpenCifsServerDurableOpenRecord
                {
                    PersistentFileId = openRecord.State.PersistentFileId,
                    UsesDurableHandleV2 = openRecord.State.UsesDurableHandleV2,
                    DurableCreateGuid = openRecord.State.DurableCreateGuid,
                    DurableTimeoutMs = openRecord.State.DurableTimeoutMs,
                    IsPersistent = openRecord.State.IsPersistent,
                    DurableOwnerUserName = sessionRecord.UserName,
                    DurableOwnerUserDomain = sessionRecord.UserDomain,
                    ShareName = openRecord.ShareName,
                    FileSystem = openRecord.FileSystem!,
                    Handle = openRecord.Handle,
                    CallerContext = openRecord.CallerContext,
                    FileId = openRecord.FileId,
                    IsDirectory = openRecord.IsDirectory,
                    ShareRelativePath = openRecord.RelativePath,
                    FullPath = openRecord.FullPath,
                    SnapshotTimestampUtc = openRecord.SnapshotTimestampUtc,
                    RelativePath = openRecord.State.Path,
                    GrantedAccess = openRecord.GrantedAccess,
                    ShareAccess = openRecord.ShareAccess,
                    CanRead = openRecord.CanRead,
                    CanWrite = openRecord.CanWrite,
                    CanReadData = openRecord.CanReadData,
                    CanWriteData = openRecord.CanWriteData,
                    CanDelete = openRecord.CanDelete,
                    GrantedOplockLevel = grantedOplockLevel,
                    LeaseRecord = openRecord.LeaseRecord,
                    IsDeletePending = openRecord.State.IsDeletePending || openRecord.DeleteOnClose,
                    DeleteOnClose = openRecord.DeleteOnClose,
                    SuppressAccessTimeUpdates = openRecord.SuppressAccessTimeUpdates,
                    SuppressModificationTimeUpdates = openRecord.SuppressModificationTimeUpdates,
                    SuppressChangeTimeUpdates = openRecord.SuppressChangeTimeUpdates,
                    CurrentByteOffset = openRecord.CurrentByteOffset,
                    AppInstance = openRecord.AppInstance,
                    ClientGuid = _NegotiatedClientGuid,
                    CreateOptions = openRecord.CreateOptions,
                    SharedOpenId = openRecord.SharedOpenId,
                    FileKey = openRecord.FileKey,
                    ParentFileId = openRecord.ParentFileId,
                    ParentLeaseKey = openRecord.ParentLeaseKey,
                    WroteData = openRecord.WroteData
                };

                // The open stays in the store, with its share mode and locks, marked detached until it is reclaimed
                // or its durable timeout runs out ([MS-SMB2] 3.3.7.1).
                openRecord.DetachedRecord = durableOpenRecord;
                RegisterDetachedOpen(durableOpenRecord);

                if (openRecord.FileKey != null)
                {
                    await _SharedState.UpdateFileStateAsync(
                        openRecord.FileKey,
                        state =>
                        {
                            OpenCifsSharedOpen? entry = state.FindOpen(openRecord.SharedOpenId);
                            return entry == null ? null : state.WithOpen(entry.WithDetached(true));
                        },
                        CancellationToken.None).ConfigureAwait(false);
                }

                QueueCancelledChangeNotifyResponsesForOpen(volatileFileId);
                openRecord.Handle = null;
                openRecord.State.Dispose();
                _SharedState.PutDetachedDurableOpen(durableOpenRecord);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task CleanupSessionRecordAsync(ServerSessionRecord sessionRecord, CancellationToken cancellationToken)
        {
            List<ulong> volatileFileIds = new List<ulong>(sessionRecord.Opens.Keys);

            // [MS-SMB2] 3.3.5.6: at LOGOFF a durable open loses its session, connection and tree connect and waits
            // for a reconnect under the durable open scavenger timer; every other open is closed (3.3.4.17), and a
            // close completes the CHANGE_NOTIFY requests pending on it with STATUS_NOTIFY_CLEANUP ([MS-SMB2] 3.3.5.10).
            for (int index = 0; index < volatileFileIds.Count; index++)
            {
                ulong volatileFileId = volatileFileIds[index];

                if (sessionRecord.Opens.TryGetValue(volatileFileId, out ServerOpenRecord? openRecord) &&
                    openRecord != null &&
                    CanDetachDurableOpen(openRecord))
                {
                    QueueCancelledChangeNotifyResponsesForOpen(volatileFileId, closedByClient: true);
                    await DetachDurableOpenRecordAsync(sessionRecord, volatileFileId, openRecord).ConfigureAwait(false);
                    continue;
                }

                await CloseOpenRecordAsync(sessionRecord, volatileFileId, cancellationToken, closedByClient: true).ConfigureAwait(false);
            }

            foreach (ServerTreeRecord treeRecord in sessionRecord.Trees.Values)
            {
                treeRecord.State.Dispose();
            }

            sessionRecord.Trees.Clear();
            sessionRecord.State.Dispose();
        }

        /// <summary>
        /// Session cleanup for the synchronous authentication paths: the session's opens are dropped at once and closed
        /// through their file systems, and removed from the shared-state store, in the background.
        /// </summary>
        private void CleanupSessionRecord(ServerSessionRecord sessionRecord, bool closeOpens = false)
        {
            List<ulong> volatileFileIds = new List<ulong>(sessionRecord.Opens.Keys);
            List<Task> closes = new List<Task>(volatileFileIds.Count);

            for (int index = 0; index < volatileFileIds.Count; index++)
            {
                closes.Add(CloseOpenRecordAsync(sessionRecord, volatileFileIds[index], CancellationToken.None, closedByClient: closeOpens));
            }

            foreach (ServerTreeRecord treeRecord in sessionRecord.Trees.Values)
            {
                treeRecord.State.Dispose();
            }

            sessionRecord.Trees.Clear();
            sessionRecord.State.Dispose();

            if (closes.Count != 0)
            {
                _ = ObserveBackgroundAsync(Task.WhenAll(closes));
            }
        }

        private async Task ObserveBackgroundAsync(Task task)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                WriteDiagnostic("Background open cleanup or lease break failed: " + exception.Message);
            }
        }

        private static void CancelPendingLockWaits(ServerOpenRecord openRecord)
        {
            for (int index = 0; index < openRecord.PendingLockWaits.Count; index++)
            {
                try
                {
                    openRecord.PendingLockWaits[index].Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        private async Task CloseOpenRecordAsync(ServerSessionRecord sessionRecord, ulong volatileFileId, CancellationToken cancellationToken, bool closedByClient = false)
        {
            if (!sessionRecord.Opens.TryGetValue(volatileFileId, out ServerOpenRecord? openRecord))
            {
                return;
            }

            if (openRecord.DeleteOnClose && !openRecord.IsClosed)
            {
                // Closing a delete-on-close open makes the file delete-pending ([MS-FSA] 2.1.5.4), which breaks the
                // handle caching of the other opens as setting FileDispositionInformation does ([MS-FSA] 2.1.4.12).
                await BreakForOperationAsync(openRecord, Smb2LeaseState.HandleCaching, CancellationToken.None).ConfigureAwait(false);
            }

            // A request still running on the handle finishes before the handle goes away.
            await openRecord.Gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            bool changedParentEntry = false;

            try
            {
                if (!sessionRecord.Opens.TryRemove(volatileFileId, out _))
                {
                    return;
                }

                lock (openRecord.CachingSync)
                {
                    // [MS-FSA] 2.1.5.5: closing ends a break in progress and cancels waiting lock requests.
                    openRecord.IsClosed = true;
                    openRecord.OplockBreakCompletion?.TrySetResult(false);
                    CancelPendingLockWaits(openRecord);
                }

                OpenCifsServerLeaseRecord? leaseRecord = openRecord.LeaseRecord;
                QueueCancelledChangeNotifyResponsesForOpen(volatileFileId, closedByClient);
                openRecord.State.Dispose();

                if (leaseRecord != null)
                {
                    _SharedState.DetachLeaseOpen(leaseRecord);

                    lock (leaseRecord)
                    {
                        if (leaseRecord.OpenCount == 0)
                        {
                            leaseRecord.BreakCompletion?.TrySetResult(false);
                        }
                    }
                }

                bool deleteNow = await RemoveSharedOpenAsync(openRecord.SharedOpenId, openRecord.FileKey, openRecord.DeleteOnClose).ConfigureAwait(false);

                if (openRecord.DeleteOnClose && openRecord.IsDirectory)
                {
                    if (!deleteNow && openRecord.FileSystem != null)
                    {
                        // [MS-FSA] 2.1.5.5: the close made the directory delete-pending and other opens remain. They are
                        // marked before the pending notifications complete, so a CHANGE_NOTIFY that arrives on one of them
                        // later completes with STATUS_DELETE_PENDING as well (2.1.5.11).
                        MarkOtherOpensDeletePending(openRecord);
                    }

                    CompleteChangeNotifyForDeletePendingDirectory(openRecord.FullPath);
                }

                if (openRecord.FileSystem == null || openRecord.Handle == null)
                {
                    return;
                }

                IOpenCifsFileHandle handle = openRecord.Handle;
                openRecord.Handle = null;
                bool deleted = await ReleaseFileHandleAsync(
                    openRecord.FileSystem,
                    openRecord.CallerContext!,
                    handle,
                    openRecord.FileKey,
                    openRecord.FullPath,
                    openRecord.IsDirectory,
                    deleteNow,
                    cancellationToken).ConfigureAwait(false);

                // [MS-FSA] 2.1.5.5: a close that deletes the link (Phase 8, LinkDeleted or FileDeleted), or that updates
                // the duplicated information of a file written through this open (Phase 3, 2.1.4.19), changes the
                // parent's entry, and the parent's oplock is checked with PARENT_OBJECT (2.1.4.12; footnote <42>:
                // Windows 8 and later treat CLOSE as a parent-object operation).
                changedParentEntry = deleted || openRecord.WroteData;
            }
            finally
            {
                openRecord.Gate.Release();
            }

            if (changedParentEntry)
            {
                // The open's gate is released first: the break may wait on the parent's opens, never on this one.
                await BreakParentDirectoryLeasesAsync(openRecord, CancellationToken.None).ConfigureAwait(false);
            }
        }

        private async Task<bool> ReleaseFileHandleAsync(
            IOpenCifsFileSystem fileSystem,
            OpenCifsServerCallerContext callerContext,
            IOpenCifsFileHandle handle,
            OpenCifsSharedFileKey? fileKey,
            string fullPath,
            bool isDirectory,
            bool deleteNow,
            CancellationToken cancellationToken)
        {
            // [MS-FSA] 2.1.5.5: the file is removed when the last open of a delete-pending file is closed. The store
            // keeps the file delete-pending until the delete is done, so no open slips in between.
            bool deleted = false;

            if (deleteNow)
            {
                using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageDelete))
                {
                    try
                    {
                        await fileSystem.DeleteAsync(callerContext, handle, cancellationToken).ConfigureAwait(false);
                        storage.Succeed();
                        deleted = true;
                    }
                    catch (Exception exception) when (IsStorageException(exception))
                    {
                        storage.Fail(exception);
                    }
                }
            }

            try
            {
                await fileSystem.CloseAsync(callerContext, handle, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                WriteDiagnostic("Closing a file-system handle failed: " + exception.Message);
            }

            if (deleteNow && fileKey != null)
            {
                await ClearSharedDeletePendingAsync(fileKey).ConfigureAwait(false);
            }

            if (deleted)
            {
                PublishNameChangeNotification(fullPath, isDirectory, FileNotifyAction.Removed);
            }

            return deleted;
        }

        internal async Task ReleaseExpiredDurableOpensAsync(CancellationToken cancellationToken)
        {
            List<OpenCifsServerDurableOpenRecord> expired = _SharedState.TakeExpiredDetachedDurableOpens();

            for (int index = 0; index < expired.Count; index++)
            {
                OpenCifsServerDurableOpenRecord durableOpenRecord = expired[index];
                UnregisterLocalOpen(durableOpenRecord.SharedOpenId);

                // [MS-SMB2] 3.3.2.2, 3.3.6.2: when the durable open scavenger timer expires the open is closed, so a
                // delete-on-close open deletes the file ([MS-FSA] 2.1.5.5).
                bool deleteNow = await RemoveSharedOpenAsync(durableOpenRecord.SharedOpenId, durableOpenRecord.FileKey, durableOpenRecord.DeleteOnClose).ConfigureAwait(false);

                if (durableOpenRecord.Handle == null || durableOpenRecord.CallerContext == null)
                {
                    continue;
                }

                IOpenCifsFileHandle handle = durableOpenRecord.Handle;
                durableOpenRecord.Handle = null;
                bool deleted = await ReleaseFileHandleAsync(
                    durableOpenRecord.FileSystem,
                    durableOpenRecord.CallerContext,
                    handle,
                    durableOpenRecord.FileKey,
                    durableOpenRecord.FullPath,
                    durableOpenRecord.IsDirectory,
                    deleteNow,
                    cancellationToken).ConfigureAwait(false);

                if (deleted || durableOpenRecord.WroteData)
                {
                    // [MS-FSA] 2.1.5.5: the close changed the file's entry in its parent directory (see CloseOpenRecordAsync).
                    await BreakParentOfDetachedOpenAsync(durableOpenRecord, cancellationToken).ConfigureAwait(false);
                }
            }
        }

        private static OpenCifsFileTimestampUpdates GetModificationTimestampUpdates(ServerOpenRecord openRecord, bool updateLastWrite)
        {
            OpenCifsFileTimestampUpdates updates = OpenCifsFileTimestampUpdates.None;

            if (updateLastWrite && !openRecord.SuppressModificationTimeUpdates)
            {
                updates |= OpenCifsFileTimestampUpdates.LastWrite;
            }

            if (!openRecord.SuppressChangeTimeUpdates)
            {
                updates |= OpenCifsFileTimestampUpdates.Change;
            }

            return updates;
        }

        private static FileNotifyChangeFilter ToChangeNotifyFilter(OpenCifsFileTimestampUpdates updates)
        {
            FileNotifyChangeFilter filter = FileNotifyChangeFilter.None;

            if ((updates & OpenCifsFileTimestampUpdates.LastAccess) != 0)
            {
                filter |= FileNotifyChangeFilter.LastAccess;
            }

            if ((updates & OpenCifsFileTimestampUpdates.LastWrite) != 0)
            {
                filter |= FileNotifyChangeFilter.LastWrite;
            }

            return filter;
        }
    }
}
