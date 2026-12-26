namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    public sealed partial class OpenCifsServerHost
    {
        private const int RenameInformationFixedLength = 20;
        private const int FileBasicInformationMinimumLength = 36;
        private const int FileCompressionInformationLength = 16;
        private const int FileStreamInformationFixedLength = 24;
        private const string DefaultDataStreamName = "::$DATA";
        private const byte FileFsControlInformationClass = 0x06;
        private const byte FileFsObjectIdInformationClass = 0x08;
        private const int FileFsControlInformationLength = 48;
        private const int FileFsObjectIdInformationLength = 64;
        private const uint ModeWriteThrough = 0x00000002U;
        private const uint ModeSequentialOnly = 0x00000004U;
        private const uint ModeSynchronousIoAlert = 0x00000010U;
        private const uint ModeSynchronousIoNonAlert = 0x00000020U;
        private const int FileBasicInformationEncodedLength = 40;
        private const FileInformationClass FileValidDataLengthInformationClass = (FileInformationClass)0x27;
        private const FileInformationClass FileFullEaInformationClass = (FileInformationClass)0x0F;
        private const FileInformationClass FileShortNameInformationClass = (FileInformationClass)0x28;
        private const FileInformationClass FileLinkInformationClass = (FileInformationClass)0x0B;
        private const FileInformationClass FilePipeInformationClass = (FileInformationClass)0x17;
        private const FileInformationClass FileIdInformationClass = (FileInformationClass)0x3B;
        private const int FileIdInformationLength = 24;
        private const int FileFullEaEntryFixedLength = 8;
        private const byte FileNeedEa = 0x80;

        // [MS-SMB2] 2.2.37.1: the fixed part of SMB2_QUERY_QUOTA_INFO.
        private const int SmbQueryQuotaInfoLength = 16;

        /// <summary>
        /// Handle an SMB2 query-info request ([MS-SMB2] 3.3.5.20).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Query-info request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Query-info result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2QueryInfoResponse>> HandleQueryInfoAsync(ulong sessionId, uint treeId, Smb2QueryInfoRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleQueryInfoCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleQueryInfoCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2QueryInfoResponse>> HandleQueryInfoCoreAsync(ulong sessionId, uint treeId, Smb2QueryInfoRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2QueryInfoResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2QueryInfoResponse());
            }

            if (CurrentRequest.AllowAsync && request.OutputBufferLength > ImplementedMaxTransactSize)
            {
                // [MS-SMB2] 3.3.5.20: an OutputBufferLength above Connection.MaxTransactSize.
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2QueryInfoResponse());
            }

            if (openRecord.IsNamedPipeEndpoint || openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
            }

            if (request.InfoType == Smb2InfoType.Quota && request.InputBuffer.Length < SmbQueryQuotaInfoLength)
            {
                // [MS-SMB2] 3.3.5.20: a quota request whose input is not an SMB2_QUERY_QUOTA_INFO (2.2.37.1).
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2QueryInfoResponse());
            }

            if (request.InfoType == Smb2InfoType.Security)
            {
                return await HandleQuerySecurityAsync(openRecord, request, cancellationToken).ConfigureAwait(false);
            }

            NtStatus infoTypeStatus = OpenCifsServerRequestChecks.CheckInfoType(request.InfoType);

            if (infoTypeStatus != NtStatus.Success)
            {
                return CreateOperationResult(infoTypeStatus, new Smb2QueryInfoResponse());
            }

            byte informationClass = (byte)request.FileInfoClass;

            if (request.InfoType == Smb2InfoType.File ? !OpenCifsServerRequestChecks.IsQueryableFileInformationClass(informationClass) : !OpenCifsServerRequestChecks.IsQueryableFileSystemInformationClass(informationClass))
            {
                // [MS-SMB2] 3.3.5.20.1: a class [MS-FSCC] 2.4 documents for query that 2.2.37 does not list SHOULD be
                // STATUS_NOT_SUPPORTED; any other class that cannot be queried is STATUS_INVALID_INFO_CLASS ([MS-SMB2]
                // 3.3.5.20.1, 3.3.5.20.2; [MS-FSCC] 2.4 for a class whose usage is not Query).
                bool documentedNotListed = request.InfoType == Smb2InfoType.File && OpenCifsServerRequestChecks.IsDocumentedUnlistedQueryFileInformationClass(informationClass);
                return CreateOperationResult(documentedNotListed ? NtStatus.NotSupported : NtStatus.InvalidInfoClass, new Smb2QueryInfoResponse());
            }

            // [MS-SMB2] 3.3.5.20: the input buffer of FileFullEaInformation is its EA list, and its Flags are the
            // SL_RESTART_SCAN, SL_RETURN_SINGLE_ENTRY and SL_INDEX_SPECIFIED bits.
            if (request.FileInfoClass != FileFullEaInformationClass && (request.InputBuffer.Length != 0 || request.AdditionalInformation != 0 || request.Flags != 0))
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2QueryInfoResponse());
            }

            byte[] outputBuffer;

            try
            {
                switch (request.InfoType)
                {
                    case Smb2InfoType.File:
                        if (request.FileInfoClass == FileInformationClass.NormalizedNameInformation && (_NegotiatedDialect == SmbDialect.Smb2002 || _NegotiatedDialect == SmbDialect.Smb21 || _NegotiatedDialect == SmbDialect.Smb302))
                        {
                            // [MS-SMB2] 3.3.5.20.1: FileNormalizedNameInformation fails on 2.0.2, 2.1 and 3.0.2 connections.
                            return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
                        }

                        if (request.FileInfoClass == FileIdInformationClass && (_NegotiatedDialect == SmbDialect.Smb2002 || _NegotiatedDialect == SmbDialect.Smb21))
                        {
                            // [MS-SMB2] 3.3.5.20.1: "If the server does not implement the SMB 3.x dialect family and the
                            // request is for the FileIdInformation information class, the server MUST fail the request
                            // with STATUS_NOT_SUPPORTED." The connection's dialect is below 3.0.
                            return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
                        }

                        NtStatus fileStatus = CheckFileQueryAccess(openRecord, request.FileInfoClass);

                        if (fileStatus != NtStatus.Success)
                        {
                            return CreateOperationResult(fileStatus, new Smb2QueryInfoResponse());
                        }

                        byte[]? fileBuffer = await BuildFileQueryBufferAsync(openRecord, request.FileInfoClass, cancellationToken).ConfigureAwait(false);

                        if (fileBuffer == null)
                        {
                            return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
                        }

                        outputBuffer = fileBuffer;
                        break;
                    case Smb2InfoType.FileSystem:
                        byte fileSystemClass = (byte)request.FileInfoClass;

                        if (fileSystemClass == FileFsControlInformationClass || fileSystemClass == FileFsObjectIdInformationClass)
                        {
                            // [MS-FSA] 2.1.5.13.6, 2.1.5.13.8: quotas and object IDs are optional; without them a buffer
                            // below the structure size is STATUS_INFO_LENGTH_MISMATCH and any other is
                            // STATUS_INVALID_PARAMETER.
                            int structureLength = fileSystemClass == FileFsControlInformationClass ? FileFsControlInformationLength : FileFsObjectIdInformationLength;
                            return CreateOperationResult(request.OutputBufferLength < structureLength ? NtStatus.InfoLengthMismatch : NtStatus.InvalidParameter, new Smb2QueryInfoResponse());
                        }

                        byte[]? fileSystemBuffer = await BuildFileSystemQueryBufferAsync(openRecord, (FileSystemInformationClass)(byte)request.FileInfoClass, cancellationToken).ConfigureAwait(false);

                        if (fileSystemBuffer == null)
                        {
                            return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
                        }

                        outputBuffer = fileSystemBuffer;
                        break;
                    default:
                        return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryInfoResponse());
                }
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                return CreateOperationResult(MapStorageException(exception), new Smb2QueryInfoResponse());
            }

            NtStatus queryStatus = NtStatus.Success;

            if (request.OutputBufferLength < outputBuffer.Length)
            {
                if (request.OutputBufferLength < OpenCifsServerRequestChecks.GetQueryFixedLength(request.InfoType, informationClass, outputBuffer.Length))
                {
                    return CreateOperationResult(NtStatus.InfoLengthMismatch, new Smb2QueryInfoResponse());
                }

                outputBuffer = outputBuffer.AsSpan(0, (int)request.OutputBufferLength).ToArray();
                queryStatus = NtStatus.BufferOverflow;
            }

            Smb2QueryInfoResponse response = new Smb2QueryInfoResponse
            {
                OutputBuffer = outputBuffer
            };
            Smb2QueryInfoResponseValidator.Validate(response);
            return CreateOperationResult(queryStatus, response);
        }

        /// <summary>
        /// Handle an SMB2 set-info request ([MS-SMB2] 3.3.5.21).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Set-info request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Set-info result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2SetInfoResponse>> HandleSetInfoAsync(ulong sessionId, uint treeId, Smb2SetInfoRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleSetInfoCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleSetInfoCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2SetInfoResponse>> HandleSetInfoCoreAsync(ulong sessionId, uint treeId, Smb2SetInfoRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2SetInfoResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2SetInfoResponse());
            }

            if (CurrentRequest.AllowAsync && request.Buffer.Length == 0)
            {
                // [MS-SMB2] 3.3.5.21: BufferLength zero.
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2SetInfoResponse());
            }

            if (openRecord.IsNamedPipeEndpoint || openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2SetInfoResponse());
            }

            if (Options.RequestCallbacks?.SetInfoCallback != null)
            {
                NtStatus? callbackStatus = Options.RequestCallbacks.SetInfoCallback(new OpenCifsServerSetInfoContext
                {
                    SessionId = sessionId,
                    TreeId = treeId,
                    ShareName = openRecord.ShareName,
                    Path = openRecord.RelativePath,
                    Request = request
                });

                if (callbackStatus.HasValue && callbackStatus.Value != NtStatus.Success)
                {
                    return CreateOperationResult(callbackStatus.Value, new Smb2SetInfoResponse());
                }
            }

            NtStatus status;

            try
            {
                status = await ApplySetInfoAsync(openRecord, request, cancellationToken).ConfigureAwait(false);
            }
            catch (ProtocolEncodingException)
            {
                status = NtStatus.InvalidParameter;
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                status = MapStorageException(exception);
            }

            if (status != NtStatus.Success)
            {
                return CreateOperationResult(status, new Smb2SetInfoResponse());
            }

            Smb2SetInfoResponse response = new Smb2SetInfoResponse();
            Smb2SetInfoResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        private async Task<NtStatus> ApplySetInfoAsync(ServerOpenRecord openRecord, Smb2SetInfoRequest request, CancellationToken cancellationToken)
        {
            if (request.InfoType == Smb2InfoType.Security)
            {
                return await ApplySetSecurityAsync(openRecord, request, cancellationToken).ConfigureAwait(false);
            }

            NtStatus infoTypeStatus = OpenCifsServerRequestChecks.CheckInfoType(request.InfoType);

            if (infoTypeStatus != NtStatus.Success)
            {
                return infoTypeStatus;
            }

            if (request.InfoType == Smb2InfoType.FileSystem)
            {
                return GetFileSystemSetInfoStatus(openRecord, (byte)request.FileInfoClass);
            }

            if (request.InfoType != Smb2InfoType.File)
            {
                return NtStatus.NotSupported;
            }

            // [MS-FSA] 2.1.5.15: an input buffer smaller than the class is STATUS_INFO_LENGTH_MISMATCH; a larger one is
            // accepted and the extra bytes are ignored.
            int requiredLength = GetSetInfoFixedLength(request.FileInfoClass);

            if (requiredLength > 0 && request.Buffer.Length < requiredLength)
            {
                return NtStatus.InfoLengthMismatch;
            }

            switch (request.FileInfoClass)
            {
                case FileInformationClass.BasicInformation:
                    if (!CanWriteAttributes(openRecord.GrantedAccess))
                    {
                        return NtStatus.AccessDenied;
                    }

                    // A snapshot is a read-only volume, which "MUST NOT be modified" ([MS-FSA] 2.1.1.1): every change of a
                    // version that passes its access check fails with STATUS_MEDIA_WRITE_PROTECTED.
                    if (openRecord.SnapshotTimestampUtc.HasValue)
                    {
                        return NtStatus.MediaWriteProtected;
                    }

                    // The four reserved bytes that end FILE_BASIC_INFORMATION ([MS-FSCC] 2.4.7) may be left out.
                    byte[] basicBuffer = new byte[FileBasicInformationEncodedLength];
                    request.Buffer.AsSpan(0, Math.Min(request.Buffer.Length, FileBasicInformationEncodedLength)).CopyTo(basicBuffer);
                    return await ApplyFileBasicInformationAsync(openRecord, FileBasicInformation.ReadFrom(basicBuffer), cancellationToken).ConfigureAwait(false);
                case FileInformationClass.AllocationInformation:
                    if (!CanWriteData(openRecord.GrantedAccess))
                    {
                        return NtStatus.AccessDenied;
                    }

                    if (openRecord.SnapshotTimestampUtc.HasValue)
                    {
                        return NtStatus.MediaWriteProtected;
                    }

                    if (openRecord.IsDirectory)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    FileAllocationInformation allocationInformation = FileAllocationInformation.ReadFrom(request.Buffer.AsMemory(0, 8));

                    if (allocationInformation.AllocationSize > Int64.MaxValue)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    // [MS-FSA] 2.1.5.15.1: setting the allocation breaks other opens' read and write caching, and the
                    // parent directory's oplock (2.1.4.12 with PARENT_OBJECT).
                    await BreakForOperationAsync(openRecord, Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);
                    await BreakParentDirectoryLeasesAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    await openRecord.FileSystem!.SetAllocationSizeAsync(openRecord.CallerContext!, openRecord.Handle!, (long)allocationInformation.AllocationSize, cancellationToken).ConfigureAwait(false);
                    await NoteChangeTimeAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    PublishModifiedNotification(openRecord.FullPath, FileNotifyChangeFilter.Size);
                    return NtStatus.Success;
                case FileInformationClass.EndOfFileInformation:
                    if (!CanWriteData(openRecord.GrantedAccess))
                    {
                        return NtStatus.AccessDenied;
                    }

                    if (openRecord.SnapshotTimestampUtc.HasValue)
                    {
                        return NtStatus.MediaWriteProtected;
                    }

                    if (openRecord.IsDirectory)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    FileEndOfFileInformation endOfFileInformation = FileEndOfFileInformation.ReadFrom(request.Buffer.AsMemory(0, 8));

                    if (endOfFileInformation.EndOfFile > Int64.MaxValue)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    // [MS-FSA] 2.1.5.15.5: setting the end of file breaks other opens' read and write caching, and the
                    // parent directory's oplock (2.1.4.12 with PARENT_OBJECT).
                    await BreakForOperationAsync(openRecord, Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);
                    await BreakParentDirectoryLeasesAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    OpenCifsFileTimestampUpdates updates = GetModificationTimestampUpdates(openRecord, updateLastWrite: true);
                    await openRecord.FileSystem!.SetEndOfFileAsync(openRecord.CallerContext!, openRecord.Handle!, (long)endOfFileInformation.EndOfFile, updates, cancellationToken).ConfigureAwait(false);
                    PublishModifiedNotification(openRecord.FullPath, FileNotifyChangeFilter.Size | ToChangeNotifyFilter(updates));
                    return NtStatus.Success;
                case FileInformationClass.DispositionInformation:
                    if (!CanDelete(openRecord.GrantedAccess))
                    {
                        return NtStatus.AccessDenied;
                    }

                    if (openRecord.SnapshotTimestampUtc.HasValue)
                    {
                        return NtStatus.MediaWriteProtected;
                    }

                    // [MS-FSCC] 2.4.11: DeletePending is a BOOLEAN, so any non-zero value requests the delete.
                    return await ApplyDeletePendingStateAsync(openRecord, request.Buffer[0] != 0, cancellationToken).ConfigureAwait(false);
                case FileInformationClass.PositionInformation:
                    // [MS-FSA] 2.1.5.15.9: the offset must not be negative.
                    long position = BitConverter.ToInt64(request.Buffer, 0);

                    if (position < 0)
                    {
                        return NtStatus.InvalidParameter;
                    }

                    openRecord.CurrentByteOffset = position;
                    return NtStatus.Success;
                case FileInformationClass.ModeInformation:
                    // [MS-FSA] 2.1.5.15.10: only FILE_WRITE_THROUGH and FILE_SEQUENTIAL_ONLY can change; the synchronous
                    // I/O flags must match the open.
                    uint mode = BitConverter.ToUInt32(request.Buffer, 0);

                    if ((mode & ~(ModeWriteThrough | ModeSequentialOnly | ModeSynchronousIoAlert | ModeSynchronousIoNonAlert)) != 0 ||
                        (mode & (ModeSynchronousIoAlert | ModeSynchronousIoNonAlert)) != (openRecord.Mode & (ModeSynchronousIoAlert | ModeSynchronousIoNonAlert)))
                    {
                        return NtStatus.InvalidParameter;
                    }

                    openRecord.Mode = (openRecord.Mode & ~(ModeWriteThrough | ModeSequentialOnly)) | (mode & (ModeWriteThrough | ModeSequentialOnly));
                    return NtStatus.Success;
                case FileInformationClass.RenameInformation:
                    if (request.Buffer.Length < RenameInformationFixedLength)
                    {
                        return NtStatus.InfoLengthMismatch;
                    }

                    if (!CanDelete(openRecord.GrantedAccess))
                    {
                        return NtStatus.AccessDenied;
                    }

                    // [MS-FSA] 2.1.5.15.12: the new name is added to the destination directory, which needs
                    // FILE_ADD_FILE (FILE_ADD_SUBDIRECTORY for a directory) under the share's file security.
                    if ((openRecord.TreeMaximalAccess & (openRecord.IsDirectory ? OpenCifsShareAccessMask.FileAppendData : OpenCifsShareAccessMask.FileWriteData)) == 0)
                    {
                        return NtStatus.AccessDenied;
                    }

                    if (openRecord.SnapshotTimestampUtc.HasValue)
                    {
                        return NtStatus.MediaWriteProtected;
                    }

                    return await ApplyRenameInformationAsync(openRecord, FileRenameInformationType2.ReadFrom(request.Buffer), cancellationToken).ConfigureAwait(false);
                case FileValidDataLengthInformationClass:
                    // [MS-SMB2] 3.3.5.21.1: the access check comes before the store is asked; the store keeps no valid
                    // data length.
                    return CanWriteData(openRecord.GrantedAccess) ? NtStatus.NotSupported : NtStatus.AccessDenied;
                case FileFullEaInformationClass:
                    // [MS-SMB2] 3.3.5.21.1: FileFullEaInformation needs FILE_WRITE_EA, and on a store that supports
                    // security an EA buffer that is not in a valid format is STATUS_EA_LIST_INCONSISTENT; then the store,
                    // which keeps no extended attributes, does not support the class: STATUS_NOT_SUPPORTED.
                    if ((openRecord.GrantedAccess & OpenCifsShareAccessMask.FileWriteEa) == 0)
                    {
                        return NtStatus.AccessDenied;
                    }

                    if (openRecord.FileSystem is IOpenCifsFileSystemSecurity && !IsValidFullEaList(request.Buffer))
                    {
                        return NtStatus.EaListInconsistent;
                    }

                    return NtStatus.NotSupported;
                case FileShortNameInformationClass:
                    // [MS-SMB2] 3.3.5.21.1: FileShortNameInformation needs DELETE; the store has no short names, so it
                    // does not support the class.
                    return CanDelete(openRecord.GrantedAccess) ? NtStatus.NotSupported : NtStatus.AccessDenied;
                case FileLinkInformationClass:
                    // [MS-SMB2] 3.3.5.21.1: "If the store does not support the information class requested, the server
                    // MUST fail the request with STATUS_NOT_SUPPORTED." The store has no hard links, so the [MS-FSA]
                    // 2.1.5.15.6 checks of the destination directory are never reached.
                    return NtStatus.NotSupported;
                case FilePipeInformationClass:
                    // [MS-SMB2] 3.3.5.21.1: FilePipeInformation needs FILE_WRITE_ATTRIBUTES; a file open has no pipe
                    // state, so the store does not support the class.
                    return CanWriteAttributes(openRecord.GrantedAccess) ? NtStatus.NotSupported : NtStatus.AccessDenied;
                default:
                    // [MS-SMB2] 3.3.5.21.1: classes [MS-FSCC] 2.4 documents as settable are STATUS_NOT_SUPPORTED when the
                    // store does not implement them; every other class is STATUS_INVALID_INFO_CLASS.
                    return IsSettableFileInformationClass(request.FileInfoClass) ? NtStatus.NotSupported : NtStatus.InvalidInfoClass;
            }
        }

        /// <summary>
        /// SET_INFO SMB2_0_INFO_FILESYSTEM ([MS-SMB2] 3.3.5.21.2): FileFsControlInformation and
        /// FileFsObjectIdInformation need FILE_WRITE_DATA and are optional in the store ([MS-FSA] 2.1.5.16.6,
        /// 2.1.5.16.8: STATUS_INVALID_PARAMETER); the LOCAL classes are STATUS_NOT_SUPPORTED; every other class is
        /// STATUS_INVALID_INFO_CLASS.
        /// </summary>
        private static NtStatus GetFileSystemSetInfoStatus(ServerOpenRecord openRecord, byte informationClass)
        {
            switch (informationClass)
            {
                case FileFsControlInformationClass:
                case FileFsObjectIdInformationClass:
                    return CanWriteData(openRecord.GrantedAccess) ? NtStatus.InvalidParameter : NtStatus.AccessDenied;
                case 0x02: // FileFsLabelInformation
                case 0x09: // FileFsDriverPathInformation
                case 0x0A: // FileFsVolumeFlagsInformation
                    return NtStatus.NotSupported;
                default:
                    return NtStatus.InvalidInfoClass;
            }
        }

        /// <summary>
        /// [MS-FSCC] 2.4.15: a FILE_FULL_EA_INFORMATION list. Every entry has its 8-byte fixed part, a non-empty name
        /// followed by its NUL terminator, and its value inside the buffer; Flags is 0 or FILE_NEED_EA; NextEntryOffset
        /// is 0 for the last entry and otherwise a multiple of 4 that passes the entry.
        /// </summary>
        private static bool IsValidFullEaList(byte[] buffer)
        {
            int offset = 0;

            while (true)
            {
                if (buffer.Length - offset < FileFullEaEntryFixedLength)
                {
                    return false;
                }

                uint nextEntryOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, 4));
                byte flags = buffer[offset + 4];
                int nameLength = buffer[offset + 5];
                int valueLength = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 6, 2));
                long entryLength = FileFullEaEntryFixedLength + (long)nameLength + 1 + valueLength;

                if ((flags & ~FileNeedEa) != 0 || nameLength == 0 || offset + entryLength > buffer.Length || buffer[offset + FileFullEaEntryFixedLength + nameLength] != 0)
                {
                    return false;
                }

                if (nextEntryOffset == 0)
                {
                    return true;
                }

                if ((nextEntryOffset % 4) != 0 || nextEntryOffset < entryLength || offset + (long)nextEntryOffset >= buffer.Length)
                {
                    return false;
                }

                offset += (int)nextEntryOffset;
            }
        }

        private static int GetSetInfoFixedLength(FileInformationClass informationClass)
        {
            switch (informationClass)
            {
                case FileInformationClass.BasicInformation:
                    return FileBasicInformationMinimumLength;
                case FileInformationClass.AllocationInformation:
                case FileInformationClass.EndOfFileInformation:
                    return 8;
                case FileInformationClass.DispositionInformation:
                    return 1;
                case FileInformationClass.PositionInformation:
                    return 8;
                case FileInformationClass.ModeInformation:
                    return 4;
                default:
                    return 0;
            }
        }

        private static bool IsSettableFileInformationClass(FileInformationClass informationClass)
        {
            switch ((byte)informationClass)
            {
                case 4:
                case 10:
                case 11:
                case 13:
                case 14:
                case 15:
                case 16:
                case 19:
                case 20:
                case 23:
                case 32:
                case 39:
                case 40:
                case 64:
                case 65:
                    return true;
                default:
                    return false;
            }
        }

        private static NtStatus CheckFileQueryAccess(ServerOpenRecord openRecord, FileInformationClass informationClass)
        {
            switch (informationClass)
            {
                case FileInformationClass.BasicInformation:
                case FileInformationClass.NetworkOpenInformation:
                case FileInformationClass.AllInformation:
                case FileInformationClass.AttributeTagInformation:
                    return CanReadAttributes(openRecord.GrantedAccess) ? NtStatus.Success : NtStatus.AccessDenied;
                case FileFullEaInformationClass:
                    // [MS-SMB2] 3.3.5.20.1: FileFullEaInformation needs FILE_READ_EA.
                    return (openRecord.GrantedAccess & OpenCifsShareAccessMask.FileReadEa) != 0 ? NtStatus.Success : NtStatus.AccessDenied;
                default:
                    return NtStatus.Success;
            }
        }

        private async Task<byte[]?> BuildFileQueryBufferAsync(ServerOpenRecord openRecord, FileInformationClass informationClass, CancellationToken cancellationToken)
        {
            switch (informationClass)
            {
                case FileInformationClass.BasicInformation:
                case FileInformationClass.StandardInformation:
                case FileInformationClass.NetworkOpenInformation:
                case FileInformationClass.AllInformation:
                case FileInformationClass.AttributeTagInformation:
                case FileInformationClass.StreamInformation:
                case FileInformationClass.CompressionInformation:
                    break;
                case FileInformationClass.InternalInformation:
                    // [MS-FSCC] 2.4.26: the 64-bit file reference, stable across renames and identical for every open.
                    return new FileInternalInformation
                    {
                        IndexNumber = openRecord.FileId
                    }.ToByteArray();
                case FileInformationClass.NameInformation:
                    return new FileNameInformation
                    {
                        FileName = openRecord.State.Path
                    }.ToByteArray();
                case FileInformationClass.NormalizedNameInformation:
                    // [MS-FSA] 2.1.5.12.29: the share-relative path, empty for the share root. The seam reports no
                    // stored-case names, so each component keeps the case the file was opened with.
                    return new FileNameInformation
                    {
                        FileName = openRecord.RelativePath
                    }.ToByteArray();
                case FileInformationClass.EaInformation:
                    // [MS-FSCC] 2.4.13: the seam keeps no extended attributes.
                    return new byte[4];
                case FileInformationClass.AccessInformation:
                    // [MS-FSCC] 2.4.1.
                    return BitConverter.GetBytes(openRecord.GrantedAccess);
                case FileInformationClass.PositionInformation:
                    // [MS-FSCC] 2.4.35.
                    return BitConverter.GetBytes(openRecord.CurrentByteOffset);
                case FileInformationClass.ModeInformation:
                    // [MS-FSCC] 2.4.31.
                    return BitConverter.GetBytes(openRecord.Mode);
                case FileInformationClass.AlignmentInformation:
                    // [MS-FSCC] 2.4.3: FILE_BYTE_ALIGNMENT.
                    return new byte[4];
                case FileInformationClass.AlternateNameInformation:
                    // [MS-SMB2] 3.3.5.20.1: "If the store does not support the data requested, the server MUST fail the
                    // request with STATUS_NOT_SUPPORTED." The seam has no short names at all. [MS-FSA] 2.1.5.12.4 keeps
                    // STATUS_OBJECT_NAME_NOT_FOUND for a store that has them, on a file without one; smbclient takes
                    // that as a failure of "allinfo", and goes on after STATUS_NOT_SUPPORTED.
                    throw new OpenCifsFileSystemException(NtStatus.NotSupported, "The file system has no short names.");
                case FileIdInformationClass:
                    // [MS-FSA] 2.1.5.12.31, [MS-FSCC] 2.4.26: the volume serial number and the 128-bit file ID, here
                    // the 64-bit FileId zero-extended ([MS-FSCC] 2.1.10), as the QFid create context reports it.
                    OpenCifsFileSystemVolumeInformation volume = await openRecord.FileSystem!.GetVolumeInformationAsync(openRecord.CallerContext!, cancellationToken).ConfigureAwait(false);
                    byte[] fileIdInformation = new byte[FileIdInformationLength];
                    BinaryPrimitives.WriteUInt64LittleEndian(fileIdInformation.AsSpan(0, 8), volume.VolumeSerialNumber);
                    BinaryPrimitives.WriteUInt64LittleEndian(fileIdInformation.AsSpan(8, 8), openRecord.FileId);
                    return fileIdInformation;
                default:
                    return null;
            }

            FileMetadata metadata = ToFileMetadata(await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false), openRecord.FileSystem);
            bool deletePendingNow = await IsSharedDeletePendingAsync(openRecord, cancellationToken).ConfigureAwait(false);
            FileBasicInformation basicInformation = new FileBasicInformation
            {
                CreationTime = metadata.CreationTime,
                LastAccessTime = metadata.LastAccessTime,
                LastWriteTime = metadata.LastWriteTime,
                ChangeTime = metadata.ChangeTime,
                FileAttributes = metadata.FileAttributes
            };
            FileStandardInformation standardInformation = new FileStandardInformation
            {
                AllocationSize = metadata.AllocationSize,
                EndOfFile = metadata.EndOfFile,
                NumberOfLinks = deletePendingNow && metadata.NumberOfLinks != 0 ? metadata.NumberOfLinks - 1 : metadata.NumberOfLinks,
                DeletePending = deletePendingNow,
                Directory = openRecord.IsDirectory
            };

            switch (informationClass)
            {
                case FileInformationClass.BasicInformation:
                    return basicInformation.ToByteArray();
                case FileInformationClass.StandardInformation:
                    return standardInformation.ToByteArray();
                case FileInformationClass.StreamInformation:
                    return BuildStreamInformation(openRecord.IsDirectory, metadata);
                case FileInformationClass.CompressionInformation:
                    // [MS-FSCC] 2.4.9: COMPRESSION_FORMAT_NONE; the compressed size is the file size.
                    byte[] compression = new byte[FileCompressionInformationLength];
                    BinaryPrimitives.WriteUInt64LittleEndian(compression, metadata.EndOfFile);
                    return compression;
                case FileInformationClass.NetworkOpenInformation:
                    return new FileNetworkOpenInformation
                    {
                        CreationTime = metadata.CreationTime,
                        LastAccessTime = metadata.LastAccessTime,
                        LastWriteTime = metadata.LastWriteTime,
                        ChangeTime = metadata.ChangeTime,
                        AllocationSize = metadata.AllocationSize,
                        EndOfFile = metadata.EndOfFile,
                        FileAttributes = metadata.FileAttributes
                    }.ToByteArray();
                case FileInformationClass.AttributeTagInformation:
                    return new FileAttributeTagInformation
                    {
                        FileAttributes = metadata.FileAttributes,
                        ReparseTag = (metadata.FileAttributes & ProtocolFileAttributes.ReparsePoint) != 0 ? metadata.ReparseTag : 0U
                    }.ToByteArray();
                default:
                    return new FileAllInformation
                    {
                        BasicInformation = basicInformation,
                        StandardInformation = standardInformation,
                        InternalIndexNumber = openRecord.FileId,
                        EaSize = 0,
                        AccessFlags = openRecord.GrantedAccess,
                        CurrentByteOffset = (ulong)openRecord.CurrentByteOffset,
                        Mode = openRecord.Mode,
                        AlignmentRequirement = 0,
                        NameInformation = new FileNameInformation
                        {
                            FileName = openRecord.State.Path
                        }
                    }.ToByteArray();
            }
        }

        private async Task<byte[]?> BuildFileSystemQueryBufferAsync(ServerOpenRecord openRecord, FileSystemInformationClass informationClass, CancellationToken cancellationToken)
        {
            IOpenCifsFileSystem fileSystem = openRecord.FileSystem!;
            OpenCifsFileSystemCapabilities capabilities = fileSystem.Capabilities;

            switch (informationClass)
            {
                case FileSystemInformationClass.DeviceInformation:
                    return new FileFsDeviceInformation
                    {
                        DeviceType = FileSystemDeviceType.Disk,
                        Characteristics = FileSystemDeviceCharacteristics.RemoteDevice | FileSystemDeviceCharacteristics.DeviceIsMounted
                    }.ToByteArray();
                case FileSystemInformationClass.AttributeInformation:
                    // [MS-FSCC] 2.5.1: the flags state exactly what the file system declared.
                    FileSystemAttributesFlags attributes = FileSystemAttributesFlags.None;

                    if (capabilities.IsCaseSensitive)
                    {
                        attributes |= FileSystemAttributesFlags.CaseSensitiveSearch;
                    }

                    if (capabilities.PreservesCase)
                    {
                        attributes |= FileSystemAttributesFlags.CasePreservedNames;
                    }

                    if (capabilities.SupportsUnicodeNames)
                    {
                        attributes |= FileSystemAttributesFlags.UnicodeOnDisk;
                    }

                    // [MS-FSCC] 2.5.1 FILE_PERSISTENT_ACLS: "preserves and enforces access control lists". Set only
                    // when the store keeps descriptors (IOpenCifsFileSystemSecurity) and itself evaluates their DACLs;
                    // the server does not, so a store that only preserves descriptors leaves the flag clear.
                    if (fileSystem is IOpenCifsFileSystemSecurity security && security.EnforcesAccessControlLists)
                    {
                        attributes |= FileSystemAttributesFlags.PersistentAcls;
                    }

                    if (capabilities.SupportsNamedStreams)
                    {
                        attributes |= FileSystemAttributesFlags.NamedStreams;
                    }

                    if (capabilities.SupportsOpenByFileId)
                    {
                        attributes |= FileSystemAttributesFlags.SupportsOpenByFileId;
                    }

                    // [MS-FSCC] 2.5.1 FILE_READ_ONLY_VOLUME: the tree connect grants no write right
                    // (OpenCifsShareAccessMask.WriteRights), so the share is read-only for this session.
                    if (OpenCifsShareAccessMask.IsReadOnly(openRecord.TreeMaximalAccess))
                    {
                        attributes |= FileSystemAttributesFlags.ReadOnlyVolume;
                    }

                    return new FileFsAttributeInformation
                    {
                        FileSystemAttributes = attributes,
                        MaximumComponentNameLength = capabilities.MaximumComponentNameLength,
                        FileSystemName = capabilities.FileSystemName
                    }.ToByteArray();
                case FileSystemInformationClass.VolumeInformation:
                case FileSystemInformationClass.SizeInformation:
                case FileSystemInformationClass.FullSizeInformation:
                case FileSystemInformationClass.SectorSizeInformation:
                    break;
                default:
                    return null;
            }

            OpenCifsFileSystemVolumeInformation volume = await fileSystem.GetVolumeInformationAsync(openRecord.CallerContext!, cancellationToken).ConfigureAwait(false);

            switch (informationClass)
            {
                case FileSystemInformationClass.VolumeInformation:
                    return new FileFsVolumeInformation
                    {
                        VolumeCreationTime = OpenCifsServerDirectoryEntryEncoder.ToFileTime(volume.VolumeCreationTimeUtc),
                        VolumeSerialNumber = volume.VolumeSerialNumber,
                        SupportsObjects = false,
                        VolumeLabel = string.IsNullOrWhiteSpace(volume.VolumeLabel) ? openRecord.ShareName : volume.VolumeLabel
                    }.ToByteArray();
                case FileSystemInformationClass.SizeInformation:
                    return new FileFsSizeInformation
                    {
                        TotalAllocationUnits = volume.TotalAllocationUnits,
                        AvailableAllocationUnits = volume.CallerAvailableAllocationUnits,
                        SectorsPerAllocationUnit = volume.SectorsPerAllocationUnit,
                        BytesPerSector = volume.BytesPerSector
                    }.ToByteArray();
                case FileSystemInformationClass.FullSizeInformation:
                    return new FileFsFullSizeInformation
                    {
                        TotalAllocationUnits = volume.TotalAllocationUnits,
                        CallerAvailableAllocationUnits = volume.CallerAvailableAllocationUnits,
                        ActualAvailableAllocationUnits = volume.ActualAvailableAllocationUnits,
                        SectorsPerAllocationUnit = volume.SectorsPerAllocationUnit,
                        BytesPerSector = volume.BytesPerSector
                    }.ToByteArray();
                default:
                    return new FileFsSectorSizeInformation
                    {
                        LogicalBytesPerSector = volume.BytesPerSector,
                        PhysicalBytesPerSectorForAtomicity = volume.BytesPerSector,
                        PhysicalBytesPerSectorForPerformance = volume.BytesPerSector,
                        FileSystemEffectivePhysicalBytesPerSectorForAtomicity = volume.BytesPerSector,
                        Flags = FileSystemSectorSizeFlags.AlignedDevice | FileSystemSectorSizeFlags.PartitionAlignedOnDevice,
                        ByteOffsetForSectorAlignment = 0,
                        ByteOffsetForPartitionAlignment = 0
                    }.ToByteArray();
            }
        }

        private async Task<NtStatus> ApplyFileBasicInformationAsync(ServerOpenRecord openRecord, FileBasicInformation information, CancellationToken cancellationToken)
        {
            // [MS-FSA] 2.1.5.14.2 and [MS-FSCC] 2.4.7: 0 leaves a time unchanged, -1 suspends the automatic update of
            // that time for this open, -2 resumes it, and any other value is set explicitly.
            OpenCifsFileBasicInformationChange change = new OpenCifsFileBasicInformationChange();
            bool suppressAccess = openRecord.SuppressAccessTimeUpdates;
            bool suppressWrite = openRecord.SuppressModificationTimeUpdates;
            bool suppressChange = openRecord.SuppressChangeTimeUpdates;
            DateTime value;

            if (information.ChangeTime != 0)
            {
                if (IsEnableStickyFileTimeDirective(information.ChangeTime))
                {
                    suppressChange = false;
                }
                else
                {
                    suppressChange = true;

                    if (ShouldApplyExplicitFileTime(information.ChangeTime))
                    {
                        if (!TryConvertFileTimeToUtcDateTime(information.ChangeTime, out value))
                        {
                            return NtStatus.InvalidParameter;
                        }

                        change.ChangeTimeUtc = value;
                    }
                }
            }

            if (ShouldApplyExplicitFileTime(information.CreationTime))
            {
                if (!TryConvertFileTimeToUtcDateTime(information.CreationTime, out value))
                {
                    return NtStatus.InvalidParameter;
                }

                change.CreationTimeUtc = value;
            }

            if (information.LastAccessTime != 0)
            {
                if (IsEnableStickyFileTimeDirective(information.LastAccessTime))
                {
                    suppressAccess = false;
                }
                else
                {
                    suppressAccess = true;

                    if (ShouldApplyExplicitFileTime(information.LastAccessTime))
                    {
                        if (!TryConvertFileTimeToUtcDateTime(information.LastAccessTime, out value))
                        {
                            return NtStatus.InvalidParameter;
                        }

                        change.LastAccessTimeUtc = value;
                    }
                }
            }

            if (information.LastWriteTime != 0)
            {
                if (IsEnableStickyFileTimeDirective(information.LastWriteTime))
                {
                    suppressWrite = false;
                }
                else
                {
                    suppressWrite = true;

                    if (ShouldApplyExplicitFileTime(information.LastWriteTime))
                    {
                        if (!TryConvertFileTimeToUtcDateTime(information.LastWriteTime, out value))
                        {
                            return NtStatus.InvalidParameter;
                        }

                        change.LastWriteTimeUtc = value;
                    }
                }
            }

            if (information.FileAttributes != ProtocolFileAttributes.None)
            {
                // [MS-FSA] 2.1.5.14.2: FILE_ATTRIBUTE_DIRECTORY on a file and FILE_ATTRIBUTE_TEMPORARY on a directory
                // are invalid; only directly settable attributes are applied.
                if ((!openRecord.IsDirectory && (information.FileAttributes & ProtocolFileAttributes.Directory) != 0) ||
                    (openRecord.IsDirectory && (information.FileAttributes & ProtocolFileAttributes.Temporary) != 0))
                {
                    return NtStatus.InvalidParameter;
                }

                change.FileAttributes = information.FileAttributes & SettableFileAttributes;
            }

            bool mutatedCreation = change.CreationTimeUtc.HasValue;
            bool mutatedAccess = change.LastAccessTimeUtc.HasValue;
            bool mutatedWrite = change.LastWriteTimeUtc.HasValue;
            bool mutatedAttributes = change.FileAttributes.HasValue;

            if (!change.ChangeTimeUtc.HasValue &&
                !suppressChange &&
                (mutatedCreation || mutatedAccess || mutatedWrite || mutatedAttributes))
            {
                change.ChangeTimeUtc = DateTime.UtcNow;
            }

            // [MS-FSA] 2.1.5.15.2: BreakParentOplock is set when the attributes change or a time is set to an explicit
            // value; the attributes before the change are needed only when directory leasing can be in use.
            bool timeSetExplicitly = mutatedCreation || mutatedAccess || mutatedWrite || ShouldApplyExplicitFileTime(information.ChangeTime);
            ProtocolFileAttributes? originalAttributes = null;

            if (Options.EnableDirectoryLeasing && !timeSetExplicitly && mutatedAttributes)
            {
                OpenCifsFileInformation before = await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
                originalAttributes = before.FileAttributes;
            }

            if (!change.IsEmpty)
            {
                await openRecord.FileSystem!.SetBasicInformationAsync(openRecord.CallerContext!, openRecord.Handle!, change, cancellationToken).ConfigureAwait(false);
            }

            if (BasicInformationBreaksParent(information, timeSetExplicitly, originalAttributes, SettableFileAttributes))
            {
                await BreakParentDirectoryLeasesAsync(openRecord, cancellationToken).ConfigureAwait(false);
            }

            openRecord.SuppressAccessTimeUpdates = suppressAccess;
            openRecord.SuppressModificationTimeUpdates = suppressWrite;
            openRecord.SuppressChangeTimeUpdates = suppressChange;
            FileNotifyChangeFilter filter = FileNotifyChangeFilter.None;

            if (mutatedCreation)
            {
                filter |= FileNotifyChangeFilter.Creation;
            }

            if (mutatedAccess)
            {
                filter |= FileNotifyChangeFilter.LastAccess;
            }

            if (mutatedWrite)
            {
                filter |= FileNotifyChangeFilter.LastWrite;
            }

            if (mutatedAttributes)
            {
                filter |= FileNotifyChangeFilter.Attributes;
            }

            PublishModifiedNotification(openRecord.FullPath, filter);
            return NtStatus.Success;
        }

        private async Task NoteChangeTimeAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (openRecord.SuppressChangeTimeUpdates)
            {
                return;
            }

            await openRecord.FileSystem!.SetBasicInformationAsync(
                openRecord.CallerContext!,
                openRecord.Handle!,
                new OpenCifsFileBasicInformationChange
                {
                    ChangeTimeUtc = DateTime.UtcNow
                },
                cancellationToken).ConfigureAwait(false);
        }

        private async Task<NtStatus> ApplyDeletePendingStateAsync(ServerOpenRecord openRecord, bool deletePending, CancellationToken cancellationToken)
        {
            if (!deletePending)
            {
                await SetSharedDeletePendingAsync(openRecord, deletePending: false, cancellationToken).ConfigureAwait(false);
                return NtStatus.Success;
            }

            NtStatus status = await CheckCanDeleteAsync(openRecord, cancellationToken).ConfigureAwait(false);

            if (status == NtStatus.Success)
            {
                // [MS-FSA] 2.1.5.15.3: setting delete-pending breaks other opens' handle caching ([MS-FSA] 2.1.4.12).
                await BreakForOperationAsync(openRecord, Smb2LeaseState.HandleCaching, cancellationToken).ConfigureAwait(false);
                await SetSharedDeletePendingAsync(openRecord, deletePending: true, cancellationToken).ConfigureAwait(false);

                if (openRecord.IsDirectory)
                {
                    openRecord.ChangeNotifyDirectoryMarkedDeleted = true;
                    CompleteChangeNotifyForDeletePendingDirectory(openRecord.FullPath);
                }
            }

            return status;
        }

        private async Task<NtStatus> CheckCanDeleteAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            OpenCifsFileInformation information = await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);

            if ((information.FileAttributes & ProtocolFileAttributes.ReadOnly) != 0)
            {
                // [MS-FSA] 2.1.5.15.3.
                return NtStatus.CannotDelete;
            }

            if (openRecord.IsDirectory && openRecord.RelativePath.Length == 0)
            {
                return NtStatus.CannotDelete;
            }

            if (openRecord.IsDirectory && !await IsDirectoryEmptyAsync(openRecord, cancellationToken).ConfigureAwait(false))
            {
                return NtStatus.DirectoryNotEmpty;
            }

            return NtStatus.Success;
        }

        private async Task<bool> IsDirectoryEmptyAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            // A separate handle keeps the enumeration state of the client's own handle intact.
            OpenCifsFileSystemCreateResult probe = await openRecord.FileSystem!.CreateAsync(
                openRecord.CallerContext!,
                new OpenCifsFileSystemCreateRequest
                {
                    Path = openRecord.RelativePath,
                    Disposition = Smb2CreateDisposition.Open,
                    CreateOptions = Smb2CreateOptions.DirectoryFile,
                    IsDirectory = true,
                    DesiredAccess = FileReadData,
                    GrantedAccess = FileReadData,
                    ShareAccess = FileShareRead | FileShareWrite | FileShareDelete
                },
                cancellationToken).ConfigureAwait(false);

            if (probe.Status != NtStatus.Success || probe.Handle == null)
            {
                throw new OpenCifsFileSystemException(probe.Status == NtStatus.Success ? NtStatus.InternalError : probe.Status, "The directory could not be opened to check that it is empty.");
            }

            try
            {
                OpenCifsDirectoryPage page = await openRecord.FileSystem.EnumerateDirectoryAsync(
                    openRecord.CallerContext!,
                    probe.Handle,
                    new OpenCifsDirectoryEnumerationRequest
                    {
                        MaximumEntries = 1
                    },
                    cancellationToken).ConfigureAwait(false);
                return page.Entries.Count == 0;
            }
            finally
            {
                await openRecord.FileSystem.CloseAsync(openRecord.CallerContext!, probe.Handle, cancellationToken).ConfigureAwait(false);
            }
        }

        private void SetDeletePendingForFile(ServerOpenRecord openRecord, bool deletePending)
        {
            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(openRecord);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                matchingOpens[index].State.SetDeletePending(deletePending);
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                if (IsSameFile(detachedDurableOpens[index].FileSystem, detachedDurableOpens[index].FileId, detachedDurableOpens[index].SnapshotTimestampUtc, openRecord))
                {
                    detachedDurableOpens[index].IsDeletePending = deletePending;
                }
            }
        }

        private void MarkOtherOpensDeletePending(ServerOpenRecord closingOpen)
        {
            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(closingOpen);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                if (ReferenceEquals(matchingOpens[index], closingOpen))
                {
                    continue;
                }

                try
                {
                    matchingOpens[index].State.SetDeletePending(true);
                }
                catch (ObjectDisposedException)
                {
                    // That open is closing too.
                }
            }
        }

        private static byte[] BuildStreamInformation(bool isDirectory, FileMetadata metadata)
        {
            // [MS-FSA] 2.1.5.12.30, [MS-FSCC] 2.4.47: a directory without named streams has no entries; a data file
            // has its unnamed data stream, "::$DATA".
            if (isDirectory)
            {
                return Array.Empty<byte>();
            }

            byte[] name = Encoding.Unicode.GetBytes(DefaultDataStreamName);
            byte[] buffer = new byte[FileStreamInformationFixedLength + name.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4, 4), (uint)name.Length);
            BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(8, 8), metadata.EndOfFile);
            BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(16, 8), metadata.AllocationSize);
            name.CopyTo(buffer, FileStreamInformationFixedLength);
            return buffer;
        }

        private async Task<NtStatus> ApplyRenameInformationAsync(ServerOpenRecord openRecord, FileRenameInformationType2 information, CancellationToken cancellationToken)
        {
            if (openRecord.State.IsDeletePending)
            {
                return NtStatus.AccessDenied;
            }

            // [MS-SMB2] 3.3.5.21.1: a non-zero RootDirectory is invalid over SMB2; FileName is a full share-relative path.
            if (information.RootDirectory != 0)
            {
                return NtStatus.InvalidParameter;
            }

            IOpenCifsFileSystem fileSystem = openRecord.FileSystem!;

            if (information.FileName.IndexOf(':') >= 0 && !fileSystem.Capabilities.SupportsNamedStreams)
            {
                // [MS-SMB2] 3.3.5.21.1: a stream separator in the new name is STATUS_NOT_SUPPORTED.
                return NtStatus.NotSupported;
            }

            if (string.IsNullOrWhiteSpace(information.FileName))
            {
                return NtStatus.InvalidParameter;
            }

            if (!OpenCifsServerPathUtilities.TryNormalizeRelativePath(information.FileName.Trim(), fileSystem.Capabilities.MaximumComponentNameLength, out string destinationPath, out NtStatus pathStatus))
            {
                return pathStatus;
            }

            if (destinationPath.Length == 0)
            {
                return NtStatus.InvalidParameter;
            }

            OpenCifsServerCallerContext callerContext = openRecord.CallerContext!;
            OpenCifsFileInformation? destinationParent = await fileSystem.LookupAsync(callerContext, OpenCifsServerPathUtilities.GetParent(destinationPath) ?? string.Empty, cancellationToken).ConfigureAwait(false);

            if (destinationParent == null || !destinationParent.IsDirectory)
            {
                return NtStatus.ObjectPathNotFound;
            }

            // [MS-FSA] 2.1.5.15.12: a remote rename opens the destination directory for FILE_ADD_FILE|SYNCHRONIZE
            // (FILE_ADD_SUBDIRECTORY for a directory); Windows opens it sharing only read and write (<185>), so an
            // existing open of that directory holding DELETE, or not sharing write, is STATUS_SHARING_VIOLATION.
            uint destinationDirectoryAccess = openRecord.IsDirectory ? FileAppendData : FileWriteData | Synchronize;

            NtStatus destinationDirectoryStatus = await CheckSharedOpenAsync(fileSystem, destinationParent.FileId, OpenCifsServerPathUtilities.CombineLogical(openRecord.ShareName, OpenCifsServerPathUtilities.GetParent(destinationPath) ?? string.Empty), destinationDirectoryAccess, FileShareRead | FileShareWrite, cancellationToken).ConfigureAwait(false);

            if (destinationDirectoryStatus != NtStatus.Success)
            {
                return destinationDirectoryStatus;
            }

            OpenCifsFileInformation? destination = await fileSystem.LookupAsync(callerContext, destinationPath, cancellationToken).ConfigureAwait(false);
            bool sameFile = destination != null && destination.FileId == openRecord.FileId;

            if (destination != null && destination.IsDirectory && !sameFile)
            {
                return NtStatus.ObjectNameCollision;
            }

            if (openRecord.IsDirectory && HasOtherOpenRecordsWithinDirectory(openRecord))
            {
                return NtStatus.AccessDenied;
            }

            if (destination != null && !sameFile)
            {
                if (!information.ReplaceIfExists)
                {
                    return NtStatus.ObjectNameCollision;
                }

                if (await HasSharedOpensAsync(fileSystem, destination.FileId, excludedOpenId: null, cancellationToken).ConfigureAwait(false))
                {
                    // [MS-FSA] 2.1.5.15.12: the opens of the target are broken as for SET_INFORMATION with
                    // FileEndOfFileInformation (2.1.4.12: BreakToNone, BreakCacheState READ_CACHING|WRITE_CACHING), and the rename
                    // fails with STATUS_ACCESS_DENIED when there was nothing to break. Once the breaks are
                    // acknowledged, an open that is still there keeps the target from being replaced.
                    OpenCifsSharedFileState targetState = await _SharedState.GetFileStateAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, destination.FileId), cancellationToken).ConfigureAwait(false);
                    bool broken = await _SharedState.BreakHoldersAsync(targetState, (OpenCifsSharedOpen?)null, holder => Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);

                    if (!broken || await HasSharedOpensAsync(fileSystem, destination.FileId, excludedOpenId: null, cancellationToken).ConfigureAwait(false))
                    {
                        return NtStatus.AccessDenied;
                    }
                }
            }

            // [MS-FSA] 2.1.5.15.12: a rename breaks other opens' handle caching ([MS-FSA] 2.1.4.12).
            await BreakForOperationAsync(openRecord, Smb2LeaseState.HandleCaching, cancellationToken).ConfigureAwait(false);

            string sourceFullPath = openRecord.FullPath;
            string destinationFullPath = OpenCifsServerPathUtilities.CombineLogical(openRecord.ShareName, destinationPath);
            ulong? sourceParentFileId = Options.EnableDirectoryLeasing ? await GetParentFileIdAsync(openRecord, cancellationToken).ConfigureAwait(false) : openRecord.ParentFileId;

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageRename))
            {
                try
                {
                    await fileSystem.RenameAsync(callerContext, openRecord.Handle!, destinationPath, information.ReplaceIfExists, cancellationToken).ConfigureAwait(false);
                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    throw;
                }
            }

            UpdateOpenRecordsForRename(openRecord, destinationPath, destinationFullPath, destinationParent.FileId);
            await NoteChangeTimeAsync(openRecord, cancellationToken).ConfigureAwait(false);

            // [MS-FSA] 2.1.5.15.12: the rename breaks the oplock of the source directory and, when the file moves to
            // another directory (MoveToNewDir), of the destination directory, each with PARENT_OBJECT (2.1.4.12). The
            // source directory's break is sent first.
            if (sourceParentFileId.HasValue)
            {
                await BreakDirectoryLeasesAsync(fileSystem, sourceParentFileId.Value, openRecord.ParentLeaseKey, cancellationToken).ConfigureAwait(false);
            }

            if (!sourceParentFileId.HasValue || sourceParentFileId.Value != destinationParent.FileId)
            {
                await BreakDirectoryLeasesAsync(fileSystem, destinationParent.FileId, openRecord.ParentLeaseKey, cancellationToken).ConfigureAwait(false);
            }

            if (!string.Equals(sourceFullPath, destinationFullPath, StringComparison.Ordinal))
            {
                PublishRenameNotification(sourceFullPath, destinationFullPath, openRecord.IsDirectory, GetPathComparison(fileSystem));
            }

            return NtStatus.Success;
        }

        private bool HasOtherOpenRecordsWithinDirectory(ServerOpenRecord directoryOpenRecord)
        {
            StringComparison comparison = GetPathComparison(directoryOpenRecord.FileSystem);

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (ReferenceEquals(openRecord, directoryOpenRecord) || !ReferenceEquals(openRecord.FileSystem, directoryOpenRecord.FileSystem))
                        {
                            continue;
                        }

                        if (IsSameFile(openRecord.FileSystem, openRecord.FileId, openRecord.SnapshotTimestampUtc, directoryOpenRecord) ||
                            OpenCifsServerPathUtilities.IsDescendantOf(openRecord.FullPath, directoryOpenRecord.FullPath, comparison))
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

                if (ReferenceEquals(durableOpenRecord.FileSystem, directoryOpenRecord.FileSystem) &&
                    (IsSameFile(durableOpenRecord.FileSystem, durableOpenRecord.FileId, durableOpenRecord.SnapshotTimestampUtc, directoryOpenRecord) ||
                     OpenCifsServerPathUtilities.IsDescendantOf(durableOpenRecord.FullPath, directoryOpenRecord.FullPath, comparison)))
                {
                    return true;
                }
            }

            return false;
        }

        private void UpdateOpenRecordsForRename(ServerOpenRecord renamedOpenRecord, string destinationPath, string destinationFullPath, ulong destinationParentFileId)
        {
            List<ServerOpenRecord> matchingOpens = GetOpenRecordsForFile(renamedOpenRecord);

            for (int index = 0; index < matchingOpens.Count; index++)
            {
                ServerOpenRecord openRecord = matchingOpens[index];

                if (!string.Equals(openRecord.ShareName, renamedOpenRecord.ShareName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                openRecord.RelativePath = destinationPath;
                openRecord.FullPath = destinationFullPath;
                openRecord.ParentFileId = destinationParentFileId;
                openRecord.State.UpdatePath(destinationPath);

                // [MS-SMB2] 3.3.5.21.1: a rename moves the lease to the new name.
                if (openRecord.LeaseRecord != null)
                {
                    openRecord.LeaseRecord.FullPath = destinationFullPath;
                }
            }

            OpenCifsServerDurableOpenRecord[] detachedDurableOpens = _SharedState.DetachedDurableOpensSnapshot;

            for (int index = 0; index < detachedDurableOpens.Length; index++)
            {
                OpenCifsServerDurableOpenRecord durableOpenRecord = detachedDurableOpens[index];

                if (IsSameFile(durableOpenRecord.FileSystem, durableOpenRecord.FileId, durableOpenRecord.SnapshotTimestampUtc, renamedOpenRecord))
                {
                    durableOpenRecord.ShareRelativePath = destinationPath;
                    durableOpenRecord.FullPath = destinationFullPath;
                    durableOpenRecord.RelativePath = destinationPath;
                    durableOpenRecord.ParentFileId = destinationParentFileId;
                }
            }
        }

        private void PublishRenameNotification(string oldFullPath, string newFullPath, bool isDirectory, StringComparison comparison)
        {
            FileNotifyChangeFilter filter = isDirectory ? FileNotifyChangeFilter.DirName : FileNotifyChangeFilter.FileName;
            string? oldParent = OpenCifsServerPathUtilities.GetParent(oldFullPath);
            string? newParent = OpenCifsServerPathUtilities.GetParent(newFullPath);

            if (string.Equals(oldParent, newParent, comparison))
            {
                PublishChangeNotifyEvents(
                    new ChangeNotifyEvent
                    {
                        FullPath = oldFullPath,
                        Action = FileNotifyAction.RenamedOldName,
                        Filter = filter
                    },
                    new ChangeNotifyEvent
                    {
                        FullPath = newFullPath,
                        Action = FileNotifyAction.RenamedNewName,
                        Filter = filter
                    });
                return;
            }

            PublishChangeNotifyEvents(
                new ChangeNotifyEvent
                {
                    FullPath = oldFullPath,
                    Action = FileNotifyAction.Removed,
                    Filter = filter
                },
                new ChangeNotifyEvent
                {
                    FullPath = newFullPath,
                    Action = FileNotifyAction.Added,
                    Filter = filter
                });
        }

        private static bool TryGetChangeNotifyRelativePath(PendingChangeNotifySubscription subscription, string fullPath, out string? relativePath)
        {
            relativePath = null;

            if (string.IsNullOrEmpty(fullPath) || string.IsNullOrEmpty(subscription.DirectoryFullPath))
            {
                return false;
            }

            StringComparison comparison = subscription.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

            if (subscription.WatchTree)
            {
                if (!OpenCifsServerPathUtilities.IsDescendantOf(fullPath, subscription.DirectoryFullPath, comparison))
                {
                    return false;
                }

                relativePath = fullPath.Substring(subscription.DirectoryFullPath.Length).TrimStart(OpenCifsServerPathUtilities.Separator);
                return relativePath.Length != 0;
            }

            if (!string.Equals(OpenCifsServerPathUtilities.GetParent(fullPath), subscription.DirectoryFullPath, comparison))
            {
                return false;
            }

            relativePath = OpenCifsServerPathUtilities.GetLeafName(fullPath);
            return relativePath.Length != 0;
        }
    }
}
