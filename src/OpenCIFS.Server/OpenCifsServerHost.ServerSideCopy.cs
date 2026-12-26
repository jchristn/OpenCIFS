namespace OpenCIFS.Server
{
    using System;
    using System.Buffers;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        private const uint FsctlSrvRequestResumeKey = 0x00140078U;
        private const int ResumeKeyLength = 24;
        private const int ResumeKeyResponseLength = 32;
        private const int CopyChunkCopyFixedLength = 32;
        private const int CopyChunkEntryLength = 24;
        private const int CopyChunkResponseLength = 12;
        private const int IoctlResponseOutputCountOffset = 36;
        private const ulong CopyChunkWriteToEndOfFile = UInt64.MaxValue;

        /// <summary>
        /// [MS-SMB2] 3.3.5.15.5: FSCTL_SRV_REQUEST_RESUME_KEY. The key is 24 random bytes, generated once per open, so a
        /// client cannot derive another open's key from FileIds it sees (the "internally generated value" the section
        /// allows). The response is SRV_REQUEST_RESUME_KEY ([MS-SMB2] 2.2.32.3) with ContextLength 0, OutputCount 32.
        /// </summary>
        private OpenCifsServerOperationResult<Smb2IoctlResponse> HandleRequestResumeKeyIoctl(Smb2IoctlRequest request, ServerOpenRecord openRecord)
        {
            if (request.MaxOutputResponse < ResumeKeyResponseLength)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            byte[] resumeKey = openRecord.GetOrCreateResumeKey(ResumeKeyLength);
            byte[] output = new byte[ResumeKeyResponseLength];
            resumeKey.CopyTo(output, 0);
            Smb2IoctlResponse response = CreateIoctlResponse(request);
            response.OutputBuffer = output;
            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.15.6: FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE, with <paramref name="destination" />
        /// the open the IOCTL names.
        /// </summary>
        private async Task<OpenCifsServerOperationResult<Smb2IoctlResponse>> HandleServerSideCopyIoctlAsync(ServerSessionRecord sessionRecord, Smb2IoctlRequest request, ServerOpenRecord destination, CancellationToken cancellationToken)
        {
            byte[] input = request.InputBuffer;
            ServerOpenRecord? source = null;
            ServerSessionRecord? sourceSession = null;

            // The source is the open whose Open.ResumeKey is the SourceKey. An input too short to hold the
            // SRV_COPYCHUNK_COPY header names no key, and is answered below as the input that is shorter than the
            // structure.
            if (input.Length >= CopyChunkCopyFixedLength)
            {
                FindOpenByResumeKey(input.AsSpan(0, ResumeKeyLength), out source, out sourceSession);

                if (source == null)
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, CreateIoctlResponse(request));
                }
            }

            if (request.MaxOutputResponse < CopyChunkResponseLength)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            if (source == null || !IsValidCopyChunkRequest(input, source, destination))
            {
                // [MS-SMB2] 3.3.5.15.6.2: STATUS_INVALID_PARAMETER with the server's limits.
                return CreateCopyChunkResult(request, NtStatus.InvalidParameter, (uint)Options.ServerSideCopyMaximumChunkCount, (uint)Options.ServerSideCopyMaximumChunkSize, (uint)Options.ServerSideCopyMaximumDataSize);
            }

            bool copyChunkWrite = request.CtlCode == FsctlSrvCopyChunkWrite;

            // [MS-SMB2] 3.3.5.9: an Open.GrantedAccess that includes FILE_EXECUTE includes FILE_READ_DATA.
            if (!HasReadDataAccess(source) || !destination.CanWriteData || (!copyChunkWrite && !HasReadDataAccess(destination)))
            {
                return CreateOperationResult(NtStatus.AccessDenied, CreateIoctlResponse(request));
            }

            if (!ReferenceEquals(sourceSession, sessionRecord))
            {
                return CreateOperationResult(NtStatus.ObjectNameNotFound, CreateIoctlResponse(request));
            }

            if (destination.SnapshotTimestampUtc.HasValue)
            {
                // [MS-FSA] 2.1.5.4: a write to a file of a snapshot, a read-only volume. A version may be the source.
                return CreateCopyChunkResult(request, NtStatus.MediaWriteProtected, 0, 0, 0);
            }

            List<ServerOpenRecord> gated = new List<ServerOpenRecord>();

            try
            {
                // Both opens are held for the copy, in the order of their volatile FileIds, so two copies that cross
                // the same pair of opens cannot wait on each other.
                gated.Add(source);

                if (!ReferenceEquals(source, destination))
                {
                    gated.Add(destination);
                    gated.Sort((left, right) => left.State.VolatileFileId.CompareTo(right.State.VolatileFileId));
                }

                for (int index = 0; index < gated.Count; index++)
                {
                    await EnterOpenGateAsync(gated[index], cancellationToken).ConfigureAwait(false);
                }
            }
            catch
            {
                ReleaseGates(gated, gated.Count - 1);
                throw;
            }

            try
            {
                if (destination.IsClosed)
                {
                    return CreateOperationResult(NtStatus.FileClosed, CreateIoctlResponse(request));
                }

                if (source.IsClosed)
                {
                    return CreateOperationResult(NtStatus.ObjectNameNotFound, CreateIoctlResponse(request));
                }

                return await CopyChunksAsync(request, source, destination, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                ReleaseGates(gated, gated.Count);
            }
        }

        private static void ReleaseGates(List<ServerOpenRecord> gated, int count)
        {
            for (int index = 0; index < count && index < gated.Count; index++)
            {
                gated[index].Gate.Release();
            }
        }

        /// <summary>
        /// The conditions of [MS-SMB2] 3.3.5.15.6 that are answered with the invalid parameter response: the input is
        /// shorter than SRV_COPYCHUNK_COPY with its chunks; ChunkCount is above ServerSideCopyMaxNumberofChunks; a
        /// chunk's Length is zero or above ServerSideCopyMaxChunkSize; the Lengths add up to more than
        /// ServerSideCopyMaxDataSize; a TargetOffset is negative and not 0xFFFFFFFFFFFFFFFF; or either open is on a
        /// named pipe.
        /// </summary>
        private bool IsValidCopyChunkRequest(byte[] input, ServerOpenRecord source, ServerOpenRecord destination)
        {
            uint chunkCount = BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(ResumeKeyLength, 4));

            if ((long)input.Length < CopyChunkCopyFixedLength + ((long)chunkCount * CopyChunkEntryLength) || chunkCount > (uint)Options.ServerSideCopyMaximumChunkCount)
            {
                return false;
            }

            long totalLength = 0;

            for (int index = 0; index < (int)chunkCount; index++)
            {
                int entry = CopyChunkCopyFixedLength + (index * CopyChunkEntryLength);
                ulong targetOffset = BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(entry + 8, 8));
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(entry + 16, 4));

                if (length == 0 || length > (uint)Options.ServerSideCopyMaximumChunkSize || (targetOffset > (ulong)Int64.MaxValue && targetOffset != CopyChunkWriteToEndOfFile))
                {
                    return false;
                }

                totalLength += length;
            }

            return totalLength <= Options.ServerSideCopyMaximumDataSize && !source.IsNamedPipeEndpoint && !destination.IsNamedPipeEndpoint;
        }

        private void FindOpenByResumeKey(ReadOnlySpan<byte> resumeKey, out ServerOpenRecord? source, out ServerSessionRecord? sourceSession)
        {
            // Open.ResumeKey is unique among all opens on the server, not only the caller's session.
            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord session in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord candidate in session.Opens.Values)
                    {
                        byte[]? candidateKey = candidate.ResumeKey;

                        if (candidateKey != null && !candidate.IsClosed && CryptographicOperations.FixedTimeEquals(candidateKey, resumeKey))
                        {
                            source = candidate;
                            sourceSession = session;
                            return;
                        }
                    }
                }
            }

            source = null;
            sourceSession = null;
        }

        /// <summary>
        /// The copy itself, with both opens held: the byte-range lock check of every chunk, then each chunk in order.
        /// A failure is reported with the counts so far ([MS-SMB2] 3.3.5.15.6.1).
        /// </summary>
        private async Task<OpenCifsServerOperationResult<Smb2IoctlResponse>> CopyChunksAsync(Smb2IoctlRequest request, ServerOpenRecord source, ServerOpenRecord destination, CancellationToken cancellationToken)
        {
            byte[] input = request.InputBuffer;
            int chunkCount = (int)BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(ResumeKeyLength, 4));

            if (chunkCount == 0)
            {
                return CreateCopyChunkResult(request, NtStatus.Success, 0, 0, 0);
            }

            if (source.IsDirectory || destination.IsDirectory || source.Handle == null || destination.Handle == null)
            {
                // [MS-FSA] 2.1.5.2, 2.1.5.3: a directory stream cannot be read or written.
                return CreateCopyChunkResult(request, NtStatus.InvalidDeviceRequest, 0, 0, 0);
            }

            ulong[] sourceOffsets = new ulong[chunkCount];
            ulong[] targetOffsets = new ulong[chunkCount];
            int[] lengths = new int[chunkCount];
            OpenCifsSharedFileState? sourceState = await BreakForOperationAsync(source, Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);
            OpenCifsSharedFileState? destinationState = await BreakForOperationAsync(destination, Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);
            long destinationEnd = -1;

            for (int index = 0; index < chunkCount; index++)
            {
                int entry = CopyChunkCopyFixedLength + (index * CopyChunkEntryLength);
                sourceOffsets[index] = BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(entry, 8));
                targetOffsets[index] = BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(entry + 8, 8));
                lengths[index] = (int)BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(entry + 16, 4));

                if (targetOffsets[index] == CopyChunkWriteToEndOfFile)
                {
                    // A TargetOffset of 0xFFFFFFFFFFFFFFFF writes at the end of the file, as FILE_WRITE_TO_END_OF_FILE
                    // does for a write ([MS-FSA] 2.1.5.4); the end moves with every chunk before it.
                    if (destinationEnd < 0)
                    {
                        try
                        {
                            destinationEnd = await GetEndOfFileAsync(destination, cancellationToken).ConfigureAwait(false);
                        }
                        catch (Exception exception) when (IsStorageException(exception))
                        {
                            return CreateCopyChunkResult(request, MapStorageException(exception), 0, 0, 0);
                        }

                        for (int previous = 0; previous < index; previous++)
                        {
                            destinationEnd = Math.Max(destinationEnd, (long)targetOffsets[previous] + lengths[previous]);
                        }
                    }

                    targetOffsets[index] = (ulong)destinationEnd;
                }

                if (destinationEnd >= 0)
                {
                    destinationEnd = Math.Max(destinationEnd, (long)targetOffsets[index] + lengths[index]);
                }

                // [MS-SMB2] 3.3.5.15.6 (SHOULD, note 394): a byte-range lock that conflicts with reading the source range
                // or writing the destination range fails the request before anything is copied.
                if (HasIoLockConflict(sourceState, source, sourceOffsets[index], (ulong)lengths[index], isWrite: false) ||
                    HasIoLockConflict(destinationState, destination, targetOffsets[index], (ulong)lengths[index], isWrite: true))
                {
                    return CreateCopyChunkResult(request, NtStatus.FileLockConflict, 0, 0, 0);
                }
            }

            IOpenCifsFileSystemServerSideCopy? copier = ReferenceEquals(source.FileSystem, destination.FileSystem) ? destination.FileSystem as IOpenCifsFileSystemServerSideCopy : null;
            OpenCifsFileTimestampUpdates sourceUpdates = source.SuppressAccessTimeUpdates ? OpenCifsFileTimestampUpdates.None : OpenCifsFileTimestampUpdates.LastAccess;
            OpenCifsFileTimestampUpdates destinationUpdates = GetModificationTimestampUpdates(destination, updateLastWrite: true);
            bool flushAfterWrite = ((uint)destination.CreateOptions & (FileWriteThrough | FileNoIntermediateBuffering)) != 0;
            uint chunksWritten = 0;
            uint totalBytesWritten = 0;
            NtStatus failure = NtStatus.Success;

            for (int index = 0; index < chunkCount; index++)
            {
                long sourceEnd;

                try
                {
                    sourceEnd = await GetEndOfFileAsync(source, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    failure = MapStorageException(exception);
                    break;
                }

                // A chunk whose source range passes the end of the source file is not copied: STATUS_INVALID_VIEW_SIZE,
                // the status Windows returns for it.
                if (sourceOffsets[index] > (ulong)Int64.MaxValue || (long)sourceOffsets[index] + lengths[index] > sourceEnd)
                {
                    failure = NtStatus.InvalidViewSize;
                    break;
                }

                NtStatus chunkStatus = await CopyOneChunkAsync(copier, source, (long)sourceOffsets[index], destination, (long)targetOffsets[index], lengths[index], sourceUpdates, destinationUpdates, flushAfterWrite, cancellationToken).ConfigureAwait(false);

                if (chunkStatus != NtStatus.Success)
                {
                    failure = chunkStatus;
                    break;
                }

                chunksWritten++;
                totalBytesWritten += (uint)lengths[index];
            }

            if (totalBytesWritten != 0)
            {
                OpenCifsServerTelemetry.RecordIoBytes(totalBytesWritten, write: true);
                destination.WroteData = true;
                PublishModifiedNotification(destination.FullPath, FileNotifyChangeFilter.Size | ToChangeNotifyFilter(destinationUpdates));
            }

            // [MS-SMB2] 3.3.5.15.6: ChunkBytesWritten is zero on success; a failed chunk writes nothing, so it is zero
            // in the failure response too ([MS-SMB2] 3.3.5.15.6.1).
            return CreateCopyChunkResult(request, failure, chunksWritten, 0, totalBytesWritten);
        }

        private async Task<NtStatus> CopyOneChunkAsync(IOpenCifsFileSystemServerSideCopy? copier, ServerOpenRecord source, long sourceOffset, ServerOpenRecord destination, long targetOffset, int length, OpenCifsFileTimestampUpdates sourceUpdates, OpenCifsFileTimestampUpdates destinationUpdates, bool flushAfterWrite, CancellationToken cancellationToken)
        {
            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageWrite))
            {
                byte[]? buffer = null;

                try
                {
                    if (copier != null)
                    {
                        await copier.CopyRangeAsync(destination.CallerContext!, source.Handle!, sourceOffset, destination.Handle!, targetOffset, length, sourceUpdates, destinationUpdates, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        // The whole chunk is read before any of it is written, so a copy within one file whose ranges
                        // overlap reads the original data.
                        buffer = ArrayPool<byte>.Shared.Rent(length);
                        int filled = 0;

                        while (filled < length)
                        {
                            int read = await source.FileSystem!.ReadAsync(source.CallerContext!, source.Handle!, sourceOffset + filled, buffer.AsMemory(filled, length - filled), sourceUpdates, cancellationToken).ConfigureAwait(false);

                            if (read <= 0)
                            {
                                // The source shrank after its size was read.
                                storage.Succeed();
                                return NtStatus.InvalidViewSize;
                            }

                            filled += read;
                        }

                        await destination.FileSystem!.WriteAsync(destination.CallerContext!, destination.Handle!, targetOffset, buffer.AsMemory(0, length), destinationUpdates, cancellationToken).ConfigureAwait(false);
                    }

                    if (flushAfterWrite)
                    {
                        await destination.FileSystem!.FlushAsync(destination.CallerContext!, destination.Handle!, cancellationToken).ConfigureAwait(false);
                    }

                    storage.Succeed();
                    return NtStatus.Success;
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    return MapStorageException(exception);
                }
                finally
                {
                    if (buffer != null)
                    {
                        ArrayPool<byte>.Shared.Return(buffer);
                    }
                }
            }
        }

        private static async Task<long> GetEndOfFileAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            OpenCifsFileInformation information = await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
            return information.EndOfFile;
        }

        /// <summary>
        /// An IOCTL response that carries SRV_COPYCHUNK_RESPONSE ([MS-SMB2] 2.2.32.1), OutputCount 12. The error
        /// response rewriting keeps it for a failed copy, as 3.3.5.15.6.1 and 3.3.5.15.6.2 require.
        /// </summary>
        private static bool HasReadDataAccess(ServerOpenRecord openRecord)
        {
            return openRecord.CanReadData || (openRecord.GrantedAccess & (FileExecute | GenericExecute)) != 0;
        }

        private static OpenCifsServerOperationResult<Smb2IoctlResponse> CreateCopyChunkResult(Smb2IoctlRequest request, NtStatus status, uint chunksWritten, uint chunkBytesWritten, uint totalBytesWritten)
        {
            byte[] output = new byte[CopyChunkResponseLength];
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(0, 4), chunksWritten);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4, 4), chunkBytesWritten);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8, 4), totalBytesWritten);
            Smb2IoctlResponse response = CreateIoctlResponse(request);
            response.OutputBuffer = output;
            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(status, response);
        }
    }
}
