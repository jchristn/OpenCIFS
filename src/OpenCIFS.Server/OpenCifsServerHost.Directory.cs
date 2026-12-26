namespace OpenCIFS.Server
{
    using System;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        /// <summary>
        /// Handle an SMB2 query-directory request ([MS-SMB2] 3.3.5.18, [MS-FSA] 2.1.5.6.3). The server evaluates the
        /// search pattern ([MS-FSA] 2.1.4.4) against the entries the share's file system returns, page by page, so a
        /// file system never has to load a whole directory at once.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Query-directory request body.</param>
        /// <param name="cancellationToken">Cancellation token passed to the share's file system.</param>
        /// <returns>Query-directory result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2QueryDirectoryResponse>> HandleQueryDirectoryAsync(ulong sessionId, uint treeId, Smb2QueryDirectoryRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            ServerOpenRecord? openRecord = FindGatedOpen(sessionId, treeId, request.PersistentFileId, request.VolatileFileId);

            if (openRecord == null)
            {
                return await HandleQueryDirectoryCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }

            await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

            try
            {
                return await HandleQueryDirectoryCoreAsync(sessionId, treeId, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                openRecord.Gate.Release();
            }
        }

        private async Task<OpenCifsServerOperationResult<Smb2QueryDirectoryResponse>> HandleQueryDirectoryCoreAsync(ulong sessionId, uint treeId, Smb2QueryDirectoryRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            WriteDiagnostic(
                "Query-directory request received for session " +
                sessionId +
                ", tree " +
                treeId +
                ", info class " +
                request.FileInfoClass +
                " (0x" +
                ((byte)request.FileInfoClass).ToString("X2", System.Globalization.CultureInfo.InvariantCulture) +
                "), pattern '" +
                request.FileNamePattern +
                "'.");

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2QueryDirectoryResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2QueryDirectoryResponse());
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2QueryDirectoryResponse());
            }

            if (Options.RequestCallbacks?.QueryDirectoryCallback != null)
            {
                NtStatus? callbackStatus = Options.RequestCallbacks.QueryDirectoryCallback(new OpenCifsServerQueryDirectoryContext
                {
                    SessionId = sessionId,
                    TreeId = treeId,
                    ShareName = openRecord.ShareName,
                    Path = openRecord.RelativePath,
                    Request = request
                });

                if (callbackStatus.HasValue && callbackStatus.Value != NtStatus.Success)
                {
                    return CreateOperationResult(callbackStatus.Value, new Smb2QueryDirectoryResponse());
                }
            }

            // [MS-SMB2] 3.3.5.18: only directories can be enumerated (REOPEN is handled the same way).
            if (!openRecord.IsDirectory || openRecord.Handle == null)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2QueryDirectoryResponse());
            }

            if (!CanListDirectory(openRecord.GrantedAccess))
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2QueryDirectoryResponse());
            }

            int fixedLength = OpenCifsServerDirectoryEntryEncoder.GetFixedLength(request.FileInfoClass);

            if (fixedLength < 0)
            {
                // [MS-SMB2] 3.3.5.18: classes listed in 2.2.33 that the server does not implement are
                // STATUS_NOT_SUPPORTED; any other class is STATUS_INVALID_INFO_CLASS.
                return CreateOperationResult(IsListedQueryDirectoryClass(request.FileInfoClass) ? NtStatus.NotSupported : NtStatus.InvalidInfoClass, new Smb2QueryDirectoryResponse());
            }

            if (request.OutputBufferLength > ImplementedMaxTransactSize)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2QueryDirectoryResponse());
            }

            if (request.OutputBufferLength < (uint)fixedLength)
            {
                // [MS-FSA] 2.1.5.6.3: the buffer must hold the fixed part of one entry.
                return CreateOperationResult(NtStatus.InfoLengthMismatch, new Smb2QueryDirectoryResponse());
            }

            bool reopen = (request.Flags & Smb2QueryDirectoryFlags.Reopen) != 0;
            bool restartScan = reopen || (request.Flags & Smb2QueryDirectoryFlags.RestartScans) != 0;

            if (reopen)
            {
                openRecord.DirectoryCursor = null;
            }

            bool firstQuery = openRecord.DirectoryCursor == null;
            OpenCifsServerDirectoryCursor cursor = openRecord.DirectoryCursor ?? new OpenCifsServerDirectoryCursor();

            if (firstQuery || (restartScan && request.FileNamePattern.Length != 0))
            {
                string pattern = request.FileNamePattern.Length == 0 ? "*" : request.FileNamePattern;

                if (!IsValidSearchPattern(pattern))
                {
                    return CreateOperationResult(NtStatus.ObjectNameInvalid, new Smb2QueryDirectoryResponse());
                }

                cursor.Pattern = pattern;
            }

            openRecord.DirectoryCursor = cursor;

            if (restartScan || firstQuery)
            {
                cursor.ResumeToken = null;
                cursor.FileSystemComplete = false;
                cursor.Pending.Clear();

                try
                {
                    await QueueDotEntriesAsync(openRecord, cursor, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    return CreateOperationResult(MapStorageException(exception), new Smb2QueryDirectoryResponse());
                }
            }

            bool ignoreCase = !openRecord.FileSystem!.Capabilities.IsCaseSensitive;
            bool returnSingleEntry = (request.Flags & Smb2QueryDirectoryFlags.ReturnSingleEntry) != 0;
            byte[] buffer = new byte[request.OutputBufferLength];
            int byteCount = 0;
            int lastEntryOffset = -1;
            NtStatus status = NtStatus.Success;

            while (true)
            {
                if (returnSingleEntry && lastEntryOffset >= 0)
                {
                    break;
                }

                if (cursor.Pending.Count == 0)
                {
                    if (cursor.FileSystemComplete)
                    {
                        break;
                    }

                    try
                    {
                        await FetchNextDirectoryPageAsync(openRecord, cursor, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (IsStorageException(exception))
                    {
                        return CreateOperationResult(MapStorageException(exception), new Smb2QueryDirectoryResponse());
                    }

                    continue;
                }

                OpenCifsDirectoryEntry entry = cursor.Pending.Peek();

                if (!OpenCifsFileNameExpression.IsMatch(entry.Name, cursor.Pattern, ignoreCase))
                {
                    cursor.Pending.Dequeue();
                    continue;
                }

                int entryOffset = lastEntryOffset < 0 ? 0 : Align8(byteCount);
                int nameLength = Encoding.Unicode.GetByteCount(entry.Name);

                if (lastEntryOffset >= 0 && entryOffset + fixedLength + nameLength > buffer.Length)
                {
                    break;
                }

                int nameBytesToCopy = nameLength;

                if (entryOffset + fixedLength + nameLength > buffer.Length)
                {
                    // [MS-FSA] 2.1.5.6.3: only the first entry can be truncated; it stays queued for the next query.
                    nameBytesToCopy = buffer.Length - entryOffset - fixedLength;
                    status = NtStatus.BufferOverflow;
                }

                OpenCifsServerDirectoryEntryEncoder.Write(buffer, entryOffset, request.FileInfoClass, entry.Name, entry.Information, nameBytesToCopy, BlockAlignAllocationSize(entry.Information, openRecord.FileSystem));

                if (lastEntryOffset >= 0)
                {
                    OpenCifsServerDirectoryEntryEncoder.SetNextEntryOffset(buffer, lastEntryOffset, entryOffset - lastEntryOffset);
                }

                byteCount = entryOffset + fixedLength + nameBytesToCopy;
                lastEntryOffset = entryOffset;

                if (status != NtStatus.Success)
                {
                    break;
                }

                cursor.Pending.Dequeue();
            }

            if (lastEntryOffset < 0)
            {
                // [MS-FSA] 2.1.5.6.3 reports STATUS_NO_SUCH_FILE for an empty first query. A restarted scan is a new
                // query with the pattern given ([MS-SMB2] 3.3.5.18), so it is reported the same way, as current Windows
                // servers do for SMB2_REOPEN.
                return CreateOperationResult(firstQuery || restartScan ? NtStatus.NoSuchFile : NtStatus.NoMoreFiles, new Smb2QueryDirectoryResponse());
            }

            if (byteCount != buffer.Length)
            {
                Array.Resize(ref buffer, byteCount);
            }

            Smb2QueryDirectoryResponse response = new Smb2QueryDirectoryResponse
            {
                OutputBuffer = buffer
            };
            Smb2QueryDirectoryResponseValidator.Validate(response);
            return CreateOperationResult(status, response);
        }

        private async Task QueueDotEntriesAsync(ServerOpenRecord openRecord, OpenCifsServerDirectoryCursor cursor, CancellationToken cancellationToken)
        {
            // [MS-FSA] 2.1.5.6.3: "." and ".." lead a fresh scan except for the volume root (the share root is the root
            // of the share's file system) and the pattern ".". The text also excludes a wildcard pattern that "."
            // matches, which would drop both entries for "*"; Windows and Samba return them for "*" and clients
            // expect them, so the condition is applied as "a wildcard pattern that '.' does not match". The entries
            // are then filtered by the pattern like any other.
            if (openRecord.RelativePath.Length == 0 ||
                string.Equals(cursor.Pattern, ".", StringComparison.Ordinal) ||
                (OpenCifsFileNameExpression.ContainsWildcards(cursor.Pattern) &&
                 !OpenCifsFileNameExpression.IsMatch(".", cursor.Pattern, ignoreCase: true)))
            {
                return;
            }

            OpenCifsFileInformation self = await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
            OpenCifsFileInformation? parent = await LookupAsync(openRecord.FileSystem, openRecord.CallerContext!, OpenCifsServerPathUtilities.GetParent(openRecord.RelativePath) ?? string.Empty, openRecord.SnapshotTimestampUtc, cancellationToken).ConfigureAwait(false);
            cursor.Pending.Enqueue(new OpenCifsDirectoryEntry(".", self));
            cursor.Pending.Enqueue(new OpenCifsDirectoryEntry("..", parent ?? self));
        }

        private async Task FetchNextDirectoryPageAsync(ServerOpenRecord openRecord, OpenCifsServerDirectoryCursor cursor, CancellationToken cancellationToken)
        {
            OpenCifsDirectoryPage page;

            using (OpenCifsServerStorageScope storage = OpenCifsServerStorageScope.Start(OpenCifsServerTelemetry.StorageEnumerate))
            {
                try
                {
                    page = await openRecord.FileSystem!.EnumerateDirectoryAsync(
                        openRecord.CallerContext!,
                        openRecord.Handle!,
                        new OpenCifsDirectoryEnumerationRequest
                        {
                            ResumeToken = cursor.ResumeToken,
                            MaximumEntries = Options.DirectoryEnumerationPageSize
                        },
                        cancellationToken).ConfigureAwait(false);
                    storage.Succeed();
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    storage.Fail(exception);
                    throw;
                }
            }

            for (int index = 0; index < page.Entries.Count; index++)
            {
                OpenCifsDirectoryEntry entry = page.Entries[index];

                if (string.Equals(entry.Name, ".", StringComparison.Ordinal) || string.Equals(entry.Name, "..", StringComparison.Ordinal))
                {
                    continue;
                }

                cursor.Pending.Enqueue(entry);
            }

            cursor.ResumeToken = page.ResumeToken;
            cursor.FileSystemComplete = page.IsComplete;
        }

        private static bool IsValidSearchPattern(string pattern)
        {
            // [MS-FSA] 2.1.5.6.3: a valid file name component ([MS-FSCC] 2.1.5) in which the wildcards of [MS-FSA]
            // 2.1.4.3 and the names "." and ".." are allowed.
            for (int index = 0; index < pattern.Length; index++)
            {
                char character = pattern[index];

                if (character < 0x20 || character == '\\' || character == '/' || character == '|' || character == ':')
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsListedQueryDirectoryClass(FileInformationClass informationClass)
        {
            switch (informationClass)
            {
                case FileInformationClass.IdExtdDirectoryInformation:
                case FileInformationClass.Id64ExtdDirectoryInformation:
                case FileInformationClass.Id64ExtdBothDirectoryInformation:
                case FileInformationClass.IdAllExtdDirectoryInformation:
                case FileInformationClass.IdAllExtdBothDirectoryInformation:
                    return true;
                default:
                    return false;
            }
        }

        private static int Align8(int value)
        {
            return (value + 7) & ~7;
        }
    }
}
