namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    public sealed partial class OpenCifsServerHost
    {
        /// <summary>
        /// Whether a lease requested on a directory open of this connection can be granted: the server supports
        /// directory leasing and advertised SMB2_GLOBAL_CAP_DIRECTORY_LEASING on the connection, which [MS-SMB2] 3.3.5.4
        /// does only for the SMB 3.x dialect family and only when the client set it.
        /// </summary>
        private bool IsDirectoryLeasingNegotiated
        {
            get
            {
                return Options.EnableDirectoryLeasing &&
                    _NegotiatedDialect.HasValue &&
                    _NegotiatedDialect.Value >= SmbDialect.Smb30 &&
                    (_NegotiatedServerCapabilities & Smb2GlobalCapabilities.DirectoryLeasing) != 0;
            }
        }

        /// <summary>
        /// Open.ParentOplockKey of a new open ([MS-SMB2] 3.3.5.9, the object-store parameters): the ParentLeaseKey of an
        /// SMB2_CREATE_REQUEST_LEASE_V2 that sets SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET, passed only when
        /// RequestedOplockLevel is SMB2_OPLOCK_LEVEL_LEASE.
        /// </summary>
        private static Guid? GetParentOplockKey(OpenCifsServerLeaseRequest? leaseRequest, bool leaseContextPresent)
        {
            if (!leaseContextPresent || leaseRequest == null || !leaseRequest.IsVersion2 || leaseRequest.ParentLeaseKey == null || leaseRequest.ParentLeaseKey.Length != 16)
            {
                return null;
            }

            Guid key = new Guid(leaseRequest.ParentLeaseKey);
            return key == Guid.Empty ? null : key;
        }

        /// <summary>
        /// The stable file ID of the directory holding the open's file, looked up by path once when the open did not
        /// record it (a reconnected durable open), or <c>null</c> for the share root.
        /// </summary>
        private async Task<ulong?> GetParentFileIdAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (openRecord.ParentFileId.HasValue)
            {
                return openRecord.ParentFileId;
            }

            if (openRecord.FileSystem == null || openRecord.CallerContext == null || openRecord.RelativePath.Length == 0)
            {
                return null;
            }

            ulong? parentFileId = await LookupParentFileIdAsync(openRecord.FileSystem, openRecord.CallerContext, openRecord.RelativePath, cancellationToken).ConfigureAwait(false);
            openRecord.ParentFileId = parentFileId;
            return parentFileId;
        }

        private static async Task<ulong?> LookupParentFileIdAsync(IOpenCifsFileSystem fileSystem, OpenCifsServerCallerContext callerContext, string relativePath, CancellationToken cancellationToken)
        {
            if (relativePath.Length == 0)
            {
                return null;
            }

            OpenCifsFileInformation? parent = await fileSystem.LookupAsync(callerContext, OpenCifsServerPathUtilities.GetParent(relativePath) ?? string.Empty, cancellationToken).ConfigureAwait(false);
            return parent != null && parent.IsDirectory ? parent.FileId : null;
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12 with Flags PARENT_OBJECT: an operation on <paramref name="openRecord" /> changed the entry
        /// of its file in the parent directory, so the read caching of the parent's opens is broken, except opens
        /// whose lease key is the operation open's ParentOplockKey (2.1.4.12.2). BreakCacheState is
        /// READ_CACHING|WRITE_CACHING, so a read-handle directory lease breaks to none and the operation does not wait
        /// for the acknowledgment (NeedToWait stays FALSE).
        /// </summary>
        private async Task BreakParentDirectoryLeasesAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            // Nothing changes a snapshot, so there is no lease on a directory of one to break.
            if (!Options.EnableDirectoryLeasing || openRecord.FileSystem == null || openRecord.SnapshotTimestampUtc.HasValue)
            {
                return;
            }

            ulong? parentFileId;

            try
            {
                parentFileId = await GetParentFileIdAsync(openRecord, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                WriteDiagnostic("Looking up the parent directory of '" + openRecord.FullPath + "' to break its leases failed: " + exception.Message);
                return;
            }

            if (parentFileId.HasValue)
            {
                await BreakDirectoryLeasesAsync(openRecord.FileSystem, parentFileId.Value, openRecord.ParentLeaseKey, cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12 with Flags PARENT_OBJECT for the close of a detached durable open (released by its timer or
        /// by a break) that deleted its file or had written data.
        /// </summary>
        private async Task BreakParentOfDetachedOpenAsync(OpenCifsServerDurableOpenRecord durableOpenRecord, CancellationToken cancellationToken)
        {
            if (!Options.EnableDirectoryLeasing || durableOpenRecord.CallerContext == null || durableOpenRecord.SnapshotTimestampUtc.HasValue)
            {
                return;
            }

            ulong? parentFileId = durableOpenRecord.ParentFileId;

            if (!parentFileId.HasValue)
            {
                try
                {
                    parentFileId = await LookupParentFileIdAsync(durableOpenRecord.FileSystem, durableOpenRecord.CallerContext, durableOpenRecord.ShareRelativePath, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    WriteDiagnostic("Looking up the parent directory of '" + durableOpenRecord.FullPath + "' to break its leases failed: " + exception.Message);
                    return;
                }
            }

            if (parentFileId.HasValue)
            {
                await BreakDirectoryLeasesAsync(durableOpenRecord.FileSystem, parentFileId.Value, durableOpenRecord.ParentLeaseKey, cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12 with Flags PARENT_OBJECT on the directory <paramref name="directoryFileId" />, for a change
        /// made through an open whose ParentOplockKey is <paramref name="parentLeaseKey" />. The change already
        /// happened, so a store that cannot be reached is logged rather than failing the operation.
        /// </summary>
        private async Task BreakDirectoryLeasesAsync(IOpenCifsFileSystem fileSystem, ulong directoryFileId, Guid? parentLeaseKey, CancellationToken cancellationToken)
        {
            if (!Options.EnableDirectoryLeasing)
            {
                return;
            }

            // The break does not make the operation wait ([MS-FSA] 2.1.4.12: no HANDLE_CACHING in the break mask), so
            // within a request it goes out after the response (see OpenCifsServerDeferredDirectoryBreaks).
            OpenCifsServerDeferredDirectoryBreaks? deferred = _RequestContext.Value?.DeferredDirectoryBreaks;

            if (deferred != null && deferred.TryAdd(token => SendDirectoryLeaseBreaksAsync(fileSystem, directoryFileId, parentLeaseKey, token)))
            {
                return;
            }

            await SendDirectoryLeaseBreaksAsync(fileSystem, directoryFileId, parentLeaseKey, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Send the directory lease breaks of the packet whose response was just written.
        /// </summary>
        internal async Task SendDeferredDirectoryLeaseBreaksAsync(CancellationToken cancellationToken)
        {
            OpenCifsServerDeferredDirectoryBreaks? deferred = _RequestContext.Value?.DeferredDirectoryBreaks;

            if (deferred == null)
            {
                return;
            }

            foreach (Func<CancellationToken, Task> breakAction in deferred.Close())
            {
                await breakAction(cancellationToken).ConfigureAwait(false);
            }
        }

        private async Task SendDirectoryLeaseBreaksAsync(IOpenCifsFileSystem fileSystem, ulong directoryFileId, Guid? parentLeaseKey, CancellationToken cancellationToken)
        {

            try
            {
                await _SharedState.BreakDirectoryCachingForParentKeyAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, directoryFileId), parentLeaseKey, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                WriteDiagnostic("Breaking the leases of directory " + directoryFileId.ToString(System.Globalization.CultureInfo.InvariantCulture) + " failed: " + exception.Message);
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.15.2: whether a FileBasicInformation set changes the directory entry (BreakParentOplock): the
        /// attributes changed, or a time is set to an explicit value (not 0, -1 or -2).
        /// </summary>
        private static bool BasicInformationBreaksParent(FileBasicInformation information, bool timeSetExplicitly, ProtocolFileAttributes? originalAttributes, ProtocolFileAttributes settableAttributes)
        {
            if (timeSetExplicitly)
            {
                return true;
            }

            if (information.FileAttributes == ProtocolFileAttributes.None || !originalAttributes.HasValue)
            {
                return false;
            }

            return (originalAttributes.Value & settableAttributes) != (information.FileAttributes & settableAttributes);
        }
    }
}
