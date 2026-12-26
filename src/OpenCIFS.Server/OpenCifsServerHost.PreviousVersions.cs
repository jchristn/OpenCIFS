namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        private const int MinimumSnapshotArrayLength = 16;
        private const int SnapshotArrayFixedLength = 12;

        // A token with its null, in UTF-16, and the null that ends the list ([MS-SMB2] 2.2.32.2).
        private const int SnapshotTokenEncodedLength = 50;
        private const int SnapshotListTerminatorLength = 2;

        /// <summary>
        /// The file system's previous versions, or <c>null</c> when it does not offer any: it must implement
        /// <see cref="IOpenCifsFileSystemPreviousVersions" /> and set
        /// <see cref="OpenCifsFileSystemCapabilities.SupportsPreviousVersions" />.
        /// </summary>
        private static IOpenCifsFileSystemPreviousVersions? GetPreviousVersions(IOpenCifsFileSystem? fileSystem)
        {
            return fileSystem != null && fileSystem.Capabilities.SupportsPreviousVersions ? fileSystem as IOpenCifsFileSystemPreviousVersions : null;
        }

        /// <summary>
        /// Read an SMB2_CREATE_TIMEWARP_TOKEN context ([MS-SMB2] 2.2.13.2.7, 3.3.5.9.4). A file system without previous
        /// versions has no snapshot of any time, so the open fails with STATUS_OBJECT_NAME_NOT_FOUND, as it does for a
        /// time no snapshot can have. Data that is not the 8-byte Timestamp is STATUS_INVALID_PARAMETER ([MS-SMB2]
        /// 3.3.5.9 "Create Context Validation").
        /// </summary>
        private NtStatus ReadTimewarpContext(Smb2CreateContext createContext, IOpenCifsFileSystem? fileSystem, out DateTime snapshotTimestampUtc)
        {
            snapshotTimestampUtc = default;

            if (GetPreviousVersions(fileSystem) == null)
            {
                if (fileSystem != null && fileSystem.Capabilities.SupportsPreviousVersions)
                {
                    WriteDiagnostic("CREATE of a previous version refused: the file system sets SupportsPreviousVersions but does not implement IOpenCifsFileSystemPreviousVersions.");
                }

                return NtStatus.ObjectNameNotFound;
            }

            try
            {
                return Smb2CreateTimewarpContext.ReadFrom(createContext).TryGetDateTime(out snapshotTimestampUtc) ? NtStatus.Success : NtStatus.ObjectNameNotFound;
            }
            catch (ProtocolEncodingException)
            {
                return NtStatus.InvalidParameter;
            }
        }

        /// <summary>
        /// Look a path up in the live file system, or in a snapshot when <paramref name="snapshotTimestampUtc" /> is set.
        /// </summary>
        private static Task<OpenCifsFileInformation?> LookupAsync(IOpenCifsFileSystem fileSystem, OpenCifsServerCallerContext callerContext, string path, DateTime? snapshotTimestampUtc, CancellationToken cancellationToken)
        {
            return snapshotTimestampUtc.HasValue
                ? ((IOpenCifsFileSystemPreviousVersions)fileSystem).LookupPreviousVersionAsync(callerContext, path, snapshotTimestampUtc.Value, cancellationToken)
                : fileSystem.LookupAsync(callerContext, path, cancellationToken);
        }

        /// <summary>
        /// The path that identifies an open on this instance. The path of a version starts with its snapshot, spelled
        /// with a character no share or client path can hold, so it is never equal to, above or below a live path or a
        /// path in another snapshot: lease names, change notifications and delete-pending directories never mix them.
        /// </summary>
        private static string CombineFullPath(string shareName, string relativePath, DateTime? snapshotTimestampUtc)
        {
            string fullPath = OpenCifsServerPathUtilities.CombineLogical(shareName, relativePath);
            return snapshotTimestampUtc.HasValue
                ? "?" + snapshotTimestampUtc.Value.ToFileTimeUtc().ToString("X16", CultureInfo.InvariantCulture) + OpenCifsServerPathUtilities.Separator + fullPath
                : fullPath;
        }

        /// <summary>
        /// The checks of a CREATE on a snapshot once its path was looked up. The snapshot must exist ([MS-SMB2]
        /// 3.3.5.9.4: STATUS_OBJECT_NAME_NOT_FOUND). It is then a volume with Volume.IsReadOnly, on which FILE_CREATE,
        /// FILE_SUPERSEDE, FILE_OVERWRITE and FILE_OVERWRITE_IF fail with STATUS_MEDIA_WRITE_PROTECTED whether or not the
        /// name exists ([MS-FSA] 2.1.5.1 Phase 2).
        /// </summary>
        private static async Task<NtStatus> CheckSnapshotCreateAsync(IOpenCifsFileSystem fileSystem, OpenCifsServerCallerContext callerContext, string relativePath, DateTime snapshotTimestampUtc, OpenCifsFileInformation? existing, Smb2CreateDisposition disposition, CancellationToken cancellationToken)
        {
            if (existing == null &&
                (relativePath.Length == 0 || await LookupAsync(fileSystem, callerContext, string.Empty, snapshotTimestampUtc, cancellationToken).ConfigureAwait(false) == null))
            {
                return NtStatus.ObjectNameNotFound;
            }

            return disposition == Smb2CreateDisposition.Open || disposition == Smb2CreateDisposition.OpenIf
                ? NtStatus.Success
                : NtStatus.MediaWriteProtected;
        }

        /// <summary>
        /// FSCTL_SRV_ENUMERATE_SNAPSHOTS ([MS-SMB2] 3.3.5.15.1).
        /// </summary>
        private async Task<OpenCifsServerOperationResult<Smb2IoctlResponse>> HandleEnumerateSnapshotsIoctlAsync(Smb2IoctlRequest request, ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (request.InputBuffer.Length != 0 || request.MaxInputResponse != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            if (request.MaxOutputResponse < MinimumSnapshotArrayLength)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            string[] tokens = Array.Empty<string>();
            IOpenCifsFileSystemPreviousVersions? previousVersions = GetPreviousVersions(openRecord.FileSystem);

            if (previousVersions != null)
            {
                await EnterOpenGateAsync(openRecord, cancellationToken).ConfigureAwait(false);

                try
                {
                    if (openRecord.IsClosed || openRecord.Handle == null)
                    {
                        return CreateOperationResult(NtStatus.FileClosed, CreateIoctlResponse(request));
                    }

                    tokens = GetSnapshotTokens(await previousVersions.EnumerateSnapshotsAsync(openRecord.CallerContext!, openRecord.Handle, cancellationToken).ConfigureAwait(false));
                }
                catch (Exception exception) when (IsStorageException(exception))
                {
                    return CreateOperationResult(MapStorageException(exception), CreateIoctlResponse(request));
                }
                finally
                {
                    openRecord.Gate.Release();
                }
            }

            int arrayLength = (tokens.Length * SnapshotTokenEncodedLength) + SnapshotListTerminatorLength;
            SrvSnapshotArray snapshotArray = new SrvSnapshotArray { NumberOfSnapshots = (uint)tokens.Length };

            if (tokens.Length != 0 && SnapshotArrayFixedLength + (long)arrayLength > request.MaxOutputResponse)
            {
                // [MS-SMB2] 3.3.5.15.1: the count and the room the array needs, without the array.
                snapshotArray.SnapshotArraySize = (uint)arrayLength;
            }
            else
            {
                snapshotArray.Snapshots = tokens;
            }

            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = openRecord.State.PersistentFileId,
                VolatileFileId = openRecord.State.VolatileFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = snapshotArray.ToByteArray(),
                Flags = 0
            };

            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// The <c>@GMT-</c> tokens of snapshot times, newest first, one for each second. A client cannot ask for more
        /// than MaxTransactSize bytes, and a list that does not fit is not returned at all, so the oldest times that
        /// would pass it are left out: otherwise a client of a share with that many snapshots could list none.
        /// </summary>
        private static string[] GetSnapshotTokens(IReadOnlyList<DateTime> snapshotTimestamps)
        {
            SortedSet<string> distinct = new SortedSet<string>(StringComparer.Ordinal);

            for (int index = 0; index < snapshotTimestamps.Count; index++)
            {
                distinct.Add(SrvSnapshotArray.FormatToken(snapshotTimestamps[index]));
            }

            int maximum = ((int)ImplementedMaxTransactSize - SnapshotArrayFixedLength - SnapshotListTerminatorLength) / SnapshotTokenEncodedLength;
            List<string> tokens = new List<string>(Math.Min(distinct.Count, maximum));

            // The token's fields go from year to second with fixed widths, so ordinal order is time order.
            foreach (string token in distinct.Reverse())
            {
                if (tokens.Count == maximum)
                {
                    break;
                }

                tokens.Add(token);
            }

            return tokens.ToArray();
        }
    }
}
