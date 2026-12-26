namespace OpenCIFS.Client
{
    using System;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Grouped share-relative operations on previous versions: the read-only snapshots (shadow copies) the server keeps
    /// of the share.
    /// </summary>
    /// <remarks>
    /// A path the server has no version of at the time given fails with <see cref="OpenCifsStatusException" />:
    /// <c>STATUS_OBJECT_NAME_NOT_FOUND</c>, or <c>STATUS_OBJECT_PATH_NOT_FOUND</c> when its folder did not exist then.
    /// </remarks>
    public sealed class OpenCifsSharePreviousVersionOperations
    {
        private readonly OpenCifsShareSession _ShareSession;

        internal OpenCifsSharePreviousVersionOperations(OpenCifsShareSession shareSession)
        {
            _ShareSession = shareSession ?? throw new ArgumentNullException(nameof(shareSession), "ShareSession cannot be null.");
        }

        /// <summary>
        /// List the times of the snapshots the server offers for a file or directory.
        /// </summary>
        /// <param name="path">Relative path of an existing file or directory; empty for the share root.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Snapshot times in UTC, in the server's order; empty when there are none.</returns>
        public Task<DateTime[]> ListAsync(string path, CancellationToken cancellationToken = default)
        {
            return _ShareSession.ExecuteSinglePathAsync(path, cancellationToken, ListCoreAsync);
        }

        /// <summary>
        /// List the times of the snapshots the server offers without throwing for typed client failures.
        /// </summary>
        /// <param name="path">Relative path of an existing file or directory; empty for the share root.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Non-throwing result envelope.</returns>
        public Task<OpenCifsClientResult<DateTime[]>> TryListAsync(string path, CancellationToken cancellationToken = default)
        {
            return OpenCifsClientResultFactory.TryAsync(() => ListAsync(path, cancellationToken));
        }

        /// <summary>
        /// Open the version of a file in a snapshot for streaming reads. The stream behaves as the one
        /// <see cref="OpenCifsShareFileOperations.OpenReadAsync" /> returns.
        /// </summary>
        /// <param name="path">Relative path of the file, as it was in the snapshot.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Read-only, seekable stream.</returns>
        public Task<Stream> OpenReadAsync(string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken = default)
        {
            return _ShareSession.ExecuteSinglePathAsync(
                path,
                cancellationToken,
                (connection, treeHandle, resolvedPath, token) => _ShareSession.Files.OpenReadCoreAsync(connection, treeHandle, resolvedPath, snapshotTimestampUtc, token));
        }

        /// <summary>
        /// Open the version of a file in a snapshot for streaming reads without throwing for typed client failures.
        /// </summary>
        /// <param name="path">Relative path of the file, as it was in the snapshot.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Non-throwing result envelope.</returns>
        public Task<OpenCifsClientResult<Stream>> TryOpenReadAsync(string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken = default)
        {
            return OpenCifsClientResultFactory.TryAsync(() => OpenReadAsync(path, snapshotTimestampUtc, cancellationToken));
        }

        /// <summary>
        /// Read the full contents of the version of a file in a snapshot.
        /// </summary>
        /// <param name="path">Relative path of the file, as it was in the snapshot.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>File bytes.</returns>
        public async Task<byte[]> ReadAllBytesAsync(string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken = default)
        {
            Stream stream = await OpenReadAsync(path, snapshotTimestampUtc, cancellationToken).ConfigureAwait(false);

            await using (stream.ConfigureAwait(false))
            {
                if (stream.Length > Array.MaxLength)
                {
                    throw new OpenCifsClientStateException("The file is " + stream.Length + " bytes, which exceeds the largest single byte array ReadAllBytesAsync can return. Use OpenReadAsync instead.");
                }

                byte[] data = new byte[stream.Length];
                await stream.ReadExactlyAsync(data, cancellationToken).ConfigureAwait(false);
                return data;
            }
        }

        /// <summary>
        /// Read the full contents of the version of a file in a snapshot without throwing for typed client failures.
        /// </summary>
        /// <param name="path">Relative path of the file, as it was in the snapshot.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Non-throwing result envelope.</returns>
        public Task<OpenCifsClientResult<byte[]>> TryReadAllBytesAsync(string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken = default)
        {
            return OpenCifsClientResultFactory.TryAsync(() => ReadAllBytesAsync(path, snapshotTimestampUtc, cancellationToken));
        }

        /// <summary>
        /// List a directory as it was in a snapshot.
        /// </summary>
        /// <param name="path">Relative directory path, as it was in the snapshot; empty for the share root.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="fileNamePattern">Optional wildcard pattern.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Directory entries.</returns>
        public Task<OpenCifsClientDirectoryEntry[]> EnumerateDirectoryAsync(string path, DateTime snapshotTimestampUtc, string? fileNamePattern = null, CancellationToken cancellationToken = default)
        {
            return _ShareSession.ExecuteSinglePathAsync(
                path,
                cancellationToken,
                (connection, treeHandle, resolvedPath, token) => _ShareSession.Directories.EnumerateCoreAsync(connection, treeHandle, resolvedPath, snapshotTimestampUtc, fileNamePattern, token));
        }

        /// <summary>
        /// List a directory as it was in a snapshot without throwing for typed client failures.
        /// </summary>
        /// <param name="path">Relative directory path, as it was in the snapshot; empty for the share root.</param>
        /// <param name="snapshotTimestampUtc">Snapshot time, as <see cref="ListAsync" /> returns it.</param>
        /// <param name="fileNamePattern">Optional wildcard pattern.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Non-throwing result envelope.</returns>
        public Task<OpenCifsClientResult<OpenCifsClientDirectoryEntry[]>> TryEnumerateDirectoryAsync(string path, DateTime snapshotTimestampUtc, string? fileNamePattern = null, CancellationToken cancellationToken = default)
        {
            return OpenCifsClientResultFactory.TryAsync(() => EnumerateDirectoryAsync(path, snapshotTimestampUtc, fileNamePattern, cancellationToken));
        }

        private async Task<DateTime[]> ListCoreAsync(OpenCifsClientConnection connection, OpenCifsClientTreeHandle treeHandle, string path, CancellationToken cancellationToken)
        {
            OpenCifsClientOpenHandle openHandle = await connection.OpenAsync(
                treeHandle,
                path,
                desiredAccess: OpenCifsClientConnection.ReadAttributesAccess,
                createDisposition: Smb2CreateDisposition.Open,
                createOptions: Smb2CreateOptions.None,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            try
            {
                DateTime[] snapshots = await connection.EnumerateSnapshotsAsync(openHandle, cancellationToken).ConfigureAwait(false);
                await connection.CloseAsync(openHandle, cancellationToken: cancellationToken).ConfigureAwait(false);
                return snapshots;
            }
            catch
            {
                await _ShareSession.TryCloseOpenAsync(openHandle).ConfigureAwait(false);
                throw;
            }
        }
    }
}
