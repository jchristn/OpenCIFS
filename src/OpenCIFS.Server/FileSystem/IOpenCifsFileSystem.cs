namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Storage seam behind an SMB share. The server owns the SMB protocol state (sessions, opens, share access,
    /// oplocks, leases, byte-range locks, delete-pending state, change notifications, and wildcard matching) and calls
    /// this interface for the namespace and the bytes. Implementations can keep files anywhere: a local disk
    /// (<see cref="OpenCifsServerLocalFileSystem" />), memory (<see cref="OpenCifsServerInMemoryFileSystem" />), or a
    /// database and object store.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Paths are share-relative, use <c>\</c> as the separator, carry no leading separator, and the empty string is
    /// the share root. The server has validated every path before the call: components are never empty, <c>.</c>, or
    /// <c>..</c>, and never contain characters [MS-FSCC] 2.1.5.2 forbids. Name comparison follows
    /// <see cref="OpenCifsFileSystemCapabilities.IsCaseSensitive" />.
    /// </para>
    /// <para>
    /// Every file and directory has a stable 64-bit identifier (<see cref="OpenCifsFileInformation.FileId" />) that
    /// survives renames. The server uses it to decide whether two opens refer to the same file, so two different files
    /// must never share an identifier while either exists.
    /// </para>
    /// <para>
    /// Failures: <see cref="CreateAsync" /> and <see cref="LookupAsync" /> report expected namespace outcomes through
    /// their results. Other methods throw <see cref="OpenCifsFileSystemException" /> with the NTSTATUS to return.
    /// Every method observes its <see cref="CancellationToken" />; a cancelled call throws
    /// <see cref="OperationCanceledException" />.
    /// </para>
    /// <para>
    /// Thread safety: one instance serves every connection of a server, and the server processes requests of different
    /// sessions and connections concurrently, so implementations must be safe for concurrent calls on different handles
    /// and for concurrent namespace calls (<see cref="CreateAsync" />, <see cref="LookupAsync" />, renames, deletes).
    /// The server never issues two calls on the same handle at the same time.
    /// </para>
    /// </remarks>
    public interface IOpenCifsFileSystem
    {
        /// <summary>
        /// Declared capabilities. Read on every request; must not change while the file system is registered.
        /// </summary>
        OpenCifsFileSystemCapabilities Capabilities { get; }

        /// <summary>
        /// Report volume facts for the FileFs* information classes.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Volume information.</returns>
        Task<OpenCifsFileSystemVolumeInformation> GetVolumeInformationAsync(OpenCifsServerCallerContext context, CancellationToken cancellationToken);

        /// <summary>
        /// Look up a path without opening it.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="path">Share-relative path; empty for the share root.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Metadata, or <c>null</c> when nothing exists at the path (including when a parent component is missing or is not a directory).</returns>
        Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken);

        /// <summary>
        /// Create or open a file or directory according to <see cref="OpenCifsFileSystemCreateRequest.Disposition" />.
        /// </summary>
        /// <remarks>
        /// Requirements: FILE_SUPERSEDE and FILE_OVERWRITE(_IF) on an existing file truncate it to zero bytes, apply
        /// <see cref="OpenCifsFileSystemCreateRequest.FileAttributes" />, and advance LastWriteTime and ChangeTime while
        /// keeping CreationTime; creating a file or directory sets all four timestamps to the current time. Return
        /// STATUS_OBJECT_PATH_NOT_FOUND when the parent does not exist, STATUS_OBJECT_NAME_COLLISION or
        /// STATUS_OBJECT_NAME_NOT_FOUND when the disposition does not match the namespace, and
        /// STATUS_FILE_IS_A_DIRECTORY or STATUS_NOT_A_DIRECTORY when the entry type does not match
        /// <see cref="OpenCifsFileSystemCreateRequest.IsDirectory" />.
        /// </remarks>
        /// <param name="context">Caller context.</param>
        /// <param name="request">Create request.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Create result carrying the handle on success.</returns>
        Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken);

        /// <summary>
        /// Close a handle. Called exactly once per handle, after any <see cref="DeleteAsync" /> on it. Must not throw
        /// for a handle whose file was deleted.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle to close.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the handle is closed.</returns>
        Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);

        /// <summary>
        /// Read bytes from a file at an offset.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">File handle (never a directory).</param>
        /// <param name="offset">Byte offset. Minimum: <c>0</c>.</param>
        /// <param name="buffer">Destination buffer.</param>
        /// <param name="timestampUpdates">Timestamps to advance (normally LastAccessTime, unless suspended).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Number of bytes read: <c>0</c> at or beyond end of file; fewer than requested is allowed.</returns>
        Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken);

        /// <summary>
        /// Write all of <paramref name="data" /> to a file at an offset, extending the file when needed.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">File handle (never a directory).</param>
        /// <param name="offset">Byte offset. Minimum: <c>0</c>. Writing beyond end of file zero-fills the gap.</param>
        /// <param name="data">Bytes to write.</param>
        /// <param name="timestampUpdates">Timestamps to advance (normally LastWriteTime and ChangeTime, unless suspended).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the data is accepted (durable when the open used FILE_WRITE_THROUGH).</returns>
        Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken);

        /// <summary>
        /// Make previously written data durable.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">File handle.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the data is durable.</returns>
        Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);

        /// <summary>
        /// Report current metadata of an open file or directory.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Metadata.</returns>
        Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);

        /// <summary>
        /// Apply a FileBasicInformation change (timestamps and attributes).
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle.</param>
        /// <param name="change">Members to change; <c>null</c> members stay unchanged.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the change is applied.</returns>
        Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken);

        /// <summary>
        /// Set the end of file (FileEndOfFileInformation), truncating or zero-extending the file.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">File handle (never a directory).</param>
        /// <param name="endOfFile">New size in bytes. Minimum: <c>0</c>.</param>
        /// <param name="timestampUpdates">Timestamps to advance.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the size is applied.</returns>
        Task SetEndOfFileAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long endOfFile, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken);

        /// <summary>
        /// Set the allocation size (FileAllocationInformation, [MS-FSA] 2.1.5.15.1). A size below the end of file
        /// truncates the file to that size. A file system that does not track allocation may report
        /// <see cref="OpenCifsFileInformation.AllocationSize" /> equal to the end of file afterwards.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">File handle (never a directory).</param>
        /// <param name="allocationSize">Requested allocation size in bytes. Minimum: <c>0</c>.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the allocation is applied.</returns>
        Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken);

        /// <summary>
        /// Rename (move) the open file or directory to a new share-relative path. The file keeps its
        /// <see cref="IOpenCifsFileHandle.FileId" />.
        /// </summary>
        /// <remarks>
        /// The server has already resolved the destination (including FILE_RENAME_INFORMATION RootDirectory),
        /// verified that the destination parent exists, refused to replace a directory or an open file, and failed the
        /// request with STATUS_OBJECT_NAME_COLLISION when the destination exists and
        /// <paramref name="replaceIfExists" /> is false. When <paramref name="replaceIfExists" /> is true and a file
        /// exists at the destination, the file system replaces it atomically. A rename that only changes the case of
        /// the name must succeed.
        /// </remarks>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle of the file or directory to rename.</param>
        /// <param name="destinationPath">Share-relative destination path (never the share root).</param>
        /// <param name="replaceIfExists">Whether an existing destination file may be replaced.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the rename is applied.</returns>
        Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken);

        /// <summary>
        /// Remove the file or directory behind a handle from the namespace. The server calls this when the last open
        /// of a delete-pending file closes ([MS-FSA] 2.1.5.4), before closing that handle. The server has already
        /// verified that a directory is empty and that the entry is not read-only.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle of the file or directory to delete.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the entry is removed.</returns>
        Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);

        /// <summary>
        /// Return one page of the children of an open directory.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Directory handle.</param>
        /// <param name="request">Page request carrying the resume point and page size.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Page of entries and the resume token for the next page.</returns>
        Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken);
    }
}
