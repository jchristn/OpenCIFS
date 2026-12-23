namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Optional interface for an <see cref="IOpenCifsFileSystem" /> that can copy a range of one open file into another
    /// without the data passing through the server, for FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE ([MS-SMB2]
    /// 3.3.5.15.6).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The server implements server-side copy for every file system. When the source and destination opens are on the
    /// same file system and it implements this interface, the server calls <see cref="CopyRangeAsync" /> once per chunk;
    /// otherwise it reads each chunk with <see cref="IOpenCifsFileSystem.ReadAsync" /> into one buffer and writes it with
    /// <see cref="IOpenCifsFileSystem.WriteAsync" />.
    /// </para>
    /// <para>
    /// The server makes every protocol check first: the resume key, the limits, Open.GrantedAccess of both opens, the
    /// session, byte-range locks, and that the source range lies within the source file. Caching that conflicts with
    /// the read and the write has already been broken ([MS-FSA] 2.1.4.12).
    /// </para>
    /// <para>
    /// Thread safety: the same rules as <see cref="IOpenCifsFileSystem" />. The server holds both opens for the call, so
    /// it never makes another call on either handle at the same time.
    /// </para>
    /// </remarks>
    public interface IOpenCifsFileSystemServerSideCopy
    {
        /// <summary>
        /// Copy <paramref name="length" /> bytes from <paramref name="sourceOffset" /> of the source file to
        /// <paramref name="destinationOffset" /> of the destination file, extending the destination when the range passes
        /// its end. The source and destination may be the same file, and the ranges may overlap: the result is as if the
        /// whole range were read before any of it is written.
        /// </summary>
        /// <param name="context">Caller context of the destination open.</param>
        /// <param name="source">Handle of the source open; the server guarantees the range lies within the file.</param>
        /// <param name="sourceOffset">Offset of the first byte to read. Zero or more.</param>
        /// <param name="destination">Handle of the destination open.</param>
        /// <param name="destinationOffset">Offset of the first byte to write. Zero or more.</param>
        /// <param name="length">Number of bytes to copy. One or more.</param>
        /// <param name="sourceTimestampUpdates">Timestamps of the source file to update as a read would.</param>
        /// <param name="destinationTimestampUpdates">Timestamps of the destination file to update as a write would.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when every byte is written. A failure is reported by throwing, as
        /// <see cref="IOpenCifsFileSystem.WriteAsync" /> does; the server then reports the chunk as not written.</returns>
        Task CopyRangeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle source, long sourceOffset, IOpenCifsFileHandle destination, long destinationOffset, int length, OpenCifsFileTimestampUpdates sourceTimestampUpdates, OpenCifsFileTimestampUpdates destinationTimestampUpdates, CancellationToken cancellationToken);
    }
}
