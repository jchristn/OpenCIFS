namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Thrown by an <see cref="IOpenCifsFileSystem" /> to fail an operation with a specific NTSTATUS
    /// ([MS-ERREF] 2.3), which the server returns to the client unchanged.
    /// </summary>
    /// <remarks>
    /// The server also maps a few standard exceptions it receives from a file system: <see cref="UnauthorizedAccessException" />
    /// to STATUS_ACCESS_DENIED, <see cref="System.IO.FileNotFoundException" /> to STATUS_OBJECT_NAME_NOT_FOUND,
    /// <see cref="System.IO.DirectoryNotFoundException" /> to STATUS_OBJECT_PATH_NOT_FOUND,
    /// <see cref="NotSupportedException" /> to STATUS_NOT_SUPPORTED, and other <see cref="System.IO.IOException" />
    /// instances to STATUS_ACCESS_DENIED. Any other exception propagates and tears down the connection.
    /// </remarks>
    public sealed class OpenCifsFileSystemException : Exception
    {
        /// <summary>
        /// Initialize the exception.
        /// </summary>
        /// <param name="status">Failure status to return to the client.</param>
        /// <param name="message">Diagnostic message.</param>
        /// <param name="innerException">Optional underlying exception.</param>
        public OpenCifsFileSystemException(NtStatus status, string message, Exception? innerException = null)
            : base(message, innerException)
        {
            Status = status;
        }

        /// <summary>
        /// Failure status to return to the client.
        /// </summary>
        public NtStatus Status { get; }
    }
}
