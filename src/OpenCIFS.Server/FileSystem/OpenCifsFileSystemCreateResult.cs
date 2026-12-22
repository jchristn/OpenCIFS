namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Outcome of <see cref="IOpenCifsFileSystem.CreateAsync" />.
    /// </summary>
    /// <remarks>
    /// Expected namespace outcomes (not found, collision, wrong type, missing parent, access denied) are returned as a
    /// failed result rather than thrown, because clients probe for names constantly. Use <see cref="Success" /> and
    /// <see cref="Failure" /> to build results.
    /// </remarks>
    public sealed class OpenCifsFileSystemCreateResult
    {
        private OpenCifsFileSystemCreateResult(NtStatus status, IOpenCifsFileHandle? handle, Smb2CreateAction createAction, OpenCifsFileInformation? information)
        {
            Status = status;
            Handle = handle;
            CreateAction = createAction;
            Information = information;
        }

        /// <summary>
        /// Status of the create. <see cref="NtStatus.Success" /> when <see cref="Handle" /> is set.
        /// </summary>
        public NtStatus Status { get; }

        /// <summary>
        /// Open handle on success; <c>null</c> on failure.
        /// </summary>
        public IOpenCifsFileHandle? Handle { get; }

        /// <summary>
        /// Create action reported to the client ([MS-SMB2] 2.2.14): FILE_SUPERSEDED, FILE_OPENED, FILE_CREATED, or
        /// FILE_OVERWRITTEN.
        /// </summary>
        public Smb2CreateAction CreateAction { get; }

        /// <summary>
        /// Metadata of the opened file after the disposition was applied; <c>null</c> on failure.
        /// </summary>
        public OpenCifsFileInformation? Information { get; }

        /// <summary>
        /// Build a successful result.
        /// </summary>
        /// <param name="handle">Open handle.</param>
        /// <param name="createAction">Create action performed.</param>
        /// <param name="information">Metadata after the disposition was applied.</param>
        /// <returns>Successful result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="handle" /> or <paramref name="information" /> is null.</exception>
        public static OpenCifsFileSystemCreateResult Success(IOpenCifsFileHandle handle, Smb2CreateAction createAction, OpenCifsFileInformation information)
        {
            ArgumentNullException.ThrowIfNull(handle);
            ArgumentNullException.ThrowIfNull(information);
            return new OpenCifsFileSystemCreateResult(NtStatus.Success, handle, createAction, information);
        }

        /// <summary>
        /// Build a failed result.
        /// </summary>
        /// <param name="status">Failure status, for example STATUS_OBJECT_NAME_NOT_FOUND.</param>
        /// <returns>Failed result.</returns>
        /// <exception cref="ArgumentException">Thrown when <paramref name="status" /> is <see cref="NtStatus.Success" />.</exception>
        public static OpenCifsFileSystemCreateResult Failure(NtStatus status)
        {
            if (status == NtStatus.Success)
            {
                throw new ArgumentException("A failed create result requires a failure status.", nameof(status));
            }

            return new OpenCifsFileSystemCreateResult(status, null, Smb2CreateAction.Opened, null);
        }
    }
}
