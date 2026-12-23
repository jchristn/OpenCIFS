namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Optional interface for an <see cref="IOpenCifsFileSystem" /> whose object store implements security: it keeps a
    /// security descriptor ([MS-DTYP] 2.4.6, self-relative format) for every file and directory.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A file system that implements it is one whose object store "implements security" in the sense of [MS-FSA]
    /// 2.1.5.14 and 2.1.5.17. The server then reports FILE_PERSISTENT_ACLS in FileFsAttributeInformation ([MS-FSCC]
    /// 2.5.1), answers QUERY_INFO and SET_INFO with InfoType SMB2_0_INFO_SECURITY ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3)
    /// from it, and passes the descriptor of an SMB2_CREATE_SD_BUFFER create context to
    /// <see cref="IOpenCifsFileSystem.CreateAsync" /> as <see cref="OpenCifsFileSystemCreateRequest.SecurityDescriptor" />
    /// ([MS-SMB2] 3.3.5.9.2). A file system that does not implement it has no security: those requests fail with
    /// STATUS_INVALID_DEVICE_REQUEST, FILE_PERSISTENT_ACLS is clear, and SMB2_CREATE_SD_BUFFER is ignored.
    /// </para>
    /// <para>
    /// The server owns the protocol rules: it validates descriptors from clients, selects the parts a query names
    /// (owner, group, DACL, SACL, label), merges the parts a set names into the stored descriptor, and makes the
    /// access checks of Open.GrantedAccess (READ_CONTROL, WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY). The file
    /// system only stores and returns whole descriptors. The server does not evaluate DACLs when it grants access to
    /// an open; [MS-FSCC] 2.5.1 defines FILE_PERSISTENT_ACLS as "preserves and enforces", so a file system that
    /// implements this interface enforces the descriptors it stores itself, in
    /// <see cref="IOpenCifsFileSystem.CreateAsync" /> (which receives the caller and the desired access), or serves
    /// shares whose access is decided by share-level authorization alone (see docs/security.md).
    /// </para>
    /// <para>
    /// Thread safety: the same rules as <see cref="IOpenCifsFileSystem" />. The server never makes two concurrent calls
    /// on one handle.
    /// </para>
    /// </remarks>
    public interface IOpenCifsFileSystemSecurity
    {
        /// <summary>
        /// Return the security descriptor of an open file or directory.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>
        /// The whole descriptor in self-relative format, or <c>null</c> when the file's descriptor is empty (the server
        /// then returns a descriptor with Revision 1 and only the Self-Relative bit, [MS-FSA] 2.1.5.14). The server
        /// validates the bytes and fails the request with STATUS_INVALID_SECURITY_DESCR when they are not a valid
        /// descriptor.
        /// </returns>
        /// <exception cref="OpenCifsFileSystemException">Thrown with the NTSTATUS to return when the descriptor cannot be read.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        Task<byte[]?> GetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);

        /// <summary>
        /// Replace the security descriptor of an open file or directory.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle.</param>
        /// <param name="securityDescriptor">
        /// The whole new descriptor in self-relative format, already validated and merged by the server (the parts the
        /// request did not name are those <see cref="GetSecurityDescriptorAsync" /> returned). Never null.
        /// </param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task completing when the descriptor is stored.</returns>
        /// <exception cref="OpenCifsFileSystemException">
        /// Thrown with the NTSTATUS to return, for example STATUS_INVALID_OWNER for an owner the store does not accept
        /// ([MS-FSA] 2.1.5.17).
        /// </exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        Task SetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, byte[] securityDescriptor, CancellationToken cancellationToken);
    }
}
