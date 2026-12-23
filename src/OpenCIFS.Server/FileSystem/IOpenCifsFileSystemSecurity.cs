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
    /// 2.1.5.14 and 2.1.5.17: it stores descriptors. The server then answers QUERY_INFO and SET_INFO with InfoType
    /// SMB2_0_INFO_SECURITY ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3) from it, and passes the descriptor of an SMB2_CREATE_SD_BUFFER create context to
    /// <see cref="IOpenCifsFileSystem.CreateAsync" /> as <see cref="OpenCifsFileSystemCreateRequest.SecurityDescriptor" />
    /// ([MS-SMB2] 3.3.5.9.2). A file system that does not implement it has no security: those requests fail with
    /// STATUS_INVALID_DEVICE_REQUEST, FILE_PERSISTENT_ACLS is clear, and SMB2_CREATE_SD_BUFFER is ignored.
    /// </para>
    /// <para>
    /// The server owns the protocol rules: it validates descriptors from clients, selects the parts a query names
    /// (owner, group, DACL, SACL, label), merges the parts a set names into the stored descriptor, and makes the
    /// access checks of Open.GrantedAccess (READ_CONTROL, WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY). The file
    /// system only stores and returns whole descriptors. The server does not evaluate DACLs when it grants access to
    /// an open.
    /// </para>
    /// <para>
    /// [MS-FSCC] 2.5.1 defines FILE_PERSISTENT_ACLS as "The file system preserves and enforces access control lists".
    /// Storing descriptors is preserving them, not enforcing them, so the server sets FILE_PERSISTENT_ACLS in
    /// FileFsAttributeInformation if and only if the file system implements this interface and
    /// <see cref="EnforcesAccessControlLists" /> is <c>true</c>. A file system that only preserves descriptors leaves it
    /// <c>false</c>: its shares are protected by share-level authorization alone (see docs/security.md), and security
    /// queries and sets still work.
    /// </para>
    /// <para>
    /// Thread safety: the same rules as <see cref="IOpenCifsFileSystem" />. The server never makes two concurrent calls
    /// on one handle.
    /// </para>
    /// </remarks>
    public interface IOpenCifsFileSystemSecurity
    {
        /// <summary>
        /// Whether the file system itself enforces the DACLs it stores: it evaluates the stored descriptor against the
        /// caller and the access asked for, by the access check algorithm of [MS-DTYP] 2.5.3.2, and refuses access the
        /// DACL does not grant, for example in <see cref="IOpenCifsFileSystem.CreateAsync" />, which receives the caller
        /// context and the desired access.
        /// </summary>
        /// <remarks>
        /// When <c>true</c>, the server sets FILE_PERSISTENT_ACLS in FileFsAttributeInformation ([MS-FSCC] 2.5.1: "The
        /// file system preserves and enforces access control lists"). When <c>false</c>, the file system only preserves
        /// descriptors and the flag is clear. Either way the server answers security queries and sets ([MS-FSA]
        /// 2.1.5.14, 2.1.5.17) through this interface. The server reads the value on every FileFsAttributeInformation
        /// query; it must not change while the file system is registered.
        /// </remarks>
        bool EnforcesAccessControlLists { get; }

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
