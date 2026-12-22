namespace OpenCIFS.Server
{
    /// <summary>
    /// An open handle returned by <see cref="IOpenCifsFileSystem.CreateAsync" />. The server holds the handle for the
    /// lifetime of the SMB open (including while a durable open is detached) and passes it back to every call that
    /// operates on the open. The server closes every handle it receives exactly once through
    /// <see cref="IOpenCifsFileSystem.CloseAsync" />.
    /// </summary>
    /// <remarks>
    /// Implementations are host-defined. The server never casts a handle; it only reads the two properties below.
    /// The server serializes calls per handle, so implementations need not be thread safe per handle, but different
    /// handles may be used concurrently once the server stops serializing requests globally.
    /// </remarks>
    public interface IOpenCifsFileHandle
    {
        /// <summary>
        /// Stable 64-bit identifier of the file or directory this handle refers to, as reported in
        /// [MS-FSCC] 2.4.20 FileInternalInformation. Two handles refer to the same file exactly when their file
        /// identifiers are equal. The value must not change while the handle is open, including across a rename.
        /// </summary>
        ulong FileId { get; }

        /// <summary>
        /// Whether the handle refers to a directory.
        /// </summary>
        bool IsDirectory { get; }
    }
}
