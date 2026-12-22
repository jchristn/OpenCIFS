namespace OpenCIFS.Server
{
    /// <summary>
    /// Optional interface for an <see cref="IOpenCifsFileSystem" /> that names the volume it serves, so that server
    /// instances in different processes key the same file the same way in a shared
    /// <see cref="IOpenCifsSharedStateStore" /> (<see cref="OpenCifsSharedFileKey.VolumeId" />).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A file system that does not implement it gets a volume identifier unique to the file-system object, which is
    /// right for every server instance in one process that uses the same object, and wrong across processes.
    /// </para>
    /// <para>
    /// The value must not change while the file system is registered, must be 1 to 256 characters, and must be the
    /// same on every instance that serves the volume. File identifiers must be stable across those instances too.
    /// </para>
    /// </remarks>
    public interface IOpenCifsSharedStateVolume
    {
        /// <summary>
        /// Volume identifier shared by every server instance that serves this volume.
        /// </summary>
        string SharedStateVolumeId { get; }
    }
}
