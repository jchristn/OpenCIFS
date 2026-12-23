namespace OpenCIFS.Server
{
    /// <summary>
    /// A coarse share access level used by <see cref="OpenCifsShareAccessPolicy" />.
    /// </summary>
    public enum OpenCifsShareAccessLevel
    {
        /// <summary>
        /// The TREE_CONNECT fails with <c>STATUS_ACCESS_DENIED</c>.
        /// </summary>
        None = 0,

        /// <summary>
        /// <see cref="OpenCifsShareAccessMask.ReadOnly" />: read data, attributes, extended attributes and the security
        /// descriptor, execute and traverse, and list directories.
        /// </summary>
        ReadOnly = 1,

        /// <summary>
        /// <see cref="OpenCifsShareAccessMask.FullAccess" />: every right of <c>FILE_ALL_ACCESS</c>.
        /// </summary>
        ReadWrite = 2
    }
}
