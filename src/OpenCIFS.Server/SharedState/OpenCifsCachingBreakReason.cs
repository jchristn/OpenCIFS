namespace OpenCIFS.Server
{
    /// <summary>
    /// What an access from outside SMB does to a file, which decides the caching
    /// <see cref="OpenCifsServerSharedState.BreakFileCachingAsync" /> breaks ([MS-FSA] 2.1.4.12).
    /// </summary>
    public enum OpenCifsCachingBreakReason
    {
        /// <summary>
        /// The file is read: write caching is broken, so clients flush cached writes first (as a READ does).
        /// </summary>
        Read = 0,

        /// <summary>
        /// The file is written or truncated: read and write caching are broken (as a WRITE or SET END OF FILE does).
        /// </summary>
        Write = 1,

        /// <summary>
        /// The file is renamed or deleted: handle caching is broken, so clients close cached handles (as a rename or
        /// delete disposition does); a batch oplock is broken to none.
        /// </summary>
        NamespaceChange = 2,

        /// <summary>
        /// Every kind of caching is broken.
        /// </summary>
        All = 3,

        /// <summary>
        /// Used with a directory's key: an entry of the directory was created, deleted, renamed, moved into or out of
        /// it, or had its attributes, size, or times changed. Read (and write) caching is broken, so directory leases
        /// break to none ([MS-FSA] 2.1.4.12 with PARENT_OBJECT); see
        /// <see cref="OpenCifsServerSharedState.BreakDirectoryCachingAsync" />.
        /// </summary>
        DirectoryChange = 4
    }
}
