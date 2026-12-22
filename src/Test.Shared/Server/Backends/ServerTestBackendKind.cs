namespace OpenCIFS.Server.Tests.Shared
{
    /// <summary>
    /// File system that in-process server cases run against.
    /// </summary>
    internal enum ServerTestBackendKind
    {
        /// <summary>
        /// <see cref="OpenCIFS.Server.OpenCifsServerLocalFileSystem" /> over the case's temporary directory.
        /// </summary>
        LocalDisk = 0,

        /// <summary>
        /// <see cref="OpenCIFS.Server.OpenCifsServerInMemoryFileSystem" /> seeded from the case's temporary directory.
        /// </summary>
        InMemory = 1
    }
}
