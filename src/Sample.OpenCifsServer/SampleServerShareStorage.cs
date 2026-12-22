namespace Sample.OpenCifsServer
{
    /// <summary>
    /// Where the sample server keeps the content of its share.
    /// </summary>
    public enum SampleServerShareStorage
    {
        /// <summary>
        /// A directory on the local disk (<see cref="SampleServerConfiguration.SharePath" />), served by
        /// <c>OpenCifsServerLocalFileSystem</c>.
        /// </summary>
        LocalDisk = 0,

        /// <summary>
        /// Process memory, served by <c>OpenCifsServerInMemoryFileSystem</c>. The share starts empty, the share path
        /// is not used, and all content is lost when the server stops.
        /// </summary>
        InMemory = 1
    }
}
