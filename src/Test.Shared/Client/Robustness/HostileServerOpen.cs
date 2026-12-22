namespace OpenCIFS.Client.Tests.Shared
{
    /// <summary>
    /// One open of the <see cref="HostileServer" /> share.
    /// </summary>
    internal sealed class HostileServerOpen
    {
        internal HostileServerOpen(string path, bool isDirectory, bool deleteOnClose)
        {
            Path = path;
            IsDirectory = isDirectory;
            DeleteOnClose = deleteOnClose;
        }

        internal string Path { get; set; }

        internal bool IsDirectory { get; }

        internal bool DeleteOnClose { get; set; }

        internal bool Enumerated { get; set; }
    }
}
