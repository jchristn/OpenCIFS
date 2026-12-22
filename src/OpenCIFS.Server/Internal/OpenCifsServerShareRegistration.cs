namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// A share configured on a builder. The file system is created when the server definition is built, so that every
    /// host of that server shares one instance.
    /// </summary>
    internal sealed class OpenCifsServerShareRegistration
    {
        public OpenCifsServerShareRegistration(string shareName, Func<IOpenCifsFileSystem> factory, OpenCifsServerShareInfo info)
        {
            ShareName = shareName;
            Factory = factory;
            Info = info;
        }

        public string ShareName { get; }

        public Func<IOpenCifsFileSystem> Factory { get; }

        public OpenCifsServerShareInfo Info { get; }
    }
}
