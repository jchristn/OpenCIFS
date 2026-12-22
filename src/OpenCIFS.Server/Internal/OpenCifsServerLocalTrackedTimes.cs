namespace OpenCIFS.Server
{
    using System;

    internal sealed class OpenCifsServerLocalTrackedTimes
    {
        public DateTime CreationTimeUtc { get; set; }

        public DateTime LastAccessTimeUtc { get; set; }

        public DateTime LastWriteTimeUtc { get; set; }

        public DateTime ChangeTimeUtc { get; set; }
    }
}
