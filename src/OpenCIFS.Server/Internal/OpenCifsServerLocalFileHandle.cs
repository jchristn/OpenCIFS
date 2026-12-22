namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.IO;

    internal sealed class OpenCifsServerLocalFileHandle : IOpenCifsFileHandle
    {
        public ulong FileId { get; set; }

        public bool IsDirectory { get; set; }

        public FileStream? Stream { get; set; }

        public bool WriteThrough { get; set; }

        public bool IsClosed { get; set; }

        public List<string>? EnumerationSnapshot { get; set; }

        public string? EnumerationSnapshotId { get; set; }
    }
}
