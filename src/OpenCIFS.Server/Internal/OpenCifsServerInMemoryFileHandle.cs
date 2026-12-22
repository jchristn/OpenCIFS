namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;

    internal sealed class OpenCifsServerInMemoryFileHandle : IOpenCifsFileHandle
    {
        public OpenCifsServerInMemoryFileHandle(OpenCifsServerInMemoryNode node)
        {
            Node = node;
        }

        public OpenCifsServerInMemoryNode Node { get; }

        public ulong FileId
        {
            get
            {
                return Node.FileId;
            }
        }

        public bool IsDirectory
        {
            get
            {
                return Node.IsDirectory;
            }
        }

        public bool IsClosed { get; set; }

        public List<OpenCifsServerInMemoryNode>? EnumerationSnapshot { get; set; }

        public string? EnumerationSnapshotId { get; set; }
    }
}
