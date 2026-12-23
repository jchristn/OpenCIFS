namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    internal sealed class OpenCifsServerInMemoryNode
    {
        public ulong FileId { get; set; }

        public string Name { get; set; } = string.Empty;

        public bool IsDirectory { get; set; }

        public OpenCifsServerInMemoryNode? Parent { get; set; }

        public SortedDictionary<string, OpenCifsServerInMemoryNode>? Children { get; set; }

        public byte[] Data { get; set; } = Array.Empty<byte>();

        public long Length { get; set; }

        public long AllocationSize { get; set; }

        public ProtocolFileAttributes Attributes { get; set; } = ProtocolFileAttributes.None;

        public DateTime CreationTimeUtc { get; set; }

        public DateTime LastAccessTimeUtc { get; set; }

        public DateTime LastWriteTimeUtc { get; set; }

        public DateTime ChangeTimeUtc { get; set; }

        public bool IsDeleted { get; set; }

        public byte[]? SecurityDescriptor { get; set; }
    }
}
