namespace OpenCIFS.Server
{
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;
    using SystemFileAttributes = System.IO.FileAttributes;

    internal static class OpenCifsServerLocalFileAttributeMapper
    {
        internal static ProtocolFileAttributes ToProtocol(SystemFileAttributes attributes)
        {
            ProtocolFileAttributes mapped = ProtocolFileAttributes.None;

            if ((attributes & SystemFileAttributes.ReadOnly) != 0)
            {
                mapped |= ProtocolFileAttributes.ReadOnly;
            }

            if ((attributes & SystemFileAttributes.Hidden) != 0)
            {
                mapped |= ProtocolFileAttributes.Hidden;
            }

            if ((attributes & SystemFileAttributes.System) != 0)
            {
                mapped |= ProtocolFileAttributes.System;
            }

            if ((attributes & SystemFileAttributes.Directory) != 0)
            {
                mapped |= ProtocolFileAttributes.Directory;
            }

            if ((attributes & SystemFileAttributes.Archive) != 0)
            {
                mapped |= ProtocolFileAttributes.Archive;
            }

            if ((attributes & SystemFileAttributes.Temporary) != 0)
            {
                mapped |= ProtocolFileAttributes.Temporary;
            }

            if ((attributes & SystemFileAttributes.SparseFile) != 0)
            {
                mapped |= ProtocolFileAttributes.SparseFile;
            }

            if ((attributes & SystemFileAttributes.ReparsePoint) != 0)
            {
                mapped |= ProtocolFileAttributes.ReparsePoint;
            }

            if ((attributes & SystemFileAttributes.Compressed) != 0)
            {
                mapped |= ProtocolFileAttributes.Compressed;
            }

            if ((attributes & SystemFileAttributes.Offline) != 0)
            {
                mapped |= ProtocolFileAttributes.Offline;
            }

            if ((attributes & SystemFileAttributes.NotContentIndexed) != 0)
            {
                mapped |= ProtocolFileAttributes.NotContentIndexed;
            }

            if ((attributes & SystemFileAttributes.Encrypted) != 0)
            {
                mapped |= ProtocolFileAttributes.Encrypted;
            }

            return mapped;
        }

        internal static SystemFileAttributes ToSystem(ProtocolFileAttributes attributes)
        {
            SystemFileAttributes mapped = 0;

            if ((attributes & ProtocolFileAttributes.ReadOnly) != 0)
            {
                mapped |= SystemFileAttributes.ReadOnly;
            }

            if ((attributes & ProtocolFileAttributes.Hidden) != 0)
            {
                mapped |= SystemFileAttributes.Hidden;
            }

            if ((attributes & ProtocolFileAttributes.System) != 0)
            {
                mapped |= SystemFileAttributes.System;
            }

            if ((attributes & ProtocolFileAttributes.Archive) != 0)
            {
                mapped |= SystemFileAttributes.Archive;
            }

            if ((attributes & ProtocolFileAttributes.Temporary) != 0)
            {
                mapped |= SystemFileAttributes.Temporary;
            }

            if ((attributes & ProtocolFileAttributes.SparseFile) != 0)
            {
                mapped |= SystemFileAttributes.SparseFile;
            }

            if ((attributes & ProtocolFileAttributes.ReparsePoint) != 0)
            {
                mapped |= SystemFileAttributes.ReparsePoint;
            }

            if ((attributes & ProtocolFileAttributes.Compressed) != 0)
            {
                mapped |= SystemFileAttributes.Compressed;
            }

            if ((attributes & ProtocolFileAttributes.Offline) != 0)
            {
                mapped |= SystemFileAttributes.Offline;
            }

            if ((attributes & ProtocolFileAttributes.NotContentIndexed) != 0)
            {
                mapped |= SystemFileAttributes.NotContentIndexed;
            }

            if ((attributes & ProtocolFileAttributes.Encrypted) != 0)
            {
                mapped |= SystemFileAttributes.Encrypted;
            }

            return mapped == 0 ? SystemFileAttributes.Normal : mapped;
        }
    }
}
