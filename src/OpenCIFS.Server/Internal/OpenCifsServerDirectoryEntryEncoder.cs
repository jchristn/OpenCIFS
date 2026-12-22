namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Writes QUERY_DIRECTORY entries ([MS-FSCC] 2.4) straight into the response buffer so that the server can apply
    /// the [MS-FSA] 2.1.5.6.3 rules: entries aligned to 8 bytes, NextEntryOffset chaining, and a partially copied file
    /// name on the first entry when it does not fit.
    /// </summary>
    internal static class OpenCifsServerDirectoryEntryEncoder
    {
        /// <summary>
        /// Offset of the FileName field for a supported information class, or -1 when the class is not supported.
        /// </summary>
        /// <param name="informationClass">Information class.</param>
        /// <returns>Fixed length.</returns>
        internal static int GetFixedLength(FileInformationClass informationClass)
        {
            switch (informationClass)
            {
                case FileInformationClass.DirectoryInformation:
                    return 64;
                case FileInformationClass.FullDirectoryInformation:
                    return 68;
                case FileInformationClass.BothDirectoryInformation:
                    return 94;
                case FileInformationClass.IdBothDirectoryInformation:
                    return 104;
                case FileInformationClass.IdFullDirectoryInformation:
                    return 80;
                case FileInformationClass.NamesInformation:
                    return 12;
                default:
                    return -1;
            }
        }

        /// <summary>
        /// Write one entry at <paramref name="offset" />.
        /// </summary>
        /// <param name="buffer">Destination buffer.</param>
        /// <param name="offset">Entry offset (8-byte aligned).</param>
        /// <param name="informationClass">Information class.</param>
        /// <param name="name">Entry name.</param>
        /// <param name="information">Entry metadata.</param>
        /// <param name="nameBytesToCopy">Bytes of the UTF-16 name to copy; FileNameLength always carries the full length.</param>
        /// <param name="allocationSize">AllocationSize to report, already block-aligned ([MS-FSA] 2.1.5.4).</param>
        /// <returns>Bytes written.</returns>
        internal static int Write(byte[] buffer, int offset, FileInformationClass informationClass, string name, OpenCifsFileInformation information, int nameBytesToCopy, ulong allocationSize)
        {
            int fixedLength = GetFixedLength(informationClass);
            Span<byte> entry = buffer.AsSpan(offset, fixedLength + nameBytesToCopy);
            entry.Clear();
            int fullNameLength = Encoding.Unicode.GetByteCount(name);
            byte[] nameBytes = Encoding.Unicode.GetBytes(name);
            nameBytes.AsSpan(0, nameBytesToCopy).CopyTo(entry.Slice(fixedLength));

            if (informationClass == FileInformationClass.NamesInformation)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(8), (uint)fullNameLength);
                return fixedLength + nameBytesToCopy;
            }

            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(8), ToFileTime(information.CreationTimeUtc));
            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(16), ToFileTime(information.LastAccessTimeUtc));
            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(24), ToFileTime(information.LastWriteTimeUtc));
            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(32), ToFileTime(information.ChangeTimeUtc));
            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(40), information.IsDirectory ? 0UL : (ulong)information.EndOfFile);
            BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(48), information.IsDirectory ? 0UL : allocationSize);
            BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(56), (uint)NormalizeAttributes(information));
            BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(60), (uint)fullNameLength);

            // EaSize (offset 64 for every class but FileDirectoryInformation) carries the reparse tag when the entry
            // is a reparse point ([MS-FSA] 2.1.5.6.3.1); OpenCIFS file systems report no extended attributes.
            uint eaSize = (information.FileAttributes & OpenCIFS.Protocol.FileAttributes.ReparsePoint) != 0 ? information.ReparseTag : 0U;

            switch (informationClass)
            {
                case FileInformationClass.FullDirectoryInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(64), eaSize);
                    break;
                case FileInformationClass.BothDirectoryInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(64), eaSize);
                    break;
                case FileInformationClass.IdBothDirectoryInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(64), eaSize);
                    BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(96), information.FileId);
                    break;
                case FileInformationClass.IdFullDirectoryInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(64), eaSize);
                    BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(72), information.FileId);
                    break;
            }

            return fixedLength + nameBytesToCopy;
        }

        /// <summary>
        /// Set the NextEntryOffset of the entry at <paramref name="entryOffset" />.
        /// </summary>
        /// <param name="buffer">Buffer.</param>
        /// <param name="entryOffset">Entry offset.</param>
        /// <param name="nextEntryOffset">Distance to the next entry.</param>
        internal static void SetNextEntryOffset(byte[] buffer, int entryOffset, int nextEntryOffset)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(entryOffset), (uint)nextEntryOffset);
        }

        /// <summary>
        /// Attributes as reported in directory entries and query responses ([MS-FSA] 2.1.5.6.3.1): directories carry
        /// FILE_ATTRIBUTE_DIRECTORY and an empty set becomes FILE_ATTRIBUTE_NORMAL.
        /// </summary>
        /// <param name="information">File information.</param>
        /// <returns>Normalized attributes.</returns>
        internal static OpenCIFS.Protocol.FileAttributes NormalizeAttributes(OpenCifsFileInformation information)
        {
            OpenCIFS.Protocol.FileAttributes attributes = information.FileAttributes & ~OpenCIFS.Protocol.FileAttributes.Normal;

            if (information.IsDirectory)
            {
                attributes |= OpenCIFS.Protocol.FileAttributes.Directory;
            }

            return attributes == OpenCIFS.Protocol.FileAttributes.None ? OpenCIFS.Protocol.FileAttributes.Normal : attributes;
        }

        /// <summary>
        /// Convert a UTC time to FILETIME, clamping times before 1601 to zero.
        /// </summary>
        /// <param name="utcValue">UTC time.</param>
        /// <returns>FILETIME value.</returns>
        internal static ulong ToFileTime(DateTime utcValue)
        {
            if (utcValue.Kind == DateTimeKind.Local)
            {
                utcValue = utcValue.ToUniversalTime();
            }

            if (utcValue.Ticks < MinimumFileTimeTicks)
            {
                return 0;
            }

            return unchecked((ulong)(utcValue.Ticks - MinimumFileTimeTicks));
        }

        private const long MinimumFileTimeTicks = 504911232000000000L;
    }
}
