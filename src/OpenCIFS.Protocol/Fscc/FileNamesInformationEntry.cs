namespace OpenCIFS.Protocol
{
    using System;
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// FILE_NAMES_INFORMATION entry ([MS-FSCC] 2.4.33).
    /// </summary>
    public sealed class FileNamesInformationEntry
    {
        private const int FixedBodyLength = 12;

        /// <summary>
        /// File index; zero when the file system does not maintain one.
        /// </summary>
        public uint FileIndex { get; set; }

        /// <summary>
        /// File name. Cannot be null.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null.</exception>
        public string FileName
        {
            get
            {
                return _FileName;
            }
            set
            {
                _FileName = value ?? throw new ArgumentNullException(nameof(FileName), "FileName cannot be null.");
            }
        }

        /// <summary>
        /// Decode a FILE_NAMES_INFORMATION buffer into entries.
        /// </summary>
        /// <param name="buffer">Encoded buffer.</param>
        /// <returns>Decoded entries.</returns>
        /// <exception cref="ProtocolEncodingException">Thrown when the buffer is malformed.</exception>
        public static FileNamesInformationEntry[] DecodeEntries(ReadOnlyMemory<byte> buffer)
        {
            List<FileNamesInformationEntry> entries = new List<FileNamesInformationEntry>();
            int offset = 0;

            while (offset < buffer.Length)
            {
                if (buffer.Length - offset < FixedBodyLength)
                {
                    throw new ProtocolEncodingException("The FILE_NAMES_INFORMATION buffer does not contain a complete entry header.");
                }

                LittleEndianReader reader = new LittleEndianReader(buffer.Slice(offset));
                uint nextEntryOffset = reader.ReadUInt32();
                uint fileIndex = reader.ReadUInt32();
                uint fileNameLength = reader.ReadUInt32();

                if ((fileNameLength % 2) != 0 || fileNameLength > (uint)(buffer.Length - offset - FixedBodyLength))
                {
                    throw new ProtocolEncodingException("The FILE_NAMES_INFORMATION entry contains an invalid file-name length.");
                }

                entries.Add(new FileNamesInformationEntry
                {
                    FileIndex = fileIndex,
                    FileName = Encoding.Unicode.GetString(buffer.Span.Slice(offset + FixedBodyLength, (int)fileNameLength))
                });

                if (nextEntryOffset == 0)
                {
                    break;
                }

                if (nextEntryOffset < FixedBodyLength || nextEntryOffset > (uint)(buffer.Length - offset))
                {
                    throw new ProtocolEncodingException("The FILE_NAMES_INFORMATION entry contains an invalid next-entry offset.");
                }

                offset += (int)nextEntryOffset;
            }

            return entries.ToArray();
        }

        private string _FileName = string.Empty;
    }
}
