namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;

    /// <summary>
    /// Reads and writes keytab files in the MIT format (versions 0x0501 and 0x0502), the format <c>kadmin ktadd</c>,
    /// <c>ktutil</c>, and Samba write.
    /// </summary>
    /// <remarks>Stateless and thread safe.</remarks>
    public static class KerberosKeytab
    {
        /// <summary>
        /// Read a keytab file.
        /// </summary>
        /// <param name="path">File path.</param>
        /// <returns>Entries in file order. Holes (deleted entries) are skipped.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="path" /> is null.</exception>
        /// <exception cref="IOException">The file cannot be read.</exception>
        /// <exception cref="InvalidDataException">The file is not a keytab.</exception>
        public static IReadOnlyList<KerberosKeytabEntry> ReadFile(string path)
        {
            ArgumentNullException.ThrowIfNull(path);
            return Read(File.ReadAllBytes(path));
        }

        /// <summary>
        /// Parse keytab bytes.
        /// </summary>
        /// <param name="data">Keytab bytes.</param>
        /// <returns>Entries in file order. Holes (deleted entries) are skipped.</returns>
        /// <exception cref="InvalidDataException">The bytes are not a keytab.</exception>
        public static IReadOnlyList<KerberosKeytabEntry> Read(ReadOnlySpan<byte> data)
        {
            if (data.Length < 2 || data[0] != 0x05 || (data[1] != 0x01 && data[1] != 0x02))
            {
                throw new InvalidDataException("The data is not an MIT keytab (version 0x0501 or 0x0502).");
            }

            bool isVersion1 = data[1] == 0x01;
            List<KerberosKeytabEntry> entries = new List<KerberosKeytabEntry>();
            int offset = 2;

            while (offset + 4 <= data.Length)
            {
                int size = ReadInt32(data, offset, isVersion1);
                offset += 4;

                if (size == 0)
                {
                    break;
                }

                int length = size < 0 ? -size : size;

                if (length > data.Length - offset)
                {
                    throw new InvalidDataException("A keytab entry runs past the end of the data.");
                }

                if (size > 0)
                {
                    entries.Add(ReadEntry(data.Slice(offset, length), isVersion1));
                }

                offset += length;
            }

            return entries;
        }

        /// <summary>
        /// Write entries as a version 0x0502 keytab.
        /// </summary>
        /// <param name="entries">Entries.</param>
        /// <returns>Keytab bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="entries" /> is null.</exception>
        public static byte[] Write(IReadOnlyList<KerberosKeytabEntry> entries)
        {
            ArgumentNullException.ThrowIfNull(entries);
            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteByte(0x05);
                stream.WriteByte(0x02);
                Span<byte> size = stackalloc byte[4];

                for (int index = 0; index < entries.Count; index++)
                {
                    byte[] record = WriteEntry(entries[index]);
                    BinaryPrimitives.WriteInt32BigEndian(size, record.Length);
                    stream.Write(size);
                    stream.Write(record, 0, record.Length);
                }

                return stream.ToArray();
            }
        }

        private static KerberosKeytabEntry ReadEntry(ReadOnlySpan<byte> record, bool isVersion1)
        {
            int offset = 0;
            int componentCount = ReadUInt16(record, ref offset, isVersion1);

            if (isVersion1)
            {
                // Version 1 counts the realm among the components.
                componentCount--;
            }

            if (componentCount < 1)
            {
                throw new InvalidDataException("A keytab entry has no principal components.");
            }

            string realm = ReadCountedString(record, ref offset, isVersion1);
            string[] components = new string[componentCount];

            for (int index = 0; index < componentCount; index++)
            {
                components[index] = ReadCountedString(record, ref offset, isVersion1);
            }

            int nameType = KerberosPrincipalName.NamePrincipal;

            if (!isVersion1)
            {
                nameType = (int)ReadUInt32(record, ref offset, isVersion1);
            }

            uint timestamp = ReadUInt32(record, ref offset, isVersion1);
            uint keyVersion = ReadByte(record, ref offset);
            int encryptionType = ReadUInt16(record, ref offset, isVersion1);
            int keyLength = ReadUInt16(record, ref offset, isVersion1);

            if (keyLength > record.Length - offset)
            {
                throw new InvalidDataException("A keytab key runs past the end of its entry.");
            }

            byte[] keyValue = record.Slice(offset, keyLength).ToArray();
            offset += keyLength;

            // The 32-bit key version follows when present; a non-zero value supersedes the 8-bit one.
            if (record.Length - offset >= 4)
            {
                uint wideVersion = ReadUInt32(record, ref offset, isVersion1);

                if (wideVersion != 0)
                {
                    keyVersion = wideVersion;
                }
            }

            KerberosEncryptionType type = (KerberosEncryptionType)encryptionType;
            KerberosKey key = KerberosCryptography.IsSupported(type) && keyValue.Length != KerberosCryptography.GetKeyLength(type)
                ? throw new InvalidDataException("A keytab " + type + " key has " + keyValue.Length + " bytes.")
                : new KerberosKey(type, keyValue, keyVersion);
            return new KerberosKeytabEntry(realm, new KerberosPrincipalName(nameType, components), key, DateTimeOffset.FromUnixTimeSeconds(timestamp));
        }

        private static byte[] WriteEntry(KerberosKeytabEntry entry)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                WriteUInt16(stream, (ushort)entry.Principal.Components.Count);
                WriteCountedString(stream, entry.Realm);

                for (int index = 0; index < entry.Principal.Components.Count; index++)
                {
                    WriteCountedString(stream, entry.Principal.Components[index]);
                }

                WriteUInt32(stream, (uint)entry.Principal.NameType);
                WriteUInt32(stream, (uint)Math.Clamp(entry.Timestamp.ToUnixTimeSeconds(), 0, uint.MaxValue));
                uint version = entry.Key.KeyVersionNumber ?? 0;
                stream.WriteByte((byte)(version & 0xFF));
                WriteUInt16(stream, (ushort)entry.Key.EncryptionType);
                byte[] keyValue = entry.Key.CopyKeyValue();
                WriteUInt16(stream, (ushort)keyValue.Length);
                stream.Write(keyValue, 0, keyValue.Length);
                WriteUInt32(stream, version);
                return stream.ToArray();
            }
        }

        private static int ReadInt32(ReadOnlySpan<byte> data, int offset, bool littleEndian)
        {
            // Version 0x0501 uses the writer's byte order; every host it is read on in practice is little-endian.
            return littleEndian ? BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4)) : BinaryPrimitives.ReadInt32BigEndian(data.Slice(offset, 4));
        }

        private static byte ReadByte(ReadOnlySpan<byte> record, ref int offset)
        {
            if (offset + 1 > record.Length)
            {
                throw new InvalidDataException("A keytab entry is truncated.");
            }

            return record[offset++];
        }

        private static ushort ReadUInt16(ReadOnlySpan<byte> record, ref int offset, bool littleEndian)
        {
            if (offset + 2 > record.Length)
            {
                throw new InvalidDataException("A keytab entry is truncated.");
            }

            ushort value = littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(record.Slice(offset, 2)) : BinaryPrimitives.ReadUInt16BigEndian(record.Slice(offset, 2));
            offset += 2;
            return value;
        }

        private static uint ReadUInt32(ReadOnlySpan<byte> record, ref int offset, bool littleEndian)
        {
            if (offset + 4 > record.Length)
            {
                throw new InvalidDataException("A keytab entry is truncated.");
            }

            uint value = littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(offset, 4)) : BinaryPrimitives.ReadUInt32BigEndian(record.Slice(offset, 4));
            offset += 4;
            return value;
        }

        private static string ReadCountedString(ReadOnlySpan<byte> record, ref int offset, bool littleEndian)
        {
            int length = ReadUInt16(record, ref offset, littleEndian);

            if (length > record.Length - offset)
            {
                throw new InvalidDataException("A keytab string runs past the end of its entry.");
            }

            string value = Encoding.UTF8.GetString(record.Slice(offset, length));
            offset += length;
            return value;
        }

        private static void WriteUInt16(Stream stream, ushort value)
        {
            Span<byte> buffer = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(buffer, value);
            stream.Write(buffer);
        }

        private static void WriteUInt32(Stream stream, uint value)
        {
            Span<byte> buffer = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buffer, value);
            stream.Write(buffer);
        }

        private static void WriteCountedString(Stream stream, string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            WriteUInt16(stream, (ushort)bytes.Length);
            stream.Write(bytes, 0, bytes.Length);
        }
    }
}
