namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;

    /// <summary>
    /// Reads MIT FILE credential caches (versions 0x0503 and 0x0504, the format <c>kinit</c> writes) so a client can
    /// use service tickets obtained outside the library.
    /// </summary>
    /// <remarks>Stateless and thread safe. Configuration entries (realm <c>X-CACHECONF:</c>) are skipped.</remarks>
    public static class KerberosCredentialCache
    {
        private const string ConfigurationRealm = "X-CACHECONF:";

        /// <summary>
        /// Read a credential cache file.
        /// </summary>
        /// <param name="path">Path, with or without a <c>FILE:</c> prefix.</param>
        /// <returns>Credentials in file order.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="path" /> is null.</exception>
        /// <exception cref="IOException">The file cannot be read.</exception>
        /// <exception cref="InvalidDataException">The file is not a version 3 or 4 credential cache.</exception>
        public static IReadOnlyList<KerberosCredential> ReadFile(string path)
        {
            ArgumentNullException.ThrowIfNull(path);
            string filePath = path.StartsWith("FILE:", StringComparison.Ordinal) ? path.Substring(5) : path;
            return Read(File.ReadAllBytes(filePath));
        }

        /// <summary>
        /// Parse credential cache bytes.
        /// </summary>
        /// <param name="data">Cache bytes.</param>
        /// <returns>Credentials in file order.</returns>
        /// <exception cref="InvalidDataException">The bytes are not a version 3 or 4 credential cache.</exception>
        public static IReadOnlyList<KerberosCredential> Read(ReadOnlySpan<byte> data)
        {
            if (data.Length < 2 || data[0] != 0x05 || (data[1] != 0x03 && data[1] != 0x04))
            {
                throw new InvalidDataException("The data is not an MIT credential cache of version 0x0503 or 0x0504.");
            }

            int offset = 2;

            if (data[1] == 0x04)
            {
                int headerLength = ReadUInt16(data, ref offset);
                Skip(data, ref offset, headerLength);
            }

            ReadPrincipal(data, ref offset, out string _, out KerberosPrincipalName _);
            List<KerberosCredential> credentials = new List<KerberosCredential>();

            while (offset < data.Length)
            {
                ReadPrincipal(data, ref offset, out string clientRealm, out KerberosPrincipalName clientName);
                ReadPrincipal(data, ref offset, out string serverRealm, out KerberosPrincipalName serverName);
                int keyType = ReadUInt16(data, ref offset);
                byte[] keyValue = ReadCounted(data, ref offset);
                uint authTime = ReadUInt32(data, ref offset);
                uint startTime = ReadUInt32(data, ref offset);
                uint endTime = ReadUInt32(data, ref offset);
                ReadUInt32(data, ref offset);
                Skip(data, ref offset, 1);
                ReadUInt32(data, ref offset);
                uint addressCount = ReadUInt32(data, ref offset);

                for (uint index = 0; index < addressCount; index++)
                {
                    ReadUInt16(data, ref offset);
                    ReadCounted(data, ref offset);
                }

                uint authorizationCount = ReadUInt32(data, ref offset);

                for (uint index = 0; index < authorizationCount; index++)
                {
                    ReadUInt16(data, ref offset);
                    ReadCounted(data, ref offset);
                }

                byte[] ticket = ReadCounted(data, ref offset);
                ReadCounted(data, ref offset);

                if (string.Equals(serverRealm, ConfigurationRealm, StringComparison.Ordinal) || ticket.Length == 0)
                {
                    continue;
                }

                KerberosEncryptionType type = (KerberosEncryptionType)keyType;

                if (KerberosCryptography.IsSupported(type) && keyValue.Length != KerberosCryptography.GetKeyLength(type))
                {
                    throw new InvalidDataException("A credential cache " + type + " session key has " + keyValue.Length + " bytes.");
                }

                credentials.Add(new KerberosCredential(
                    clientRealm,
                    clientName,
                    serverRealm,
                    serverName,
                    ticket,
                    new KerberosKey(type, keyValue),
                    DateTimeOffset.FromUnixTimeSeconds(authTime),
                    DateTimeOffset.FromUnixTimeSeconds(startTime == 0 ? authTime : startTime),
                    DateTimeOffset.FromUnixTimeSeconds(endTime)));
            }

            return credentials;
        }

        /// <summary>
        /// Find the newest credential for a service principal.
        /// </summary>
        /// <param name="credentials">Credentials, for example from <see cref="ReadFile" />.</param>
        /// <param name="serverName">Service principal name, for example <c>cifs/host.example.test</c>.</param>
        /// <param name="serverRealm">Service realm, or <c>null</c> for any realm.</param>
        /// <returns>The credential with the latest end time, or <c>null</c> when none matches.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="credentials" /> or <paramref name="serverName" /> is null.</exception>
        public static KerberosCredential? FindServiceCredential(IReadOnlyList<KerberosCredential> credentials, KerberosPrincipalName serverName, string? serverRealm = null)
        {
            ArgumentNullException.ThrowIfNull(credentials);
            ArgumentNullException.ThrowIfNull(serverName);
            KerberosCredential? best = null;

            for (int index = 0; index < credentials.Count; index++)
            {
                KerberosCredential candidate = credentials[index];

                if (!candidate.ServerName.ComponentsEqual(serverName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (serverRealm != null && !string.Equals(candidate.ServerRealm, serverRealm, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (best == null || candidate.EndTime > best.EndTime)
                {
                    best = candidate;
                }
            }

            return best;
        }

        private static void ReadPrincipal(ReadOnlySpan<byte> data, ref int offset, out string realm, out KerberosPrincipalName name)
        {
            int nameType = (int)ReadUInt32(data, ref offset);
            uint count = ReadUInt32(data, ref offset);

            if (count > 64)
            {
                throw new InvalidDataException("A credential cache principal has " + count + " components.");
            }

            realm = Encoding.UTF8.GetString(ReadCounted(data, ref offset));
            string[] components = new string[count];

            for (uint index = 0; index < count; index++)
            {
                components[index] = Encoding.UTF8.GetString(ReadCounted(data, ref offset));
            }

            name = count == 0
                ? new KerberosPrincipalName(nameType, new string[] { string.Empty })
                : new KerberosPrincipalName(nameType, components);
        }

        private static byte[] ReadCounted(ReadOnlySpan<byte> data, ref int offset)
        {
            uint length = ReadUInt32(data, ref offset);

            if (length > (uint)(data.Length - offset))
            {
                throw new InvalidDataException("A credential cache field runs past the end of the data.");
            }

            byte[] value = data.Slice(offset, (int)length).ToArray();
            offset += (int)length;
            return value;
        }

        private static ushort ReadUInt16(ReadOnlySpan<byte> data, ref int offset)
        {
            if (offset + 2 > data.Length)
            {
                throw new InvalidDataException("The credential cache is truncated.");
            }

            ushort value = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
            offset += 2;
            return value;
        }

        private static uint ReadUInt32(ReadOnlySpan<byte> data, ref int offset)
        {
            if (offset + 4 > data.Length)
            {
                throw new InvalidDataException("The credential cache is truncated.");
            }

            uint value = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
            offset += 4;
            return value;
        }

        private static void Skip(ReadOnlySpan<byte> data, ref int offset, int count)
        {
            if (count > data.Length - offset)
            {
                throw new InvalidDataException("The credential cache is truncated.");
            }

            offset += count;
        }
    }
}
