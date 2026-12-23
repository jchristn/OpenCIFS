namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using System.Security.Cryptography;
    using System.Text;

    /// <summary>
    /// Kerberos V5 encryption and checksum profiles for the AES encryption types: aes128-cts-hmac-sha1-96 and
    /// aes256-cts-hmac-sha1-96 (RFC 3962 over the RFC 3961 simplified profile), and aes128-cts-hmac-sha256-128 and
    /// aes256-cts-hmac-sha384-192 (RFC 8009).
    /// </summary>
    /// <remarks>
    /// Pure managed code over <see cref="Aes" />, <see cref="HMACSHA1" />, <see cref="HMACSHA256" />,
    /// <see cref="HMACSHA384" />, and <see cref="Rfc2898DeriveBytes" />; no platform Kerberos library is used, so it is
    /// trim and native AOT compatible. All members are stateless and thread safe.
    /// </remarks>
    public static class KerberosCryptography
    {
        private const int BlockLength = 16;
        private const int ConfounderLength = 16;
        private const int Sha1DefaultIterations = 4096;
        private const int Sha2DefaultIterations = 32768;
        private const byte UsageChecksum = 0x99;
        private const byte UsageEncryption = 0xAA;
        private const byte UsageIntegrity = 0x55;

        /// <summary>
        /// Whether the encryption type is one OpenCIFS implements.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <returns><c>true</c> for the four AES types; otherwise <c>false</c>.</returns>
        public static bool IsSupported(KerberosEncryptionType encryptionType)
        {
            return encryptionType == KerberosEncryptionType.Aes128CtsHmacSha196 ||
                encryptionType == KerberosEncryptionType.Aes256CtsHmacSha196 ||
                encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128 ||
                encryptionType == KerberosEncryptionType.Aes256CtsHmacSha384192;
        }

        /// <summary>
        /// Key length in bytes of an encryption type.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <returns>16 for the AES-128 types, 32 for the AES-256 types.</returns>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static int GetKeyLength(KerberosEncryptionType encryptionType)
        {
            switch (encryptionType)
            {
                case KerberosEncryptionType.Aes128CtsHmacSha196:
                case KerberosEncryptionType.Aes128CtsHmacSha256128:
                    return 16;
                case KerberosEncryptionType.Aes256CtsHmacSha196:
                case KerberosEncryptionType.Aes256CtsHmacSha384192:
                    return 32;
                default:
                    throw new NotSupportedException("Kerberos encryption type " + (int)encryptionType + " is not implemented.");
            }
        }

        /// <summary>
        /// The keyed checksum type (RFC 3961 section 8) that goes with an encryption type: hmac-sha1-96-aes128 (15),
        /// hmac-sha1-96-aes256 (16), hmac-sha256-128-aes128 (19), or hmac-sha384-192-aes256 (20).
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <returns>Checksum type number.</returns>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static int GetChecksumType(KerberosEncryptionType encryptionType)
        {
            switch (encryptionType)
            {
                case KerberosEncryptionType.Aes128CtsHmacSha196:
                    return 15;
                case KerberosEncryptionType.Aes256CtsHmacSha196:
                    return 16;
                case KerberosEncryptionType.Aes128CtsHmacSha256128:
                    return 19;
                case KerberosEncryptionType.Aes256CtsHmacSha384192:
                    return 20;
                default:
                    throw new NotSupportedException("Kerberos encryption type " + (int)encryptionType + " is not implemented.");
            }
        }

        /// <summary>
        /// Derive a long-term key from a password (string-to-key, RFC 3962 section 4 and RFC 8009 section 4).
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="password">Password. Encoded as UTF-8.</param>
        /// <param name="salt">Salt. For a principal with the default salt this is the realm followed by every name
        /// component, without separators (RFC 4120 section 4).</param>
        /// <param name="iterations">PBKDF2 iteration count, or <c>null</c> for the default: 4096 for the SHA-1 types,
        /// 32768 for the SHA-2 types. Minimum 1.</param>
        /// <returns>Key bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="password" /> or <paramref name="salt" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations" /> is less than 1.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static byte[] StringToKey(KerberosEncryptionType encryptionType, string password, string salt, int? iterations = null)
        {
            ArgumentNullException.ThrowIfNull(password);
            ArgumentNullException.ThrowIfNull(salt);
            return StringToKey(encryptionType, password, Encoding.UTF8.GetBytes(salt), iterations);
        }

        /// <summary>
        /// Derive a long-term key from a password and a salt given as bytes (a salt need not be UTF-8, for example a
        /// KDC-supplied PA-ETYPE-INFO2 salt). See <see cref="StringToKey(KerberosEncryptionType, string, string, int?)" />.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="password">Password. Encoded as UTF-8.</param>
        /// <param name="salt">Salt bytes.</param>
        /// <param name="iterations">PBKDF2 iteration count, or <c>null</c> for the default. Minimum 1.</param>
        /// <returns>Key bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="password" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations" /> is less than 1.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static byte[] StringToKey(KerberosEncryptionType encryptionType, string password, ReadOnlySpan<byte> salt, int? iterations = null)
        {
            ArgumentNullException.ThrowIfNull(password);

            if (iterations.HasValue && iterations.Value < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(iterations), "Iterations must be at least 1.");
            }

            int keyLength = GetKeyLength(encryptionType);
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] saltBytes = salt.ToArray();

            try
            {
                if (IsSha1Type(encryptionType))
                {
                    byte[] temporaryKey = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, saltBytes, iterations ?? Sha1DefaultIterations, HashAlgorithmName.SHA1, keyLength);
                    return DeriveRfc3961(temporaryKey, Encoding.ASCII.GetBytes("kerberos"), keyLength);
                }

                string name = encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128 ? "aes128-cts-hmac-sha256-128" : "aes256-cts-hmac-sha384-192";
                byte[] nameBytes = Encoding.ASCII.GetBytes(name);
                byte[] saltPrime = new byte[nameBytes.Length + 1 + saltBytes.Length];
                nameBytes.CopyTo(saltPrime, 0);
                saltBytes.CopyTo(saltPrime, nameBytes.Length + 1);
                HashAlgorithmName hash = encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
                byte[] temporary = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, saltPrime, iterations ?? Sha2DefaultIterations, hash, keyLength);
                return KdfHmacSha2(encryptionType, temporary, Encoding.ASCII.GetBytes("kerberos"), keyLength * 8);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        /// <summary>
        /// Generate a random key of an encryption type (random-to-key is the identity for AES).
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <returns>Key bytes.</returns>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static byte[] GenerateRandomKey(KerberosEncryptionType encryptionType)
        {
            return RandomNumberGenerator.GetBytes(GetKeyLength(encryptionType));
        }

        /// <summary>
        /// Encrypt with a key usage number (RFC 3961 section 3; RFC 3962; RFC 8009 section 5). A random confounder is
        /// prepended and an integrity tag appended.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="key">Base key.</param>
        /// <param name="keyUsage">Key usage number (RFC 4120 section 7.5.1).</param>
        /// <param name="plaintext">Plaintext.</param>
        /// <returns>Ciphertext followed by the integrity tag.</returns>
        /// <exception cref="ArgumentException">The key length does not match the encryption type.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static byte[] Encrypt(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, ReadOnlySpan<byte> plaintext)
        {
            return Encrypt(encryptionType, key, keyUsage, plaintext, RandomNumberGenerator.GetBytes(ConfounderLength));
        }

        /// <summary>
        /// Decrypt with a key usage number and verify the integrity tag.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="key">Base key.</param>
        /// <param name="keyUsage">Key usage number (RFC 4120 section 7.5.1).</param>
        /// <param name="ciphertext">Ciphertext followed by the integrity tag.</param>
        /// <param name="plaintext">The plaintext without the confounder when the tag verifies; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> when the ciphertext is long enough and the integrity tag verifies.</returns>
        /// <exception cref="ArgumentException">The key length does not match the encryption type.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static bool TryDecrypt(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, ReadOnlySpan<byte> ciphertext, out byte[]? plaintext)
        {
            plaintext = null;
            ValidateKey(encryptionType, key);
            int tagLength = GetTagLength(encryptionType);

            if (ciphertext.Length < ConfounderLength + tagLength)
            {
                return false;
            }

            byte[] encryptionKey = DeriveUsageKey(encryptionType, key, keyUsage, UsageEncryption);
            byte[] integrityKey = DeriveUsageKey(encryptionType, key, keyUsage, UsageIntegrity);

            try
            {
                ReadOnlySpan<byte> body = ciphertext.Slice(0, ciphertext.Length - tagLength);
                ReadOnlySpan<byte> tag = ciphertext.Slice(ciphertext.Length - tagLength);
                byte[] decrypted = AesCtsDecrypt(encryptionKey, body);
                byte[] expectedTag = IsSha1Type(encryptionType)
                    ? Truncate(HMACSHA1.HashData(integrityKey, decrypted), tagLength)
                    : ComputeSha2Tag(encryptionType, integrityKey, body, tagLength);

                if (!CryptographicOperations.FixedTimeEquals(expectedTag, tag))
                {
                    CryptographicOperations.ZeroMemory(decrypted);
                    return false;
                }

                plaintext = decrypted.AsSpan(ConfounderLength).ToArray();
                CryptographicOperations.ZeroMemory(decrypted);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
                CryptographicOperations.ZeroMemory(integrityKey);
            }
        }

        /// <summary>
        /// Compute the keyed checksum of an encryption type's checksum profile (RFC 3961 section 5.3, RFC 3962,
        /// RFC 8009 section 5): HMAC-SHA1 truncated to 96 bits for the SHA-1 types, HMAC-SHA256 truncated to 128 bits
        /// or HMAC-SHA384 truncated to 192 bits for the SHA-2 types, keyed with the checksum key of the usage number.
        /// </summary>
        /// <param name="encryptionType">Encryption type of the key.</param>
        /// <param name="key">Base key.</param>
        /// <param name="keyUsage">Key usage number.</param>
        /// <param name="data">Data to checksum.</param>
        /// <returns>Checksum bytes.</returns>
        /// <exception cref="ArgumentException">The key length does not match the encryption type.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static byte[] ComputeChecksum(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, ReadOnlySpan<byte> data)
        {
            ValidateKey(encryptionType, key);
            byte[] checksumKey = DeriveUsageKey(encryptionType, key, keyUsage, UsageChecksum);

            try
            {
                int tagLength = GetTagLength(encryptionType);

                switch (encryptionType)
                {
                    case KerberosEncryptionType.Aes128CtsHmacSha256128:
                        return Truncate(HMACSHA256.HashData(checksumKey, data), tagLength);
                    case KerberosEncryptionType.Aes256CtsHmacSha384192:
                        return Truncate(HMACSHA384.HashData(checksumKey, data), tagLength);
                    default:
                        return Truncate(HMACSHA1.HashData(checksumKey, data), tagLength);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(checksumKey);
            }
        }

        /// <summary>
        /// Verify a keyed checksum in constant time. See <see cref="ComputeChecksum" />.
        /// </summary>
        /// <param name="encryptionType">Encryption type of the key.</param>
        /// <param name="key">Base key.</param>
        /// <param name="keyUsage">Key usage number.</param>
        /// <param name="data">Data the checksum covers.</param>
        /// <param name="checksum">Checksum to verify.</param>
        /// <returns><c>true</c> when the checksum verifies.</returns>
        /// <exception cref="ArgumentException">The key length does not match the encryption type.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static bool VerifyChecksum(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum)
        {
            byte[] expected = ComputeChecksum(encryptionType, key, keyUsage, data);
            return CryptographicOperations.FixedTimeEquals(expected, checksum);
        }

        /// <summary>
        /// The n-fold operation of RFC 3961 section 5.1.
        /// </summary>
        /// <param name="input">Input bytes. Not empty.</param>
        /// <param name="outputLength">Output length in bytes. At least 1.</param>
        /// <returns>Folded bytes.</returns>
        /// <exception cref="ArgumentException"><paramref name="input" /> is empty.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength" /> is less than 1.</exception>
        public static byte[] NFold(ReadOnlySpan<byte> input, int outputLength)
        {
            if (input.Length == 0)
            {
                throw new ArgumentException("Input cannot be empty.", nameof(input));
            }

            if (outputLength < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), "OutputLength must be at least 1.");
            }

            int inBytes = input.Length;
            int lcm = outputLength / Gcd(outputLength, inBytes) * inBytes;
            byte[] output = new byte[outputLength];
            int carry = 0;

            for (int index = lcm - 1; index >= 0; index--)
            {
                int msbit = (((inBytes << 3) - 1) + (((inBytes << 3) + 13) * (index / inBytes)) + ((inBytes - (index % inBytes)) << 3)) % (inBytes << 3);
                int value = ((input[((inBytes - 1) - (msbit >> 3)) % inBytes] << 8) | input[(inBytes - (msbit >> 3)) % inBytes]) >> ((msbit & 7) + 1);
                carry += (value & 0xFF) + output[index % outputLength];
                output[index % outputLength] = (byte)(carry & 0xFF);
                carry >>= 8;
            }

            if (carry != 0)
            {
                for (int index = outputLength - 1; index >= 0; index--)
                {
                    carry += output[index];
                    output[index] = (byte)(carry & 0xFF);
                    carry >>= 8;
                }
            }

            return output;
        }

        internal static byte[] Encrypt(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> confounder)
        {
            ValidateKey(encryptionType, key);
            int tagLength = GetTagLength(encryptionType);
            byte[] encryptionKey = DeriveUsageKey(encryptionType, key, keyUsage, UsageEncryption);
            byte[] integrityKey = DeriveUsageKey(encryptionType, key, keyUsage, UsageIntegrity);
            byte[] combined = new byte[ConfounderLength + plaintext.Length];

            try
            {
                confounder.Slice(0, ConfounderLength).CopyTo(combined);
                plaintext.CopyTo(combined.AsSpan(ConfounderLength));
                byte[] body = AesCtsEncrypt(encryptionKey, combined);
                byte[] tag = IsSha1Type(encryptionType)
                    ? Truncate(HMACSHA1.HashData(integrityKey, combined), tagLength)
                    : ComputeSha2Tag(encryptionType, integrityKey, body, tagLength);
                byte[] output = new byte[body.Length + tag.Length];
                body.CopyTo(output, 0);
                tag.CopyTo(output, body.Length);
                return output;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combined);
                CryptographicOperations.ZeroMemory(encryptionKey);
                CryptographicOperations.ZeroMemory(integrityKey);
            }
        }

        private static bool IsSha1Type(KerberosEncryptionType encryptionType)
        {
            return encryptionType == KerberosEncryptionType.Aes128CtsHmacSha196 || encryptionType == KerberosEncryptionType.Aes256CtsHmacSha196;
        }

        private static int GetTagLength(KerberosEncryptionType encryptionType)
        {
            switch (encryptionType)
            {
                case KerberosEncryptionType.Aes128CtsHmacSha196:
                case KerberosEncryptionType.Aes256CtsHmacSha196:
                    return 12;
                case KerberosEncryptionType.Aes128CtsHmacSha256128:
                    return 16;
                case KerberosEncryptionType.Aes256CtsHmacSha384192:
                    return 24;
                default:
                    throw new NotSupportedException("Kerberos encryption type " + (int)encryptionType + " is not implemented.");
            }
        }

        private static void ValidateKey(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key)
        {
            int expected = GetKeyLength(encryptionType);

            if (key.Length != expected)
            {
                throw new ArgumentException("A " + encryptionType + " key is " + expected + " bytes; " + key.Length + " were supplied.", nameof(key));
            }
        }

        private static byte[] DeriveUsageKey(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, int keyUsage, byte purpose)
        {
            byte[] constant = new byte[5];
            BinaryPrimitives.WriteInt32BigEndian(constant, keyUsage);
            constant[4] = purpose;

            if (IsSha1Type(encryptionType))
            {
                return DeriveRfc3961(key, constant, key.Length);
            }

            // RFC 8009 section 5: Ke is 128 or 256 bits; Ki and Kc are 128 bits (aes128) or 192 bits (aes256).
            int bits = purpose == UsageEncryption
                ? key.Length * 8
                : encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128 ? 128 : 192;
            return KdfHmacSha2(encryptionType, key, constant, bits);
        }

        private static byte[] DeriveRfc3961(ReadOnlySpan<byte> key, ReadOnlySpan<byte> constant, int keyLength)
        {
            // RFC 3961 section 5.1: DR(Key, Constant) = k-truncate(E(Key, n-fold(Constant)) || E(Key, previous) ...);
            // random-to-key is the identity for AES (RFC 3962 section 6).
            byte[] block = constant.Length == BlockLength ? constant.ToArray() : NFold(constant, BlockLength);
            byte[] output = new byte[keyLength];
            int written = 0;

            using (Aes aes = Aes.Create())
            {
                aes.Key = key.ToArray();

                while (written < keyLength)
                {
                    block = aes.EncryptEcb(block, PaddingMode.None);
                    int count = Math.Min(BlockLength, keyLength - written);
                    Buffer.BlockCopy(block, 0, output, written, count);
                    written += count;
                }
            }

            return output;
        }

        private static byte[] KdfHmacSha2(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, int bits)
        {
            // RFC 8009 section 3: K1 = HMAC-SHA-256/384(key, 0x00000001 | label | 0x00 | k), truncated to k bits.
            byte[] input = new byte[4 + label.Length + 1 + 4];
            BinaryPrimitives.WriteInt32BigEndian(input, 1);
            label.CopyTo(input.AsSpan(4));
            BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(4 + label.Length + 1), bits);
            byte[] mac = encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128
                ? HMACSHA256.HashData(key, input)
                : HMACSHA384.HashData(key, input);
            return Truncate(mac, bits / 8);
        }

        private static byte[] ComputeSha2Tag(KerberosEncryptionType encryptionType, ReadOnlySpan<byte> integrityKey, ReadOnlySpan<byte> ciphertext, int tagLength)
        {
            // RFC 8009 section 5: H = HMAC(Ki, IV | C) with a zero cipher state as IV.
            byte[] input = new byte[BlockLength + ciphertext.Length];
            ciphertext.CopyTo(input.AsSpan(BlockLength));
            byte[] mac = encryptionType == KerberosEncryptionType.Aes128CtsHmacSha256128
                ? HMACSHA256.HashData(integrityKey, input)
                : HMACSHA384.HashData(integrityKey, input);
            return Truncate(mac, tagLength);
        }

        private static byte[] AesCtsEncrypt(byte[] key, ReadOnlySpan<byte> plaintext)
        {
            // RFC 3962 section 5: CBC with ciphertext stealing (the last two blocks swapped) and a zero IV; one block is
            // plain CBC. The plaintext always holds the 16-byte confounder, so it is never shorter than one block.
            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                byte[] iv = new byte[BlockLength];

                if (plaintext.Length == BlockLength)
                {
                    return aes.EncryptCbc(plaintext, iv, PaddingMode.None);
                }

                int blocks = (plaintext.Length + BlockLength - 1) / BlockLength;
                int lastLength = plaintext.Length - ((blocks - 1) * BlockLength);
                byte[] padded = new byte[blocks * BlockLength];
                plaintext.CopyTo(padded);
                byte[] cbc = aes.EncryptCbc(padded, iv, PaddingMode.None);
                byte[] output = new byte[plaintext.Length];
                int prefix = (blocks - 2) * BlockLength;
                Buffer.BlockCopy(cbc, 0, output, 0, prefix);
                Buffer.BlockCopy(cbc, (blocks - 1) * BlockLength, output, prefix, BlockLength);
                Buffer.BlockCopy(cbc, (blocks - 2) * BlockLength, output, prefix + BlockLength, lastLength);
                return output;
            }
        }

        private static byte[] AesCtsDecrypt(byte[] key, ReadOnlySpan<byte> ciphertext)
        {
            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                byte[] iv = new byte[BlockLength];

                if (ciphertext.Length == BlockLength)
                {
                    return aes.DecryptCbc(ciphertext, iv, PaddingMode.None);
                }

                int blocks = (ciphertext.Length + BlockLength - 1) / BlockLength;
                int lastLength = ciphertext.Length - ((blocks - 1) * BlockLength);
                int prefix = (blocks - 2) * BlockLength;
                ReadOnlySpan<byte> penultimate = ciphertext.Slice(prefix, BlockLength);
                ReadOnlySpan<byte> last = ciphertext.Slice(prefix + BlockLength, lastLength);

                // Decrypting the stolen block gives the zero-padded last plaintext block XOR the full final CBC block,
                // whose tail is therefore recovered from it; the CBC ciphertext is then rebuilt and decrypted.
                byte[] decryptedPenultimate = aes.DecryptEcb(penultimate, PaddingMode.None);
                byte[] cbc = new byte[blocks * BlockLength];
                ciphertext.Slice(0, prefix).CopyTo(cbc);
                last.CopyTo(cbc.AsSpan(prefix));
                Buffer.BlockCopy(decryptedPenultimate, lastLength, cbc, prefix + lastLength, BlockLength - lastLength);
                penultimate.CopyTo(cbc.AsSpan(prefix + BlockLength));
                byte[] plaintext = aes.DecryptCbc(cbc, iv, PaddingMode.None);
                return plaintext.AsSpan(0, ciphertext.Length).ToArray();
            }
        }

        private static byte[] Truncate(byte[] value, int length)
        {
            return value.Length == length ? value : value.AsSpan(0, length).ToArray();
        }

        private static int Gcd(int a, int b)
        {
            while (b != 0)
            {
                int t = a % b;
                a = b;
                b = t;
            }

            return a;
        }
    }
}
