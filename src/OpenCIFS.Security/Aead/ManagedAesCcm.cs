namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using System.Security.Cryptography;

    /// <summary>
    /// Portable AES-CCM (RFC 3610, NIST SP 800-38C) built on the AES block primitive, used where the platform
    /// does not provide <see cref="AesCcm" /> (for example macOS).
    /// </summary>
    internal static class ManagedAesCcm
    {
        private const int BlockSize = 16;

        internal static void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
        {
            ValidateParameters(nonce, plaintext.Length, ciphertext.Length, tag.Length);

            using Aes aes = Aes.Create();
            aes.Key = key.ToArray();
            byte[] mac = ComputeCbcMac(aes, nonce, plaintext, associatedData, tag.Length);
            byte[] keyStream = ComputeKeyStream(aes, nonce, plaintext.Length);

            for (int index = 0; index < plaintext.Length; index++)
            {
                ciphertext[index] = (byte)(plaintext[index] ^ keyStream[BlockSize + index]);
            }

            for (int index = 0; index < tag.Length; index++)
            {
                tag[index] = (byte)(mac[index] ^ keyStream[index]);
            }

            CryptographicOperations.ZeroMemory(mac);
            CryptographicOperations.ZeroMemory(keyStream);
        }

        internal static void Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
        {
            ValidateParameters(nonce, ciphertext.Length, plaintext.Length, tag.Length);

            using Aes aes = Aes.Create();
            aes.Key = key.ToArray();
            byte[] keyStream = ComputeKeyStream(aes, nonce, ciphertext.Length);
            byte[] decrypted = new byte[ciphertext.Length];

            for (int index = 0; index < ciphertext.Length; index++)
            {
                decrypted[index] = (byte)(ciphertext[index] ^ keyStream[BlockSize + index]);
            }

            byte[] mac = ComputeCbcMac(aes, nonce, decrypted, associatedData, tag.Length);
            byte[] expectedTag = new byte[tag.Length];

            for (int index = 0; index < tag.Length; index++)
            {
                expectedTag[index] = (byte)(mac[index] ^ keyStream[index]);
            }

            bool valid = CryptographicOperations.FixedTimeEquals(expectedTag, tag);
            CryptographicOperations.ZeroMemory(mac);
            CryptographicOperations.ZeroMemory(keyStream);

            if (!valid)
            {
                CryptographicOperations.ZeroMemory(decrypted);
                throw new AuthenticationTagMismatchException("The AES-CCM authentication tag did not verify.");
            }

            decrypted.CopyTo(plaintext);
            CryptographicOperations.ZeroMemory(decrypted);
        }

        private static void ValidateParameters(ReadOnlySpan<byte> nonce, int inputLength, int outputLength, int tagLength)
        {
            if (nonce.Length < 7 || nonce.Length > 13)
            {
                throw new ArgumentException("The AES-CCM nonce must be between 7 and 13 bytes.", nameof(nonce));
            }

            if (tagLength < 4 || tagLength > 16 || (tagLength % 2) != 0)
            {
                throw new ArgumentException("The AES-CCM tag must be an even length between 4 and 16 bytes.", nameof(tagLength));
            }

            if (inputLength != outputLength)
            {
                throw new ArgumentException("The AES-CCM input and output buffers must be the same length.", nameof(outputLength));
            }

            int lengthFieldSize = 15 - nonce.Length;

            if (lengthFieldSize < 8 && (ulong)inputLength >= (1UL << (8 * lengthFieldSize)))
            {
                throw new ArgumentException("The AES-CCM message is too long for the nonce length.", nameof(inputLength));
            }
        }

        private static byte[] ComputeCbcMac(Aes aes, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> message, ReadOnlySpan<byte> associatedData, int tagLength)
        {
            int lengthFieldSize = 15 - nonce.Length;
            int associatedHeaderLength = associatedData.Length == 0
                ? 0
                : (associatedData.Length < 0xFF00 ? 2 : 6);
            int associatedBlockLength = RoundUp(associatedHeaderLength + associatedData.Length);
            int messageBlockLength = RoundUp(message.Length);
            byte[] input = new byte[BlockSize + associatedBlockLength + messageBlockLength];

            input[0] = (byte)((associatedData.Length != 0 ? 0x40 : 0x00) | (((tagLength - 2) / 2) << 3) | (lengthFieldSize - 1));
            nonce.CopyTo(input.AsSpan(1, nonce.Length));
            WriteBigEndianLength(input.AsSpan(1 + nonce.Length, lengthFieldSize), message.Length);

            int offset = BlockSize;

            if (associatedData.Length != 0)
            {
                if (associatedHeaderLength == 2)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset, 2), (ushort)associatedData.Length);
                }
                else
                {
                    input[offset] = 0xFF;
                    input[offset + 1] = 0xFE;
                    BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(offset + 2, 4), (uint)associatedData.Length);
                }

                associatedData.CopyTo(input.AsSpan(offset + associatedHeaderLength));
                offset += associatedBlockLength;
            }

            message.CopyTo(input.AsSpan(offset));
            byte[] cbc = aes.EncryptCbc(input, new byte[BlockSize], PaddingMode.None);
            byte[] mac = new byte[BlockSize];
            Buffer.BlockCopy(cbc, cbc.Length - BlockSize, mac, 0, BlockSize);
            CryptographicOperations.ZeroMemory(cbc);
            CryptographicOperations.ZeroMemory(input);
            return mac;
        }

        private static byte[] ComputeKeyStream(Aes aes, ReadOnlySpan<byte> nonce, int messageLength)
        {
            int lengthFieldSize = 15 - nonce.Length;
            int blockCount = 1 + (RoundUp(messageLength) / BlockSize);
            byte[] counters = new byte[blockCount * BlockSize];

            for (int block = 0; block < blockCount; block++)
            {
                Span<byte> counter = counters.AsSpan(block * BlockSize, BlockSize);
                counter[0] = (byte)(lengthFieldSize - 1);
                nonce.CopyTo(counter.Slice(1, nonce.Length));
                WriteBigEndianLength(counter.Slice(1 + nonce.Length, lengthFieldSize), block);
            }

            return aes.EncryptEcb(counters, PaddingMode.None);
        }

        private static void WriteBigEndianLength(Span<byte> destination, int value)
        {
            ulong remaining = (ulong)value;

            for (int index = destination.Length - 1; index >= 0; index--)
            {
                destination[index] = (byte)(remaining & 0xFF);
                remaining >>= 8;
            }
        }

        private static int RoundUp(int value)
        {
            int remainder = value % BlockSize;
            return remainder == 0 ? value : value + (BlockSize - remainder);
        }
    }
}
