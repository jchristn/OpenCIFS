namespace OpenCIFS.Security
{
    using System.Buffers.Binary;
    using System.Security.Cryptography;

    /// <summary>
    /// Portable AES-GCM (NIST SP 800-38D) built on the AES block primitive, used where the platform does not provide
    /// <see cref="AesGcm" />. Supports the 96-bit IV form only, which is the form SMB 3.1.1 uses ([MS-SMB2] 3.1.4.3).
    /// The GHASH multiplication runs in constant time (no table lookups, no data-dependent branches).
    /// </summary>
    internal static class ManagedAesGcm
    {
        private const int BlockSize = 16;
        private const int NonceSize = 12;

        internal static void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
        {
            ValidateParameters(nonce, plaintext.Length, ciphertext.Length, tag.Length);

            using Aes aes = Aes.Create();
            aes.Key = key.ToArray();
            byte[] hashSubkey = aes.EncryptEcb(new byte[BlockSize], PaddingMode.None);
            byte[] keyStream = ComputeKeyStream(aes, nonce, plaintext.Length);

            for (int index = 0; index < plaintext.Length; index++)
            {
                ciphertext[index] = (byte)(plaintext[index] ^ keyStream[BlockSize + index]);
            }

            byte[] fullTag = ComputeGhash(hashSubkey, associatedData, ciphertext);

            for (int index = 0; index < BlockSize; index++)
            {
                fullTag[index] ^= keyStream[index];
            }

            fullTag.AsSpan(0, tag.Length).CopyTo(tag);
            CryptographicOperations.ZeroMemory(fullTag);
            CryptographicOperations.ZeroMemory(keyStream);
            CryptographicOperations.ZeroMemory(hashSubkey);
        }

        internal static void Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
        {
            ValidateParameters(nonce, ciphertext.Length, plaintext.Length, tag.Length);

            using Aes aes = Aes.Create();
            aes.Key = key.ToArray();
            byte[] hashSubkey = aes.EncryptEcb(new byte[BlockSize], PaddingMode.None);
            byte[] keyStream = ComputeKeyStream(aes, nonce, ciphertext.Length);
            byte[] fullTag = ComputeGhash(hashSubkey, associatedData, ciphertext);

            for (int index = 0; index < BlockSize; index++)
            {
                fullTag[index] ^= keyStream[index];
            }

            bool valid = CryptographicOperations.FixedTimeEquals(fullTag.AsSpan(0, tag.Length), tag);
            CryptographicOperations.ZeroMemory(fullTag);
            CryptographicOperations.ZeroMemory(hashSubkey);

            if (!valid)
            {
                CryptographicOperations.ZeroMemory(keyStream);
                throw new AuthenticationTagMismatchException("The AES-GCM authentication tag did not verify.");
            }

            for (int index = 0; index < ciphertext.Length; index++)
            {
                plaintext[index] = (byte)(ciphertext[index] ^ keyStream[BlockSize + index]);
            }

            CryptographicOperations.ZeroMemory(keyStream);
        }

        private static void ValidateParameters(ReadOnlySpan<byte> nonce, int inputLength, int outputLength, int tagLength)
        {
            if (nonce.Length != NonceSize)
            {
                throw new ArgumentException("The managed AES-GCM implementation requires a 12-byte nonce.", nameof(nonce));
            }

            if (tagLength < 12 || tagLength > BlockSize)
            {
                throw new ArgumentException("The AES-GCM tag must be between 12 and 16 bytes.", nameof(tagLength));
            }

            if (inputLength != outputLength)
            {
                throw new ArgumentException("The AES-GCM input and output buffers must be the same length.", nameof(outputLength));
            }
        }

        private static byte[] ComputeKeyStream(Aes aes, ReadOnlySpan<byte> nonce, int messageLength)
        {
            // Block 0 is J0 (nonce || 0x00000001), used to mask the tag; blocks 1.. are inc32(J0), inc32(inc32(J0)), ...
            int blockCount = 1 + ((messageLength + BlockSize - 1) / BlockSize);
            byte[] counters = new byte[blockCount * BlockSize];

            for (int block = 0; block < blockCount; block++)
            {
                Span<byte> counter = counters.AsSpan(block * BlockSize, BlockSize);
                nonce.CopyTo(counter);
                BinaryPrimitives.WriteUInt32BigEndian(counter.Slice(NonceSize), (uint)(block + 1));
            }

            return aes.EncryptEcb(counters, PaddingMode.None);
        }

        private static byte[] ComputeGhash(byte[] hashSubkey, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext)
        {
            ulong hashHigh = BinaryPrimitives.ReadUInt64BigEndian(hashSubkey.AsSpan(0, 8));
            ulong hashLow = BinaryPrimitives.ReadUInt64BigEndian(hashSubkey.AsSpan(8, 8));
            ulong stateHigh = 0;
            ulong stateLow = 0;

            AbsorbPadded(associatedData, hashHigh, hashLow, ref stateHigh, ref stateLow);
            AbsorbPadded(ciphertext, hashHigh, hashLow, ref stateHigh, ref stateLow);

            stateHigh ^= (ulong)associatedData.Length * 8;
            stateLow ^= (ulong)ciphertext.Length * 8;
            Multiply(ref stateHigh, ref stateLow, hashHigh, hashLow);

            byte[] result = new byte[BlockSize];
            BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(0, 8), stateHigh);
            BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8, 8), stateLow);
            return result;
        }

        private static void AbsorbPadded(ReadOnlySpan<byte> data, ulong hashHigh, ulong hashLow, ref ulong stateHigh, ref ulong stateLow)
        {
            Span<byte> block = stackalloc byte[BlockSize];

            for (int offset = 0; offset < data.Length; offset += BlockSize)
            {
                int length = Math.Min(BlockSize, data.Length - offset);
                block.Clear();
                data.Slice(offset, length).CopyTo(block);
                stateHigh ^= BinaryPrimitives.ReadUInt64BigEndian(block.Slice(0, 8));
                stateLow ^= BinaryPrimitives.ReadUInt64BigEndian(block.Slice(8, 8));
                Multiply(ref stateHigh, ref stateLow, hashHigh, hashLow);
            }
        }

        private static void Multiply(ref ulong xHigh, ref ulong xLow, ulong yHigh, ulong yLow)
        {
            // GF(2^128) multiplication in the GCM bit order (NIST SP 800-38D Algorithm 1), branch free.
            ulong zHigh = 0;
            ulong zLow = 0;
            ulong vHigh = yHigh;
            ulong vLow = yLow;

            for (int bit = 0; bit < 128; bit++)
            {
                ulong word = bit < 64 ? xHigh : xLow;
                ulong mask = 0UL - ((word >> (63 - (bit & 63))) & 1UL);
                zHigh ^= vHigh & mask;
                zLow ^= vLow & mask;

                ulong reduce = 0UL - (vLow & 1UL);
                vLow = (vLow >> 1) | (vHigh << 63);
                vHigh = (vHigh >> 1) ^ (0xE100000000000000UL & reduce);
            }

            xHigh = zHigh;
            xLow = zLow;
        }
    }
}
