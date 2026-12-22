namespace OpenCIFS.Security
{
    using System;
    using System.Security.Cryptography;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Encrypts and decrypts SMB 3.x transform packets ([MS-SMB2] 2.2.41, 3.1.4.3, and 3.3.5.2.1.1).
    /// </summary>
    /// <remarks>
    /// AES-CCM uses an eleven-byte nonce and AES-GCM a twelve-byte nonce; the remaining nonce bytes in the transform
    /// header are zero. The authenticated data is the transform header from the <c>Nonce</c> field to its end.
    /// This type is stateless and thread safe.
    /// </remarks>
    public static class Smb3MessageTransform
    {
        private const int AesCcmNonceLength = 11;
        private const int AesGcmNonceLength = 12;
        private const int TransformHeaderLength = 52;

        /// <summary>
        /// Encrypt an SMB2 packet with the SMB3 transform header using the negotiated cipher.
        /// </summary>
        /// <param name="plaintextPacket">Unencrypted SMB2 packet bytes.</param>
        /// <param name="sessionId">Owning authenticated session identifier.</param>
        /// <param name="encryptionKey">Outbound SMB3 encryption key.</param>
        /// <param name="cipher">Negotiated cipher algorithm. Defaults to AES-128-CCM.</param>
        /// <returns>Serialized SMB3 transform packet.</returns>
        public static byte[] EncryptPacket(
            ReadOnlySpan<byte> plaintextPacket,
            ulong sessionId,
            ReadOnlySpan<byte> encryptionKey,
            SmbCipherAlgorithmId cipher = SmbCipherAlgorithmId.Aes128Ccm)
        {
            if (plaintextPacket.Length == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(plaintextPacket), "The SMB3 transform packet plaintext must not be empty.");
            }

            if (sessionId == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(sessionId), "The SMB3 transform packet requires a non-zero session identifier.");
            }

            if (encryptionKey.Length == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(encryptionKey), "The SMB3 transform packet encryption key must not be empty.");
            }

            int nonceLength = GetNonceLength(cipher);
            byte[] fullNonce = new byte[16];
            RandomNumberGenerator.Fill(fullNonce.AsSpan(0, nonceLength));

            Smb2TransformHeader header = new Smb2TransformHeader
            {
                Signature = new byte[16],
                Nonce = fullNonce,
                OriginalMessageSize = checked((uint)plaintextPacket.Length),
                SessionId = sessionId
            };

            ValidateKeyLength(cipher, encryptionKey.Length, nameof(encryptionKey));
            AeadCipherResult cipherResult = IsCcm(cipher)
                ? AesCcmCipher.Encrypt(encryptionKey, fullNonce.AsSpan(0, nonceLength), plaintextPacket, header.GetAuthenticatedData())
                : AesGcmCipher.Encrypt(encryptionKey, fullNonce.AsSpan(0, nonceLength), plaintextPacket, header.GetAuthenticatedData());

            header.Signature = cipherResult.AuthenticationTag;

            byte[] headerBytes = header.ToByteArray();
            byte[] transformedPacket = new byte[headerBytes.Length + cipherResult.Ciphertext.Length];
            Buffer.BlockCopy(headerBytes, 0, transformedPacket, 0, headerBytes.Length);
            Buffer.BlockCopy(cipherResult.Ciphertext, 0, transformedPacket, headerBytes.Length, cipherResult.Ciphertext.Length);
            return transformedPacket;
        }

        /// <summary>
        /// Decrypt an SMB3 transform packet to the original SMB2 message bytes using the negotiated cipher.
        /// </summary>
        /// <param name="transformPacket">Serialized SMB3 transform packet.</param>
        /// <param name="decryptionKey">Inbound SMB3 decryption key.</param>
        /// <param name="expectedSessionId">Optional expected session identifier.</param>
        /// <param name="cipher">Negotiated cipher algorithm. Defaults to AES-128-CCM.</param>
        /// <returns>Decrypted SMB2 packet bytes.</returns>
        public static byte[] DecryptPacket(
            ReadOnlyMemory<byte> transformPacket,
            ReadOnlySpan<byte> decryptionKey,
            ulong? expectedSessionId = null,
            SmbCipherAlgorithmId cipher = SmbCipherAlgorithmId.Aes128Ccm)
        {
            if (decryptionKey.Length == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(decryptionKey), "The SMB3 transform packet decryption key must not be empty.");
            }

            Smb2TransformHeader header = Smb2TransformHeader.ReadFrom(transformPacket);

            if (expectedSessionId.HasValue && header.SessionId != expectedSessionId.Value)
            {
                throw new ProtocolValidationException("The SMB3 transform packet session identifier does not match the expected authenticated session.", nameof(transformPacket));
            }

            int encryptedPayloadLength = transformPacket.Length - TransformHeaderLength;

            if (encryptedPayloadLength <= 0)
            {
                throw new ProtocolEncodingException("The SMB3 transform packet does not contain an encrypted SMB2 payload.");
            }

            if (header.OriginalMessageSize == 0 || encryptedPayloadLength != checked((int)header.OriginalMessageSize))
            {
                throw new ProtocolEncodingException("The SMB3 transform packet payload length does not match the declared original message size.");
            }

            int nonceLength = GetNonceLength(cipher);
            ValidateKeyLength(cipher, decryptionKey.Length, nameof(decryptionKey));
            ReadOnlySpan<byte> ciphertext = transformPacket.Span.Slice(TransformHeaderLength);

            try
            {
                return IsCcm(cipher)
                    ? AesCcmCipher.Decrypt(decryptionKey, header.Nonce.AsSpan(0, nonceLength), ciphertext, header.Signature, header.GetAuthenticatedData())
                    : AesGcmCipher.Decrypt(decryptionKey, header.Nonce.AsSpan(0, nonceLength), ciphertext, header.Signature, header.GetAuthenticatedData());
            }
            catch (CryptographicException exception)
            {
                _ = exception;
                throw new ProtocolValidationException("The SMB3 transform packet authentication tag did not verify.", nameof(transformPacket));
            }
        }

        private static int GetNonceLength(SmbCipherAlgorithmId cipher)
        {
            return cipher switch
            {
                SmbCipherAlgorithmId.Aes128Ccm => AesCcmNonceLength,
                SmbCipherAlgorithmId.Aes256Ccm => AesCcmNonceLength,
                SmbCipherAlgorithmId.Aes128Gcm => AesGcmNonceLength,
                SmbCipherAlgorithmId.Aes256Gcm => AesGcmNonceLength,
                _ => throw new NotSupportedException("The SMB3 transform layer supports only AES-128-CCM, AES-128-GCM, AES-256-CCM, and AES-256-GCM.")
            };
        }

        private static bool IsCcm(SmbCipherAlgorithmId cipher)
        {
            return cipher == SmbCipherAlgorithmId.Aes128Ccm || cipher == SmbCipherAlgorithmId.Aes256Ccm;
        }

        private static void ValidateKeyLength(SmbCipherAlgorithmId cipher, int keyLength, string parameterName)
        {
            int expectedLength = cipher == SmbCipherAlgorithmId.Aes256Ccm || cipher == SmbCipherAlgorithmId.Aes256Gcm ? 32 : 16;

            if (keyLength != expectedLength)
            {
                throw new ArgumentOutOfRangeException(parameterName, "The " + cipher + " transform key must be " + expectedLength + " bytes.");
            }
        }
    }
}
