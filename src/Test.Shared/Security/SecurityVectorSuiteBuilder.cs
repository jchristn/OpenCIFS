namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// Known-answer tests for SMB 3.1.1 preauthentication integrity, key derivation, signing, and the encryption
    /// transform, against the Microsoft published vectors.
    /// </summary>
    internal static class SecurityVectorSuiteBuilder
    {
        private const string SuiteId = "Security-Smb311Vectors";
        private const ulong GcmSessionId = 0x100000000025UL;
        private const ulong CcmSessionId = 0x100000000021UL;

        /// <summary>
        /// Build the SMB 3.1.1 known-answer suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "SMB 3.1.1 known-answer vectors (preauth hash, KDF, signing, transform)",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "PreauthIntegrityHashMatchesMicrosoftNegotiateAndSessionSetupChain",
                        displayName: "SHA-512 preauth integrity hash matches the Microsoft vector over NEGOTIATE and both SESSION_SETUP legs ([MS-SMB2] 3.3.5.4, 3.3.5.5)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            PreauthIntegrityHashAccumulator connection = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
                            TestAssertions.SequenceEqual(new byte[64], connection.CurrentHash, "Connection.PreauthIntegrityHashValue must start as 64 zero bytes.");
                            connection.Append(Hex(SecurityTestVectors.GcmNegReq));
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH1), connection.CurrentHash, "Hash after the NEGOTIATE request.");
                            connection.Append(Hex(SecurityTestVectors.GcmNegResp));
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH2), connection.CurrentHash, "Hash after the NEGOTIATE response.");

                            PreauthIntegrityHashAccumulator session = connection.Clone();
                            session.Append(Hex(SecurityTestVectors.GcmSsReq1));
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH3), session.CurrentHash, "Hash after SESSION_SETUP request 1.");
                            session.Append(Hex(SecurityTestVectors.GcmSsResp1));
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH4), session.CurrentHash, "Hash after the MORE_PROCESSING SESSION_SETUP response.");
                            session.Append(Hex(SecurityTestVectors.GcmSsReq2));
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH5), session.CurrentHash, "Hash after the final SESSION_SETUP request (the KDF context).");
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmH2), connection.CurrentHash, "Cloning for the session must leave the connection hash unchanged.");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "KeyDerivationMatchesMicrosoftAes128GcmVector",
                        displayName: "SMB 3.1.1 KDF matches the Microsoft AES-128-GCM vector for signing, application, and cipher keys ([MS-SMB2] 3.1.4.2)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertKeys(SecurityTestVectors.GcmSk, SecurityTestVectors.GcmH5, SmbCipherAlgorithmId.Aes128Gcm, SecurityTestVectors.GcmSignkey, SecurityTestVectors.GcmApp, SecurityTestVectors.GcmS2c, SecurityTestVectors.GcmC2s);
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "KeyDerivationMatchesMicrosoftAes128CcmVector",
                        displayName: "SMB 3.1.1 KDF matches the Microsoft AES-128-CCM vector for signing, application, and cipher keys ([MS-SMB2] 3.1.4.2)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertKeys(SecurityTestVectors.CcmSk, SecurityTestVectors.CcmH5, SmbCipherAlgorithmId.Aes128Ccm, SecurityTestVectors.CcmSignkey, SecurityTestVectors.CcmApp, SecurityTestVectors.CcmS2c, SecurityTestVectors.CcmC2s);
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "KeyDerivationUsesFullSessionKeyAndL256ForAes256CiphersOnly",
                        displayName: "SMB 3.1.1 KDF derives 256-bit cipher keys from FullSessionKey for AES-256 while signing and application keys stay 128-bit ([MS-SMB2] 3.3.5.5.3)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes256Gcm, SmbCipherAlgorithmId.Aes256Ccm })
                            {
                                SmbSessionKeySet keys = SmbSessionKeyDerivation.DeriveKeys(new SmbKeyDerivationInputs
                                {
                                    SessionKey = Hex(SecurityTestVectors.GcmSk),
                                    FullSessionKey = Hex(SecurityTestVectors.GcmSk),
                                    Dialect = SmbDialect.Smb311,
                                    CipherAlgorithmId = cipher,
                                    PreauthIntegrityHash = Hex(SecurityTestVectors.GcmH5)
                                });
                                TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmSignkey), keys.SigningKey, "The signing key must not depend on the cipher.");
                                TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GcmApp), keys.ApplicationKey, "The application key must not depend on the cipher.");
                                TestAssertions.SequenceEqual(Hex(SecurityTestVectors.Aes256S2c), keys.EncryptionKey, "Unexpected AES-256 server encryption key (SMBS2CCipherKey, L=256).");
                                TestAssertions.SequenceEqual(Hex(SecurityTestVectors.Aes256C2s), keys.DecryptionKey, "Unexpected AES-256 server decryption key (SMBC2SCipherKey, L=256).");
                            }

                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "AesCmacSigningMatchesMicrosoftFinalSessionSetupSignature",
                        displayName: "AES-CMAC signing reproduces the signature Windows put on the final SESSION_SETUP response in both Microsoft vectors ([MS-SMB2] 3.1.4.1)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertSignature(SigningAlgorithmId.AesCmac, SecurityTestVectors.GcmSignkey, SecurityTestVectors.GcmSsResp2, messageId: 2, isServerToClient: true);
                            AssertSignature(SigningAlgorithmId.AesCmac, SecurityTestVectors.CcmSignkey, SecurityTestVectors.CcmSsResp2, messageId: 2, isServerToClient: true);
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "AesGmacSigningMatchesReferenceAndUsesSpecNonce",
                        displayName: "AES-GMAC signing matches the reference value with the [MS-SMB2] 3.1.4.1 nonce (MessageId, role bit, cancel bit) and rejects a tampered message",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            byte[] serverNonce = Smb2SigningNonce.BuildSmb311GmacNonce(2, isServerToClient: true);
                            TestAssertions.SequenceEqual(Hex("020000000000000001000000"), serverNonce, "Server-to-client nonce: MessageId LE, then 0x00000001.");
                            TestAssertions.SequenceEqual(Hex("050000000000000000000000"), Smb2SigningNonce.BuildSmb311GmacNonce(5, isServerToClient: false), "Client-to-server nonce: role bit clear.");
                            TestAssertions.SequenceEqual(Hex("070000000000000002000000"), Smb2SigningNonce.BuildSmb311GmacNonce(7, isServerToClient: false, isCancel: true), "CANCEL request nonce: bit 1 set.");

                            byte[] response = Hex(SecurityTestVectors.GcmSsResp2);
                            Array.Clear(response, 48, 16);
                            IMessageSigner signer = MessageSignerFactory.Create(SigningAlgorithmId.AesGmac);
                            byte[] signature = signer.Sign(response, Hex(SecurityTestVectors.GcmSignkey), serverNonce);
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GmacSsrespSig), signature, "Unexpected AES-GMAC signature for the server response.");

                            byte[] write = Hex(SecurityTestVectors.GcmWritePlain);
                            Array.Clear(write, 48, 16);
                            TestAssertions.SequenceEqual(Hex(SecurityTestVectors.GmacWriteSig), signer.Sign(write, Hex(SecurityTestVectors.GcmSignkey), Smb2SigningNonce.BuildSmb311GmacNonce(5, isServerToClient: false)), "Unexpected AES-GMAC signature for the client request.");

                            response[100] ^= 0x01;
                            TestAssertions.False(signer.Verify(response, Hex(SecurityTestVectors.GcmSignkey), serverNonce, signature), "A tampered message must not verify.");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "HmacSha256SigningMatchesDefinition",
                        displayName: "HMAC-SHA256 signing is the first 16 bytes of HMAC-SHA256 over the message with a zeroed signature ([MS-SMB2] 3.1.4.1)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            byte[] message = Hex(SecurityTestVectors.GcmSsResp2);
                            Array.Clear(message, 48, 16);
                            byte[] key = Hex(SecurityTestVectors.GcmSignkey);
                            byte[] expected = HMACSHA256.HashData(key, message).AsSpan(0, 16).ToArray();
                            byte[] actual = MessageSignerFactory.Create(SigningAlgorithmId.HmacSha256).Sign(message, key, ReadOnlySpan<byte>.Empty);
                            TestAssertions.SequenceEqual(expected, actual, "Unexpected HMAC-SHA256 signature.");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformDecryptsMicrosoftAes128GcmMessages",
                        displayName: "SMB2 TRANSFORM_HEADER decryption with AES-128-GCM matches the Microsoft WRITE and READ vectors ([MS-SMB2] 3.1.4.3)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertDecrypts(SecurityTestVectors.GcmWriteXform, SecurityTestVectors.GcmC2s, GcmSessionId, SmbCipherAlgorithmId.Aes128Gcm, SecurityTestVectors.GcmWritePlain, "WRITE request (client to server)");
                            AssertDecrypts(SecurityTestVectors.GcmWriterespXform, SecurityTestVectors.GcmS2c, GcmSessionId, SmbCipherAlgorithmId.Aes128Gcm, SecurityTestVectors.GcmWriterespPlain, "WRITE response (server to client)");
                            AssertDecrypts(SecurityTestVectors.GcmReadrespXform, SecurityTestVectors.GcmS2c, GcmSessionId, SmbCipherAlgorithmId.Aes128Gcm, SecurityTestVectors.GcmReadrespPlain, "READ response (server to client)");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformDecryptsMicrosoftAes128CcmMessages",
                        displayName: "SMB2 TRANSFORM_HEADER decryption with AES-128-CCM matches the Microsoft WRITE and READ vectors ([MS-SMB2] 3.1.4.3)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertDecrypts(SecurityTestVectors.CcmWriteXform, SecurityTestVectors.CcmC2s, CcmSessionId, SmbCipherAlgorithmId.Aes128Ccm, SecurityTestVectors.CcmWritePlain, "WRITE request (client to server)");
                            AssertDecrypts(SecurityTestVectors.CcmReadrespXform, SecurityTestVectors.CcmS2c, CcmSessionId, SmbCipherAlgorithmId.Aes128Ccm, SecurityTestVectors.CcmReadrespPlain, "READ response (server to client)");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformEncryptionReproducesMicrosoftCiphertextForBothAes128Ciphers",
                        displayName: "AEAD encryption with the Microsoft nonce and transform-header AAD reproduces the published ciphertext and signature for AES-128-GCM and AES-128-CCM",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertEncrypts(SecurityTestVectors.GcmWriteXform, SecurityTestVectors.GcmC2s, SmbCipherAlgorithmId.Aes128Gcm, SecurityTestVectors.GcmWritePlain);
                            AssertEncrypts(SecurityTestVectors.CcmWriteXform, SecurityTestVectors.CcmC2s, SmbCipherAlgorithmId.Aes128Ccm, SecurityTestVectors.CcmWritePlain);
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformMatchesReferenceForAes256GcmAndAes256Ccm",
                        displayName: "SMB2 TRANSFORM_HEADER encryption and decryption with AES-256-GCM and AES-256-CCM match the reference ciphertext",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertEncrypts(SecurityTestVectors.Aes256gcmWriteXform, SecurityTestVectors.Aes256C2s, SmbCipherAlgorithmId.Aes256Gcm, SecurityTestVectors.GcmWritePlain);
                            AssertEncrypts(SecurityTestVectors.Aes256ccmWriteXform, SecurityTestVectors.Aes256C2s, SmbCipherAlgorithmId.Aes256Ccm, SecurityTestVectors.GcmWritePlain);
                            AssertDecrypts(SecurityTestVectors.Aes256gcmWriteXform, SecurityTestVectors.Aes256C2s, GcmSessionId, SmbCipherAlgorithmId.Aes256Gcm, SecurityTestVectors.GcmWritePlain, "AES-256-GCM WRITE");
                            AssertDecrypts(SecurityTestVectors.Aes256ccmWriteXform, SecurityTestVectors.Aes256C2s, GcmSessionId, SmbCipherAlgorithmId.Aes256Ccm, SecurityTestVectors.GcmWritePlain, "AES-256-CCM WRITE");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformRejectsTamperedHeaderCiphertextWrongKeyAndWrongKeyLength",
                        displayName: "SMB2 TRANSFORM_HEADER decryption rejects a tampered header, tampered ciphertext, a wrong key, and a key of the wrong length for the cipher",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes128Ccm })
                            {
                                string transform = cipher == SmbCipherAlgorithmId.Aes128Gcm ? SecurityTestVectors.GcmWriteXform : SecurityTestVectors.CcmWriteXform;
                                string key = cipher == SmbCipherAlgorithmId.Aes128Gcm ? SecurityTestVectors.GcmC2s : SecurityTestVectors.CcmC2s;

                                byte[] tamperedHeader = Hex(transform);
                                tamperedHeader[44] ^= 0x01;
                                TestAssertions.Throws<ProtocolValidationException>(() => Smb3MessageTransform.DecryptPacket(tamperedHeader, Hex(key), cipher: cipher), "A tampered SessionId (AAD) must fail authentication for " + cipher + ".");

                                byte[] tamperedBody = Hex(transform);
                                tamperedBody[tamperedBody.Length - 1] ^= 0x80;
                                TestAssertions.Throws<ProtocolValidationException>(() => Smb3MessageTransform.DecryptPacket(tamperedBody, Hex(key), cipher: cipher), "Tampered ciphertext must fail authentication for " + cipher + ".");

                                TestAssertions.Throws<ProtocolValidationException>(() => Smb3MessageTransform.DecryptPacket(Hex(transform), new byte[16], cipher: cipher), "A wrong key must fail authentication for " + cipher + ".");
                                TestAssertions.Throws<ArgumentOutOfRangeException>(() => Smb3MessageTransform.DecryptPacket(Hex(transform), new byte[32], cipher: cipher), "A 256-bit key must be rejected for " + cipher + ".");
                            }

                            TestAssertions.Throws<ArgumentOutOfRangeException>(() => Smb3MessageTransform.EncryptPacket(Hex(SecurityTestVectors.GcmWritePlain), GcmSessionId, new byte[16], SmbCipherAlgorithmId.Aes256Gcm), "A 128-bit key must be rejected for AES-256-GCM.");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "TransformRoundTripsWithEveryCipherAndFreshNonces",
                        displayName: "SMB2 TRANSFORM_HEADER round-trips with all four ciphers, sets Flags to 0x0001, and uses a fresh nonce per message",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            byte[] plaintext = Hex(SecurityTestVectors.GcmWritePlain);

                            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes256Gcm })
                            {
                                byte[] key = new byte[cipher == SmbCipherAlgorithmId.Aes256Ccm || cipher == SmbCipherAlgorithmId.Aes256Gcm ? 32 : 16];
                                RandomNumberGenerator.Fill(key);
                                byte[] first = Smb3MessageTransform.EncryptPacket(plaintext, GcmSessionId, key, cipher);
                                byte[] second = Smb3MessageTransform.EncryptPacket(plaintext, GcmSessionId, key, cipher);
                                TestAssertions.Equal((byte)0x01, first[42], "Transform Flags must be 0x0001 (Encrypted).");
                                TestAssertions.False(first.AsSpan(20, 16).SequenceEqual(second.AsSpan(20, 16)), "Each message must use a fresh nonce for " + cipher + ".");
                                int nonceLength = cipher == SmbCipherAlgorithmId.Aes128Ccm || cipher == SmbCipherAlgorithmId.Aes256Ccm ? 11 : 12;
                                TestAssertions.True(first.AsSpan(20 + nonceLength, 16 - nonceLength).SequenceEqual(new byte[16 - nonceLength]), "The unused nonce bytes must be zero for " + cipher + ".");
                                TestAssertions.SequenceEqual(plaintext, Smb3MessageTransform.DecryptPacket(first, key, GcmSessionId, cipher), "Round trip failed for " + cipher + ".");
                            }

                            return Task.CompletedTask;
                        })
                });
        }

        private static void AssertKeys(string sessionKey, string preauthHash, SmbCipherAlgorithmId cipher, string signingKey, string applicationKey, string serverToClientKey, string clientToServerKey)
        {
            SmbSessionKeySet keys = SmbSessionKeyDerivation.DeriveKeys(new SmbKeyDerivationInputs
            {
                SessionKey = Hex(sessionKey),
                FullSessionKey = Hex(sessionKey),
                Dialect = SmbDialect.Smb311,
                CipherAlgorithmId = cipher,
                PreauthIntegrityHash = Hex(preauthHash)
            });
            TestAssertions.SequenceEqual(Hex(signingKey), keys.SigningKey, "Unexpected SigningKey (SMBSigningKey).");
            TestAssertions.SequenceEqual(Hex(applicationKey), keys.ApplicationKey, "Unexpected ApplicationKey (SMBAppKey).");
            TestAssertions.SequenceEqual(Hex(serverToClientKey), keys.EncryptionKey, "Unexpected server EncryptionKey (SMBS2CCipherKey).");
            TestAssertions.SequenceEqual(Hex(clientToServerKey), keys.DecryptionKey, "Unexpected server DecryptionKey (SMBC2SCipherKey).");
        }

        private static void AssertSignature(SigningAlgorithmId algorithm, string signingKey, string signedMessage, ulong messageId, bool isServerToClient)
        {
            byte[] message = Hex(signedMessage);
            byte[] expected = message.AsSpan(48, 16).ToArray();
            Array.Clear(message, 48, 16);
            IMessageSigner signer = MessageSignerFactory.Create(algorithm);
            byte[] nonce = signer.RequiresNonce ? Smb2SigningNonce.BuildSmb311GmacNonce(messageId, isServerToClient) : Array.Empty<byte>();
            TestAssertions.SequenceEqual(expected, signer.Sign(message, Hex(signingKey), nonce), "Unexpected " + algorithm + " signature.");
            TestAssertions.True(signer.Verify(message, Hex(signingKey), nonce, expected), "The published signature must verify.");
        }

        private static void AssertDecrypts(string transform, string key, ulong sessionId, SmbCipherAlgorithmId cipher, string expectedPlaintext, string label)
        {
            byte[] plaintext = Smb3MessageTransform.DecryptPacket(Hex(transform), Hex(key), sessionId, cipher);
            TestAssertions.SequenceEqual(Hex(expectedPlaintext), plaintext, "Unexpected decrypted " + label + ".");
        }

        private static void AssertEncrypts(string transform, string key, SmbCipherAlgorithmId cipher, string plaintext)
        {
            byte[] expected = Hex(transform);
            Smb2TransformHeader header = Smb2TransformHeader.ReadFrom(expected);
            int nonceLength = cipher == SmbCipherAlgorithmId.Aes128Ccm || cipher == SmbCipherAlgorithmId.Aes256Ccm ? 11 : 12;
            AeadCipherResult result = nonceLength == 11
                ? AesCcmCipher.Encrypt(Hex(key), header.Nonce.AsSpan(0, nonceLength), Hex(plaintext), header.GetAuthenticatedData())
                : AesGcmCipher.Encrypt(Hex(key), header.Nonce.AsSpan(0, nonceLength), Hex(plaintext), header.GetAuthenticatedData());
            TestAssertions.SequenceEqual(expected.AsSpan(52).ToArray(), result.Ciphertext, "Unexpected " + cipher + " ciphertext.");
            TestAssertions.SequenceEqual(header.Signature, result.AuthenticationTag, "Unexpected " + cipher + " transform signature.");
        }

        private static byte[] Hex(string value)
        {
            return Convert.FromHexString(value);
        }
    }
}
