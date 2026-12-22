namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// Known-answer and cross-implementation tests for the portable AES-CCM and AES-GCM implementations that back the
    /// SMB 3.x ciphers where the platform has no AEAD support (for example AES-CCM on macOS).
    /// </summary>
    internal static class SecurityAeadSuiteBuilder
    {
        private const string SuiteId = "Security-Aead";
        private const int CrossCheckIterations = 64;

        /// <summary>
        /// Build the AEAD suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Portable AES-CCM and AES-GCM against NIST and RFC vectors and the platform implementation",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAesCcmMatchesNistSp80038cExamples",
                        displayName: "Managed AES-CCM matches NIST SP 800-38C Appendix C examples 1 to 3",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            string key = "404142434445464748494A4B4C4D4E4F";
                            AssertCcm(key, "10111213141516", "0001020304050607", "20212223", "7162015B", "4DAC255D");
                            AssertCcm(key, "1011121314151617", "000102030405060708090A0B0C0D0E0F", "202122232425262728292A2B2C2D2E2F", "D2A1F0E051EA5F62081A7792073D593D", "1FC64FBFACCD");
                            AssertCcm(key, "101112131415161718191A1B", "000102030405060708090A0B0C0D0E0F10111213", "202122232425262728292A2B2C2D2E2F3031323334353637", "E3B201A9F5B71A7A9B1CEAECCD97E70B6176AAD9A4428AA5", "484392FBC1B09951");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAesCcmMatchesRfc3610PacketVectors",
                        displayName: "Managed AES-CCM matches RFC 3610 packet vectors 1, 2, and 24",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            AssertCcm("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF", "00000003020100A0A1A2A3A4A5", "0001020304050607", "08090A0B0C0D0E0F101112131415161718191A1B1C1D1E", "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384", "17E8D12CFDF926E0");
                            AssertCcm("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF", "00000004030201A0A1A2A3A4A5", "0001020304050607", "08090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3B", "A091D56E10400916");
                            AssertCcm("D7828D13B2B0BDC325A76236DF93CC6B", "008D493B30AE8B3C9696766CFA", "6E37A6EF546D955D34AB6059", "ABF21C0B02FEB88F856DF4A37381BCE3CC128517D4", "F32905B88A641B04B9C9FFB58CC390900F3DA12AB1", "6DCE9E82EFA16DA62059");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAesGcmMatchesNistGcmSpecificationTestCases",
                        displayName: "Managed AES-GCM matches the GCM specification test cases 2, 4, 14, and 16 (AES-128 and AES-256)",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            string plaintext = "D9313225F88406E5A55909C5AFF5269A86A7A9531534F7DA2E4C303D8A318A721C3C0C95956809532FCF0E2449A6B525B16AEDF5AA0DE657BA637B39";
                            string aad = "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2";
                            AssertGcm("00000000000000000000000000000000", "000000000000000000000000", string.Empty, "00000000000000000000000000000000", "0388DACE60B6A392F328C2B971B2FE78", "AB6E47D42CEC13BDF53A67B21257BDDF");
                            AssertGcm("FEFFE9928665731C6D6A8F9467308308", "CAFEBABEFACEDBADDECAF888", aad, plaintext, "42831EC2217774244B7221B784D0D49CE3AA212F2C02A4E035C17E2329ACA12E21D514B25466931C7D8F6A5AAC84AA051BA30B396A0AAC973D58E091", "5BC94FBC3221A5DB94FAE95AE7121A47");
                            AssertGcm("0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", string.Empty, "00000000000000000000000000000000", "CEA7403D4D606B6E074EC5D3BAF39D18", "D0D1C8A799996BF0265B98B5D48AB919");
                            AssertGcm("FEFFE9928665731C6D6A8F9467308308FEFFE9928665731C6D6A8F9467308308", "CAFEBABEFACEDBADDECAF888", aad, plaintext, "522DC1F099567D07F47F37A32A84427D643A8CDCBFE5C0C97598A2BD2555D1AA8CB08E48590DBB3DA7B08B1056828838C5F61E6393BA7A0ABCC9F662", "76FC6ECE0F4E1768CDDF8853BB2D551B");
                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAeadRejectsTamperedTagCiphertextAndAssociatedData",
                        displayName: "Managed AES-CCM and AES-GCM reject a tampered tag, ciphertext, or associated data and leave the output buffer untouched",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            foreach (bool ccm in new[] { true, false })
                            {
                                byte[] key = RandomBytes(32);
                                byte[] nonce = RandomBytes(ccm ? 11 : 12);
                                byte[] aad = RandomBytes(32);
                                byte[] plaintext = RandomBytes(77);
                                byte[] ciphertext = new byte[plaintext.Length];
                                byte[] tag = new byte[16];
                                Encrypt(ccm, key, nonce, plaintext, ciphertext, tag, aad);

                                for (int variant = 0; variant < 3; variant++)
                                {
                                    byte[] badTag = (byte[])tag.Clone();
                                    byte[] badCiphertext = (byte[])ciphertext.Clone();
                                    byte[] badAad = (byte[])aad.Clone();
                                    (variant == 0 ? badTag : variant == 1 ? badCiphertext : badAad)[3] ^= 0x10;
                                    byte[] output = new byte[plaintext.Length];
                                    TestAssertions.Throws<AuthenticationTagMismatchException>(
                                        () => Decrypt(ccm, key, nonce, badCiphertext, badTag, output, badAad),
                                        (ccm ? "AES-CCM" : "AES-GCM") + " must reject tampering variant " + variant + ".");
                                    TestAssertions.SequenceEqual(new byte[plaintext.Length], output, "No plaintext may be released on a tag mismatch.");
                                }
                            }

                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAesCcmMatchesPlatformAesCcmForSmbParameters",
                        displayName: "Managed AES-CCM matches the platform AesCcm for random SMB-shaped inputs (11-byte nonce, 16-byte tag, 128 and 256-bit keys)",
                        skipReason: AesCcm.IsSupported ? null : "The platform AesCcm is not supported here (AesCcm.IsSupported is false, as on macOS); the cross-check runs on Linux and Windows.",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            for (int iteration = 0; iteration < CrossCheckIterations; iteration++)
                            {
                                byte[] key = RandomBytes((iteration & 1) == 0 ? 16 : 32);
                                byte[] nonce = RandomBytes(11);
                                byte[] aad = RandomBytes(32);
                                byte[] plaintext = RandomBytes(iteration * 37);
                                byte[] managedCiphertext = new byte[plaintext.Length];
                                byte[] managedTag = new byte[16];
                                ManagedAesCcm.Encrypt(key, nonce, plaintext, managedCiphertext, managedTag, aad);
                                byte[] platformCiphertext = new byte[plaintext.Length];
                                byte[] platformTag = new byte[16];

                                using (AesCcm platform = new AesCcm(key))
                                {
                                    platform.Encrypt(nonce, plaintext, platformCiphertext, platformTag, aad);
                                }

                                TestAssertions.SequenceEqual(platformCiphertext, managedCiphertext, "Managed and platform AES-CCM ciphertext differ.");
                                TestAssertions.SequenceEqual(platformTag, managedTag, "Managed and platform AES-CCM tags differ.");
                            }

                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ManagedAesGcmMatchesPlatformAesGcmForSmbParameters",
                        displayName: "Managed AES-GCM matches the platform AesGcm for random SMB-shaped inputs (12-byte nonce, 16-byte tag, 128 and 256-bit keys, GMAC with empty plaintext)",
                        skipReason: AesGcm.IsSupported ? null : "The platform AesGcm is not supported here (AesGcm.IsSupported is false).",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();

                            for (int iteration = 0; iteration < CrossCheckIterations; iteration++)
                            {
                                byte[] key = RandomBytes((iteration & 1) == 0 ? 16 : 32);
                                byte[] nonce = RandomBytes(12);
                                byte[] aad = RandomBytes(iteration * 13);
                                byte[] plaintext = RandomBytes((iteration % 4) == 0 ? 0 : iteration * 37);
                                byte[] managedCiphertext = new byte[plaintext.Length];
                                byte[] managedTag = new byte[16];
                                ManagedAesGcm.Encrypt(key, nonce, plaintext, managedCiphertext, managedTag, aad);
                                byte[] platformCiphertext = new byte[plaintext.Length];
                                byte[] platformTag = new byte[16];

                                using (AesGcm platform = new AesGcm(key, 16))
                                {
                                    platform.Encrypt(nonce, plaintext, platformCiphertext, platformTag, aad);
                                }

                                TestAssertions.SequenceEqual(platformCiphertext, managedCiphertext, "Managed and platform AES-GCM ciphertext differ.");
                                TestAssertions.SequenceEqual(platformTag, managedTag, "Managed and platform AES-GCM tags differ.");
                            }

                            return Task.CompletedTask;
                        }),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "AeadWrappersSelectAnImplementationOnEveryPlatform",
                        displayName: "AesCcmCipher and AesGcmCipher round-trip on this platform whatever the platform AEAD support",
                        executeAsync: token =>
                        {
                            token.ThrowIfCancellationRequested();
                            byte[] key = RandomBytes(16);
                            byte[] aad = RandomBytes(32);
                            byte[] plaintext = RandomBytes(100);
                            byte[] ccmNonce = RandomBytes(11);
                            byte[] gcmNonce = RandomBytes(12);
                            AeadCipherResult ccm = AesCcmCipher.Encrypt(key, ccmNonce, plaintext, aad);
                            AeadCipherResult gcm = AesGcmCipher.Encrypt(key, gcmNonce, plaintext, aad);
                            TestAssertions.SequenceEqual(plaintext, AesCcmCipher.Decrypt(key, ccmNonce, ccm.Ciphertext, ccm.AuthenticationTag, aad), "AES-CCM round trip failed.");
                            TestAssertions.SequenceEqual(plaintext, AesGcmCipher.Decrypt(key, gcmNonce, gcm.Ciphertext, gcm.AuthenticationTag, aad), "AES-GCM round trip failed.");
                            return Task.CompletedTask;
                        })
                });
        }

        private static void AssertCcm(string key, string nonce, string aad, string plaintext, string expectedCiphertext, string expectedTag)
        {
            byte[] ciphertext = new byte[plaintext.Length / 2];
            byte[] tag = new byte[expectedTag.Length / 2];
            ManagedAesCcm.Encrypt(Convert.FromHexString(key), Convert.FromHexString(nonce), Convert.FromHexString(plaintext), ciphertext, tag, Convert.FromHexString(aad));
            TestAssertions.SequenceEqual(Convert.FromHexString(expectedCiphertext), ciphertext, "Unexpected AES-CCM ciphertext for nonce " + nonce + ".");
            TestAssertions.SequenceEqual(Convert.FromHexString(expectedTag), tag, "Unexpected AES-CCM tag for nonce " + nonce + ".");
            byte[] decrypted = new byte[ciphertext.Length];
            ManagedAesCcm.Decrypt(Convert.FromHexString(key), Convert.FromHexString(nonce), ciphertext, tag, decrypted, Convert.FromHexString(aad));
            TestAssertions.SequenceEqual(Convert.FromHexString(plaintext), decrypted, "AES-CCM decryption did not restore the plaintext.");
        }

        private static void AssertGcm(string key, string nonce, string aad, string plaintext, string expectedCiphertext, string expectedTag)
        {
            byte[] ciphertext = new byte[plaintext.Length / 2];
            byte[] tag = new byte[16];
            ManagedAesGcm.Encrypt(Convert.FromHexString(key), Convert.FromHexString(nonce), Convert.FromHexString(plaintext), ciphertext, tag, Convert.FromHexString(aad));
            TestAssertions.SequenceEqual(Convert.FromHexString(expectedCiphertext), ciphertext, "Unexpected AES-GCM ciphertext for key " + key + ".");
            TestAssertions.SequenceEqual(Convert.FromHexString(expectedTag), tag, "Unexpected AES-GCM tag for key " + key + ".");
            byte[] decrypted = new byte[ciphertext.Length];
            ManagedAesGcm.Decrypt(Convert.FromHexString(key), Convert.FromHexString(nonce), ciphertext, tag, decrypted, Convert.FromHexString(aad));
            TestAssertions.SequenceEqual(Convert.FromHexString(plaintext), decrypted, "AES-GCM decryption did not restore the plaintext.");
        }

        private static void Encrypt(bool ccm, byte[] key, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag, byte[] aad)
        {
            if (ccm)
            {
                ManagedAesCcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);
            }
            else
            {
                ManagedAesGcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);
            }
        }

        private static void Decrypt(bool ccm, byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] output, byte[] aad)
        {
            if (ccm)
            {
                ManagedAesCcm.Decrypt(key, nonce, ciphertext, tag, output, aad);
            }
            else
            {
                ManagedAesGcm.Decrypt(key, nonce, ciphertext, tag, output, aad);
            }
        }

        private static byte[] RandomBytes(int length)
        {
            byte[] value = new byte[length];
            RandomNumberGenerator.Fill(value);
            return value;
        }
    }
}
