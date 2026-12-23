namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// Kerberos cryptography and encoding known-answer tests: RFC 3961 n-fold, RFC 3962 and RFC 8009 string-to-key and
    /// encryption, and keytab and message codec round trips.
    /// </summary>
    internal static class KerberosCryptographySuiteBuilder
    {
        private const string SuiteId = "Security-KerberosCryptography";
        private const string AthenaSalt = "ATHENA.MIT.EDUraeburn";

        /// <summary>
        /// Build the suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Kerberos cryptography vectors (RFC 3961, RFC 3962, RFC 8009) and codecs",
                cases: new List<TestCaseDescriptor>
                {
                    Case("NFoldMatchesRfc3961Vectors", "n-fold matches the RFC 3961 appendix A.1 vectors", () =>
                    {
                        Expect("be072631276b1955", KerberosCryptography.NFold(Encoding.ASCII.GetBytes("012345"), 8), "64-fold(\"012345\")");
                        Expect("78a07b6caf85fa", KerberosCryptography.NFold(Encoding.ASCII.GetBytes("password"), 7), "56-fold(\"password\")");
                        Expect("6b65726265726f73", KerberosCryptography.NFold(Encoding.ASCII.GetBytes("kerberos"), 8), "64-fold(\"kerberos\")");
                        Expect("6b65726265726f737b9b5b2b93132b93", KerberosCryptography.NFold(Encoding.ASCII.GetBytes("kerberos"), 16), "128-fold(\"kerberos\")");
                    }),
                    Case("Rfc3962StringToKeyMatchesAppendixB", "AES-CTS-HMAC-SHA1-96 string-to-key matches RFC 3962 appendix B for 1, 2 and 1200 iterations", () =>
                    {
                        Expect("42263c6e89f4fc28b8df68ee09799f15", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes128CtsHmacSha196, "password", AthenaSalt, 1), "aes128, 1 iteration");
                        Expect("fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes256CtsHmacSha196, "password", AthenaSalt, 1), "aes256, 1 iteration");
                        Expect("c651bf29e2300ac27fa469d693bdda13", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes128CtsHmacSha196, "password", AthenaSalt, 2), "aes128, 2 iterations");
                        Expect("a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes256CtsHmacSha196, "password", AthenaSalt, 2), "aes256, 2 iterations");
                        Expect("4c01cd46d632d01e6dbe230a01ed642a", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes128CtsHmacSha196, "password", AthenaSalt, 1200), "aes128, 1200 iterations");
                        Expect("55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes256CtsHmacSha196, "password", AthenaSalt, 1200), "aes256, 1200 iterations");
                    }),
                    Case("Rfc8009StringToKeyMatchesAppendixA", "AES-CTS-HMAC-SHA2 string-to-key matches RFC 8009 appendix A (32768 iterations, raw salt)", () =>
                    {
                        byte[] salt = Concat(Hex("10df9dd783e5bc8acea1730e74355f61"), Encoding.ASCII.GetBytes(AthenaSalt));
                        Expect("089bca48b105ea6ea77ca5d2f39dc5e7", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes128CtsHmacSha256128, "password", salt, null), "aes128-sha256");
                        Expect("45bd806dbf6a833a9cffc1c94589a222367a79bc21c413718906e9f578a78467", KerberosCryptography.StringToKey(KerberosEncryptionType.Aes256CtsHmacSha384192, "password", salt, null), "aes256-sha384");
                    }),
                    Case("Rfc8009EncryptionMatchesAppendixA", "AES-CTS-HMAC-SHA256-128 encryption of the empty plaintext matches RFC 8009 appendix A", () =>
                    {
                        byte[] key = Hex("3705d96080c17728a0e800eab6e0d23c");
                        byte[] cipher = KerberosCryptography.Encrypt(KerberosEncryptionType.Aes128CtsHmacSha256128, key, 2, ReadOnlySpan<byte>.Empty, Hex("7e5895eaf2672435bad817f545a37148"));
                        Expect("ef85fb890bb8472f4dab20394dca781dad877eda39d50c870c0d5a0a8e48c718", cipher, "aes128-sha256 empty plaintext");
                        TestAssertions.True(KerberosCryptography.TryDecrypt(KerberosEncryptionType.Aes128CtsHmacSha256128, key, 2, cipher, out byte[]? plain) && plain!.Length == 0, "The vector must decrypt to the empty plaintext.");
                    }),
                    Case("EncryptionRoundTripsAndDetectsTampering", "All four AES types round-trip plaintexts of 0 to 69 bytes and refuse a modified ciphertext or the wrong key usage", () =>
                    {
                        foreach (KerberosEncryptionType type in KerberosTestTickets.AesTypes)
                        {
                            byte[] key = KerberosCryptography.GenerateRandomKey(type);

                            for (int length = 0; length < 70; length++)
                            {
                                byte[] plaintext = new byte[length];
                                System.Security.Cryptography.RandomNumberGenerator.Fill(plaintext);
                                byte[] cipher = KerberosCryptography.Encrypt(type, key, 11, plaintext);
                                TestAssertions.True(KerberosCryptography.TryDecrypt(type, key, 11, cipher, out byte[]? decrypted), type + " length " + length + " must decrypt.");
                                TestAssertions.SequenceEqual(plaintext, decrypted!, type + " length " + length + " must round-trip.");
                                TestAssertions.False(KerberosCryptography.TryDecrypt(type, key, 12, cipher, out byte[]? _), type + " must refuse another key usage.");
                                cipher[cipher.Length - 1] ^= 1;
                                TestAssertions.False(KerberosCryptography.TryDecrypt(type, key, 11, cipher, out byte[]? _), type + " must refuse a modified ciphertext.");
                            }
                        }
                    }),
                    Case("UnimplementedEncryptionTypesAreReported", "DES, triple DES and RC4-HMAC are reported as not implemented", () =>
                    {
                        TestAssertions.False(KerberosCryptography.IsSupported(KerberosEncryptionType.Rc4Hmac), "rc4-hmac is not implemented.");
                        TestAssertions.False(KerberosCryptography.IsSupported(KerberosEncryptionType.DesCbcMd5), "des-cbc-md5 is not implemented.");
                        TestAssertions.False(KerberosCryptography.IsSupported(KerberosEncryptionType.Des3CbcSha1), "des3-cbc-sha1 is not implemented.");
                        TestAssertions.Throws<NotSupportedException>(() => KerberosCryptography.GenerateRandomKey(KerberosEncryptionType.Rc4Hmac), "Key generation for rc4-hmac must fail.");
                    }),
                    Case("KeytabRoundTrips", "A keytab written in MIT format 0x0502 reads back with principals, kvnos and keys", () =>
                    {
                        List<KerberosKeytabEntry> entries = KerberosTestTickets.CreateKeytab(new KerberosKey[]
                        {
                            KerberosTestTickets.CreateServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196, 3),
                            KerberosTestTickets.CreateServiceKey(KerberosEncryptionType.Aes128CtsHmacSha256128, 300)
                        });
                        byte[] encoded = KerberosKeytab.Write(entries);
                        TestAssertions.Equal((byte)0x05, encoded[0], "Keytab must start with 0x05.");
                        TestAssertions.Equal((byte)0x02, encoded[1], "Keytab version must be 0x02.");
                        IReadOnlyList<KerberosKeytabEntry> read = KerberosKeytab.Read(encoded);
                        TestAssertions.Equal(2, read.Count, "Both entries must read back.");

                        for (int index = 0; index < read.Count; index++)
                        {
                            TestAssertions.Equal(entries[index].Realm, read[index].Realm, "Realm must round-trip.");
                            TestAssertions.True(entries[index].Principal.ComponentsEqual(read[index].Principal, StringComparison.Ordinal), "Principal must round-trip.");
                            TestAssertions.Equal(entries[index].Key.EncryptionType, read[index].Key.EncryptionType, "Encryption type must round-trip.");
                            TestAssertions.Equal(entries[index].Key.KeyVersionNumber, read[index].Key.KeyVersionNumber, "A kvno above 255 must round-trip through the 32-bit field.");
                            TestAssertions.SequenceEqual(entries[index].Key.KeyValue.ToArray(), read[index].Key.KeyValue.ToArray(), "Key must round-trip.");
                        }
                    }),
                    Case("TicketAndAuthenticatorCodecsRoundTrip", "Ticket, EncTicketPart, AP-REQ and the GSS-API framing encode and decode to the same values", () =>
                    {
                        KerberosKey serviceKey = KerberosTestTickets.CreateServiceKey(KerberosEncryptionType.Aes256CtsHmacSha196);
                        KerberosCredential credential = KerberosTestTickets.Issue(serviceKey);
                        KerberosTicket ticket = KerberosMessageCodec.DecodeTicket(credential.Ticket.ToArray());
                        TestAssertions.SequenceEqual(credential.Ticket.ToArray(), KerberosMessageCodec.EncodeTicket(ticket), "Ticket must re-encode identically.");
                        TestAssertions.True(KerberosCryptography.TryDecrypt(serviceKey.EncryptionType, serviceKey.KeyValue, 2, ticket.EncryptedPart.Cipher, out byte[]? plain), "Ticket must decrypt with key usage 2.");
                        KerberosEncTicketPart part = KerberosMessageCodec.DecodeEncTicketPart(plain!);
                        TestAssertions.SequenceEqual(plain!, KerberosMessageCodec.EncodeEncTicketPart(part), "EncTicketPart must re-encode identically.");
                        TestAssertions.Equal(KerberosTestTickets.ClientUser, part.ClientName!.ToString(), "Client name must decode.");
                        KerberosInitiatorContext context = KerberosInitiatorContext.Create(credential);
                        byte[] token = context.GetInitialContextToken();
                        KerberosGssToken.Unwrap(token, out string oid, out ushort tokenId, out ReadOnlyMemory<byte> message);
                        TestAssertions.Equal(SpnegoMechanismOid.Kerberos, oid, "Token must carry the Kerberos OID.");
                        TestAssertions.Equal(KerberosGssToken.TokenIdApRequest, tokenId, "TOK_ID must be 01 00.");
                        TestAssertions.True(KerberosMessageCodec.LooksLikeApRequest(message.Span), "Inner message must be an AP-REQ.");
                        KerberosApRequest request = KerberosMessageCodec.DecodeApRequest(message);
                        TestAssertions.Equal(KerberosApRequest.OptionMutualRequired, request.Options, "Mutual authentication must be requested.");
                        TestAssertions.Throws<ProtocolEncodingException>(() => KerberosMessageCodec.DecodeApRequest(new byte[] { 0x6E, 0x01, 0x00 }), "A truncated AP-REQ must fail to decode.");
                    })
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Action body)
        {
            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: token =>
                {
                    token.ThrowIfCancellationRequested();
                    body();
                    return Task.CompletedTask;
                });
        }

        private static void Expect(string expectedHex, byte[] actual, string label)
        {
            TestAssertions.Equal(expectedHex, Convert.ToHexString(actual).ToLowerInvariant(), label + " must match the RFC vector.");
        }

        private static byte[] Hex(string value)
        {
            return Convert.FromHexString(value);
        }

        private static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }
    }
}
