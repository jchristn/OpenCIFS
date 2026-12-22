namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Server NEGOTIATE context processing ([MS-SMB2] 2.2.3.1, 3.3.5.4): every MUST, positive and malformed.
    /// </summary>
    internal static class SecurityNegotiateContextSuiteBuilder
    {
        private const string SuiteId = "Security-NegotiateContexts";

        private static readonly SmbCipherAlgorithmId[] AllCiphers = new[]
        {
            SmbCipherAlgorithmId.Aes128Ccm,
            SmbCipherAlgorithmId.Aes128Gcm,
            SmbCipherAlgorithmId.Aes256Ccm,
            SmbCipherAlgorithmId.Aes256Gcm
        };

        private static readonly SigningAlgorithmId[] AllSigning = new[]
        {
            SigningAlgorithmId.HmacSha256,
            SigningAlgorithmId.AesCmac,
            SigningAlgorithmId.AesGmac
        };

        /// <summary>
        /// Build the negotiate-context suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "SMB 3.1.1 NEGOTIATE context processing",
                cases: new List<TestCaseDescriptor>
                {
                    Case(
                        "AcceptsWindowsNegotiateRequestBytesAndSelectsSmb311WithGcm",
                        "Server accepts the Windows 10 NEGOTIATE request bytes from the Microsoft vector and selects SMB 3.1.1 with AES-128-GCM",
                        () =>
                        {
                            byte[] packet = Convert.FromHexString(SecurityTestVectors.GcmNegReq);
                            Smb2NegotiateResponse response = Expect(NewHost(), packet.AsSpan(64).ToArray(), NtStatus.Success);
                            TestAssertions.Equal(SmbDialect.Smb311, response.Dialect, "Expected SMB 3.1.1.");
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes128Gcm, SelectedCipher(response), "Expected AES-128-GCM.");
                            TestAssertions.True(SecurityTestSupport.FindContext(response, Smb2NegotiateContextType.SigningCapabilities) == null, "No signing context may be returned when the client sent none.");
                        }),
                    Case(
                        "BuildsPreauthResponseContextWithSha512AndFreshSalt",
                        "Server builds exactly one PREAUTH_INTEGRITY_CAPABILITIES response context with HashAlgorithmCount 1, SHA-512, and a fresh random salt",
                        () =>
                        {
                            Smb2NegotiateResponse first = Expect(NewHost(), SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning).ToByteArray(), NtStatus.Success);
                            Smb2NegotiateResponse second = Expect(NewHost(), SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning).ToByteArray(), NtStatus.Success);
                            PreauthIntegrityCapabilities firstPreauth = PreauthIntegrityCapabilities.ReadFrom(SecurityTestSupport.FindContext(first, Smb2NegotiateContextType.PreauthIntegrityCapabilities)!.Payload);
                            PreauthIntegrityCapabilities secondPreauth = PreauthIntegrityCapabilities.ReadFrom(SecurityTestSupport.FindContext(second, Smb2NegotiateContextType.PreauthIntegrityCapabilities)!.Payload);
                            TestAssertions.Equal(1, firstPreauth.HashAlgorithms.Length, "HashAlgorithmCount must be 1.");
                            TestAssertions.Equal(HashAlgorithmId.Sha512, firstPreauth.HashAlgorithms[0], "HashAlgorithms[0] must be SHA-512.");
                            TestAssertions.Equal(32, firstPreauth.Salt.Length, "Expected a 32-byte salt.");
                            TestAssertions.False(firstPreauth.Salt.AsSpan().SequenceEqual(secondPreauth.Salt), "Each response needs a unique salt.");
                        }),
                    Case(
                        "SelectsCipherInServerPreferenceOrder",
                        "Server selects the cipher in server preference order (AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM) regardless of the client order",
                        () =>
                        {
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes128Gcm, NegotiateCipher(null, AllCiphers), "All four offered.");
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes128Ccm, NegotiateCipher(null, new[] { SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes128Ccm }), "CCM pair.");
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes256Gcm, NegotiateCipher(null, new[] { SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes256Gcm }), "AES-256 pair.");
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes256Ccm, NegotiateCipher(null, new[] { SmbCipherAlgorithmId.Aes256Ccm }), "AES-256-CCM only.");
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes256Ccm, NegotiateCipher(new[] { SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes128Gcm }, AllCiphers), "Configured server order.");
                        }),
                    Case(
                        "ReturnsCipherZeroContextWhenNoCipherIsCommon",
                        "Server returns an ENCRYPTION_CAPABILITIES context with cipher 0 when no cipher is common, and leaves GLOBAL_CAP_ENCRYPTION clear",
                        () =>
                        {
                            Smb2NegotiateResponse response = Expect(NewHost(), SecurityTestSupport.CreateSmb311Request(new[] { (SmbCipherAlgorithmId)0x0099 }, null).ToByteArray(), NtStatus.Success);
                            TestAssertions.Equal((SmbCipherAlgorithmId)0, SelectedCipher(response), "Expected Ciphers[0] = 0.");
                            TestAssertions.True((response.Capabilities & Smb2GlobalCapabilities.Encryption) == 0, "SMB 3.1.1 responses never set GLOBAL_CAP_ENCRYPTION.");
                        }),
                    Case(
                        "OmitsEncryptionContextWhenClientSentNone",
                        "Server omits the ENCRYPTION_CAPABILITIES response context when the client sent none",
                        () =>
                        {
                            Smb2NegotiateResponse response = Expect(NewHost(), SecurityTestSupport.CreateSmb311Request(null, null).ToByteArray(), NtStatus.Success);
                            TestAssertions.True(SecurityTestSupport.FindContext(response, Smb2NegotiateContextType.EncryptionCapabilities) == null, "No encryption context expected.");
                            TestAssertions.True((response.Capabilities & Smb2GlobalCapabilities.Encryption) == 0, "SMB 3.1.1 responses never set GLOBAL_CAP_ENCRYPTION.");
                        }),
                    Case(
                        "SelectsSigningAlgorithmInServerPreferenceOrder",
                        "Server selects AES-GMAC, then AES-CMAC, then HMAC-SHA256 from the client SIGNING_CAPABILITIES and returns one algorithm",
                        () =>
                        {
                            TestAssertions.Equal(SigningAlgorithmId.AesGmac, NegotiateSigning(AllSigning), "All three offered.");
                            TestAssertions.Equal(SigningAlgorithmId.AesCmac, NegotiateSigning(new[] { SigningAlgorithmId.HmacSha256, SigningAlgorithmId.AesCmac }), "CMAC and HMAC.");
                            TestAssertions.Equal(SigningAlgorithmId.HmacSha256, NegotiateSigning(new[] { SigningAlgorithmId.HmacSha256 }), "HMAC only.");
                        }),
                    Case(
                        "FallsBackToAesCmacWhenNoSigningAlgorithmIsCommon",
                        "Server answers AES-CMAC when the client offers only unknown signing algorithms",
                        () => TestAssertions.Equal(SigningAlgorithmId.AesCmac, NegotiateSigning(new[] { (SigningAlgorithmId)0x0042 }), "Expected the AES-CMAC fallback.")),
                    Case(
                        "IgnoresNetnameCompressionRdmaTransportAndUnknownContexts",
                        "Server ignores NETNAME, unsupported COMPRESSION, RDMA_TRANSFORM, TRANSPORT, and unknown contexts and returns no response context for them",
                        () =>
                        {
                            List<Smb2NegotiateContextEntry> extra = new List<Smb2NegotiateContextEntry>
                            {
                                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.Netname, Payload = new NetnameNegotiateContext { ServerName = "files.example.test" }.ToByteArray() },
                                SecurityTestSupport.Raw(Smb2NegotiateContextType.CompressionCapabilities, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00),
                                SecurityTestSupport.Raw(Smb2NegotiateContextType.RdmaTransformCapabilities, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00),
                                SecurityTestSupport.Raw(Smb2NegotiateContextType.TransportCapabilities, 0x01, 0x00, 0x00, 0x00),
                                SecurityTestSupport.Raw((Smb2NegotiateContextType)0x7777, 0xAB)
                            };
                            OpenCifsServerHost host = NewHost();
                            Smb2NegotiateResponse response = Expect(host, SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning, extra).ToByteArray(), NtStatus.Success);

                            foreach (Smb2NegotiateContextEntry entry in response.DecodeNegotiateContextEntries())
                            {
                                TestAssertions.True(
                                    entry.ContextType == Smb2NegotiateContextType.PreauthIntegrityCapabilities ||
                                    entry.ContextType == Smb2NegotiateContextType.EncryptionCapabilities ||
                                    entry.ContextType == Smb2NegotiateContextType.SigningCapabilities,
                                    "Unexpected response context " + entry.ContextType + ".");
                            }

                            TestAssertions.Equal(3, (int)response.NegotiateContextCount, "Expected preauth, encryption, and signing response contexts only.");
                        }),
                    Case(
                        "RejectsMissingPreauthContextWithInvalidParameter",
                        "Server rejects an SMB 3.1.1 NEGOTIATE without PREAUTH_INTEGRITY_CAPABILITIES with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(SecurityTestSupport.CreateSmb311Request(AllCiphers, null, includePreauth: false), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsDuplicatePreauthContextWithInvalidParameter",
                        "Server rejects two PREAUTH_INTEGRITY_CAPABILITIES contexts with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(SecurityTestSupport.CreateSmb311Request(AllCiphers, null, new[] { SecurityTestSupport.CreatePreauthEntry(new[] { HashAlgorithmId.Sha512 }) }), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsDuplicateEncryptionContextWithInvalidParameter",
                        "Server rejects two ENCRYPTION_CAPABILITIES contexts with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(SecurityTestSupport.CreateSmb311Request(AllCiphers, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.EncryptionCapabilities, 0x01, 0x00, 0x02, 0x00) }), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsDuplicateSigningContextWithInvalidParameter",
                        "Server rejects two SIGNING_CAPABILITIES contexts with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, AllSigning, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.SigningCapabilities, 0x01, 0x00, 0x01, 0x00) }), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsDuplicateCompressionContextWithInvalidParameter",
                        "Server rejects two COMPRESSION_CAPABILITIES contexts with STATUS_INVALID_PARAMETER even though compression is unsupported",
                        () =>
                        {
                            Smb2NegotiateContextEntry compression = SecurityTestSupport.Raw(Smb2NegotiateContextType.CompressionCapabilities, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00);
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { compression, compression }), NtStatus.InvalidParameter);
                        }),
                    Case(
                        "RejectsDuplicateRdmaTransformContextWithInvalidParameter",
                        "Server rejects two RDMA_TRANSFORM_CAPABILITIES contexts with STATUS_INVALID_PARAMETER even though RDMA is unsupported",
                        () =>
                        {
                            Smb2NegotiateContextEntry rdma = SecurityTestSupport.Raw(Smb2NegotiateContextType.RdmaTransformCapabilities, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00);
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { rdma, rdma }), NtStatus.InvalidParameter);
                        }),
                    Case(
                        "RejectsTruncatedPreauthContextWithInvalidParameter",
                        "Server rejects a PREAUTH_INTEGRITY_CAPABILITIES context whose DataLength is shorter than its declared counts with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(RequestWithPreauthPayload(new byte[] { 0x01, 0x00, 0x20, 0x00, 0x01, 0x00 }), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsPreauthContextShorterThanFixedFieldsWithInvalidParameter",
                        "Server rejects a PREAUTH_INTEGRITY_CAPABILITIES context shorter than its fixed fields with STATUS_INVALID_PARAMETER",
                        () => ExpectStatus(RequestWithPreauthPayload(new byte[] { 0x01, 0x00 }), NtStatus.InvalidParameter)),
                    Case(
                        "RejectsPreauthWithoutSha512WithNoPreauthIntegrityHashOverlap",
                        "Server rejects a PREAUTH_INTEGRITY_CAPABILITIES context that offers no SHA-512 with STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP (0xC05D0000)",
                        () =>
                        {
                            TestAssertions.Equal(0xC05D0000u, (uint)NtStatus.SmbNoPreauthIntegrityHashOverlap, "Unexpected NTSTATUS value.");
                            Smb2NegotiateRequest request = SecurityTestSupport.CreateSmb311Request(AllCiphers, null, includePreauth: false);
                            List<Smb2NegotiateContextEntry> entries = new List<Smb2NegotiateContextEntry>(request.DecodeNegotiateContextEntries());
                            entries.Insert(0, SecurityTestSupport.CreatePreauthEntry(new[] { (HashAlgorithmId)0x0002 }));
                            request.SetNegotiateContextEntries(entries);
                            ExpectStatus(request, NtStatus.SmbNoPreauthIntegrityHashOverlap);
                        }),
                    Case(
                        "RejectsTruncatedEncryptionContextWithInvalidParameter",
                        "Server rejects an ENCRYPTION_CAPABILITIES context whose CipherCount overruns DataLength, or is zero, with STATUS_INVALID_PARAMETER",
                        () =>
                        {
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.EncryptionCapabilities, 0x03, 0x00, 0x01, 0x00) }), NtStatus.InvalidParameter);
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.EncryptionCapabilities, 0x00, 0x00) }), NtStatus.InvalidParameter);
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.EncryptionCapabilities, 0x01) }), NtStatus.InvalidParameter);
                        }),
                    Case(
                        "RejectsZeroOrTruncatedSigningContextWithInvalidParameter",
                        "Server rejects a SIGNING_CAPABILITIES context with SigningAlgorithmCount 0 or a short DataLength with STATUS_INVALID_PARAMETER",
                        () =>
                        {
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.SigningCapabilities, 0x00, 0x00) }), NtStatus.InvalidParameter);
                            ExpectStatus(SecurityTestSupport.CreateSmb311Request(null, null, new[] { SecurityTestSupport.Raw(Smb2NegotiateContextType.SigningCapabilities, 0x02, 0x00, 0x01, 0x00) }), NtStatus.InvalidParameter);
                        }),
                    Case(
                        "RejectsMalformedContextListWithInvalidParameter",
                        "Server rejects a NegotiateContextList whose count overruns the request with STATUS_INVALID_PARAMETER",
                        () =>
                        {
                            Smb2NegotiateRequest request = SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning);
                            request.NegotiateContextCount = 9;
                            ExpectStatus(request, NtStatus.InvalidParameter);
                        }),
                    Case(
                        "RejectsZeroDialectCountWithInvalidParameter",
                        "Server rejects a NEGOTIATE request with DialectCount 0 with STATUS_INVALID_PARAMETER",
                        () =>
                        {
                            byte[] body = new Smb2NegotiateRequest { Dialects = new[] { SmbDialect.Smb21 } }.ToByteArray();
                            body[2] = 0;
                            body[3] = 0;
                            TestAssertions.Equal(NtStatus.InvalidParameter, SecurityTestSupport.SendNegotiate(NewHost(), body).Status, "Expected STATUS_INVALID_PARAMETER.");
                        }),
                    Case(
                        "RejectsNoCommonDialectWithNotSupported",
                        "Server rejects a NEGOTIATE request without a common dialect with STATUS_NOT_SUPPORTED",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MinimumDialect = SmbDialect.Smb311, MaximumDialect = SmbDialect.Smb311 });
                            byte[] body = new Smb2NegotiateRequest { Dialects = new[] { SmbDialect.Smb2002, SmbDialect.Smb21 } }.ToByteArray();
                            TestAssertions.Equal(NtStatus.NotSupported, SecurityTestSupport.SendNegotiate(host, body).Status, "Expected STATUS_NOT_SUPPORTED.");
                        }),
                    Case(
                        "IgnoresContextsWhenSmb311IsNotSelected",
                        "Server ignores even malformed negotiate contexts when it selects a dialect below SMB 3.1.1",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb302, RequireEncryptionForSmb3 = false });
                            Smb2NegotiateResponse response = Expect(host, RequestWithPreauthPayload(new byte[] { 0x01 }).ToByteArray(), NtStatus.Success);
                            TestAssertions.Equal(SmbDialect.Smb302, response.Dialect, "Expected SMB 3.0.2.");
                            TestAssertions.Equal(0, (int)response.NegotiateContextCount, "No contexts may be returned below SMB 3.1.1.");
                            TestAssertions.True(host.GetCurrentPreauthIntegrityHash() == null, "No preauth hash below SMB 3.1.1.");
                        }),
                    Case(
                        "AdvertisesGlobalCapEncryptionOnlyForSmb30xWhenClientSetsIt",
                        "Server sets GLOBAL_CAP_ENCRYPTION only for SMB 3.0 and 3.0.2 and only when the client set it ([MS-SMB2] 3.3.5.4)",
                        () =>
                        {
                            OpenCifsServerOptions options = new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb302, RequireEncryptionForSmb3 = false };
                            Smb2NegotiateResponse withCap = Expect(new OpenCifsServerHost(options), new Smb2NegotiateRequest { Capabilities = Smb2GlobalCapabilities.Encryption, Dialects = new[] { SmbDialect.Smb302 } }.ToByteArray(), NtStatus.Success);
                            Smb2NegotiateResponse withoutCap = Expect(new OpenCifsServerHost(options), new Smb2NegotiateRequest { Dialects = new[] { SmbDialect.Smb302 } }.ToByteArray(), NtStatus.Success);
                            TestAssertions.True((withCap.Capabilities & Smb2GlobalCapabilities.Encryption) != 0, "Expected GLOBAL_CAP_ENCRYPTION when the client set it.");
                            TestAssertions.True((withoutCap.Capabilities & Smb2GlobalCapabilities.Encryption) == 0, "GLOBAL_CAP_ENCRYPTION must stay clear when the client did not set it.");
                        }),
                    Case(
                        "HashesRawNegotiateRequestAndResponseIntoConnectionPreauthHash",
                        "Server hashes the NEGOTIATE request as received and the response as sent into Connection.PreauthIntegrityHashValue",
                        () =>
                        {
                            OpenCifsServerHost host = NewHost();
                            byte[] body = SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning).ToByteArray();
                            Smb2Header header = SecurityTestSupport.CreateHeader(Smb2Command.Negotiate, 0, 0);
                            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(header, body) }));
                            PreauthIntegrityHashAccumulator expected = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
                            expected.Append(Concat(header.ToByteArray(), body));
                            expected.Append(Concat(response.Entries[0].Header.ToByteArray(), response.Entries[0].Payload));
                            TestAssertions.SequenceEqual(expected.CurrentHash, host.GetCurrentPreauthIntegrityHash()!, "Unexpected connection preauth hash.");
                        }),
                    Case(
                        "RejectsSecondNegotiateOnNegotiatedConnectionByTerminating",
                        "Server terminates the connection (no reply) on a second NEGOTIATE after negotiation completed ([MS-SMB2] 3.3.5.4)",
                        () =>
                        {
                            OpenCifsServerHost host = NewHost();
                            byte[] body = SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning).ToByteArray();
                            Expect(host, body, NtStatus.Success);
                            TestAssertions.Throws<ProtocolValidationException>(() => SecurityTestSupport.SendNegotiate(host, body), "Expected the second NEGOTIATE to terminate the connection.");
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

        private static OpenCifsServerHost NewHost()
        {
            return new OpenCifsServerHost(new OpenCifsServerOptions());
        }

        private static Smb2NegotiateResponse Expect(OpenCifsServerHost host, byte[] body, NtStatus status)
        {
            SecurityNegotiateOutcome outcome = SecurityTestSupport.SendNegotiate(host, body);
            TestAssertions.Equal(status, outcome.Status, "Unexpected NEGOTIATE status.");
            return outcome.Response!;
        }

        private static void ExpectStatus(Smb2NegotiateRequest request, NtStatus status)
        {
            TestAssertions.Equal(status, SecurityTestSupport.SendNegotiate(NewHost(), request.ToByteArray()).Status, "Unexpected NEGOTIATE status.");
        }

        private static Smb2NegotiateRequest RequestWithPreauthPayload(byte[] payload)
        {
            Smb2NegotiateRequest request = SecurityTestSupport.CreateSmb311Request(AllCiphers, null, includePreauth: false);
            List<Smb2NegotiateContextEntry> entries = new List<Smb2NegotiateContextEntry>(request.DecodeNegotiateContextEntries());
            entries.Insert(0, SecurityTestSupport.Raw(Smb2NegotiateContextType.PreauthIntegrityCapabilities, payload));
            request.SetNegotiateContextEntries(entries);
            return request;
        }

        private static SmbCipherAlgorithmId SelectedCipher(Smb2NegotiateResponse response)
        {
            Smb2NegotiateContextEntry? entry = SecurityTestSupport.FindContext(response, Smb2NegotiateContextType.EncryptionCapabilities);
            TestAssertions.True(entry != null, "Expected an ENCRYPTION_CAPABILITIES response context.");
            TestAssertions.Equal(4, entry!.Payload.Length, "The response context carries CipherCount 1 and one cipher.");
            TestAssertions.Equal((byte)1, entry.Payload[0], "CipherCount must be 1.");
            return (SmbCipherAlgorithmId)BitConverter.ToUInt16(entry.Payload, 2);
        }

        private static SmbCipherAlgorithmId NegotiateCipher(SmbCipherAlgorithmId[]? serverOrder, SmbCipherAlgorithmId[] clientOffer)
        {
            OpenCifsServerOptions options = new OpenCifsServerOptions();

            if (serverOrder != null)
            {
                options.EncryptionCiphers = serverOrder;
            }

            return SelectedCipher(Expect(new OpenCifsServerHost(options), SecurityTestSupport.CreateSmb311Request(clientOffer, null).ToByteArray(), NtStatus.Success));
        }

        private static SigningAlgorithmId NegotiateSigning(SigningAlgorithmId[] clientOffer)
        {
            Smb2NegotiateResponse response = Expect(NewHost(), SecurityTestSupport.CreateSmb311Request(AllCiphers, clientOffer).ToByteArray(), NtStatus.Success);
            Smb2NegotiateContextEntry? entry = SecurityTestSupport.FindContext(response, Smb2NegotiateContextType.SigningCapabilities);
            TestAssertions.True(entry != null, "Expected a SIGNING_CAPABILITIES response context.");
            SigningCapabilities signing = SigningCapabilities.ReadFrom(entry!.Payload);
            TestAssertions.Equal(1, signing.SigningAlgorithms.Length, "SigningAlgorithmCount must be 1.");
            return signing.SigningAlgorithms[0];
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
