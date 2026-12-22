namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using OpenCIFS.Server.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Dialect selection from the NEGOTIATE Dialects array ([MS-SMB2] 2.2.3, 3.3.5.4) and the VALIDATE_NEGOTIATE_INFO
    /// dialect comparison (3.3.5.15.12): values the server does not recognize are ignored, never rejected, and a
    /// received request fails only for DialectCount 0 or when no dialect is common.
    /// </summary>
    internal static class SecurityNegotiateDialectSuiteBuilder
    {
        private const string SuiteId = "Security-NegotiateDialects";
        private const int DialectCountOffset = 2;
        private const int DialectArrayOffset = 36;
        private const int SecurityModeOffset = 4;
        private const int ClientGuidOffset = 12;
        private const int ClientGuidLength = 16;
        private const ushort UnknownSmb2Revision = 0x0222;
        private const ushort UnknownSmb3Revision = 0x0399;
        private const ushort UnknownFutureRevision = 0x0400;
        private const ushort WildcardRevision = 0x02FF;
        private const ushort AllBitsRevision = 0xFFFF;
        private const ushort NextSmb3Revision = 0x0312;
        private const int ValidateDialectCountOffset = 22;
        private const int ValidateDialectArrayOffset = 24;

        private static readonly SmbCipherAlgorithmId[] AllCiphers = new[]
        {
            SmbCipherAlgorithmId.Aes128Gcm,
            SmbCipherAlgorithmId.Aes128Ccm,
            SmbCipherAlgorithmId.Aes256Gcm,
            SmbCipherAlgorithmId.Aes256Ccm
        };

        private static readonly SigningAlgorithmId[] AllSigning = new[]
        {
            SigningAlgorithmId.AesGmac,
            SigningAlgorithmId.AesCmac,
            SigningAlgorithmId.HmacSha256
        };

        internal static TestSuiteDescriptor Build()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Security: NEGOTIATE dialect selection and the received-request checks a server applies",
                cases: new List<TestCaseDescriptor>
                {
                    Case(
                        "ParserSetsAsideUnknownValuesBesideKnownOnes",
                        "Parser keeps known dialects and sets aside unknown values mixed among them ([MS-SMB2] 2.2.3, 3.3.5.4)",
                        () =>
                        {
                            byte[] body = CreateBody(0x0202, UnknownSmb2Revision, 0x0210, AllBitsRevision);
                            Smb2NegotiateRequest request = Smb2NegotiateRequest.ReadFrom(body);
                            TestAssertions.Equal(4, request.DialectCount, "DialectCount must stay the wire value.");
                            ExpectSequence(new[] { SmbDialect.Smb2002, SmbDialect.Smb21 }, request.Dialects, "Unexpected recognized dialects.");
                            ExpectSequence(new[] { UnknownSmb2Revision, AllBitsRevision }, request.UnrecognizedDialectValues, "Unexpected unrecognized dialect values.");
                            Smb2NegotiateRequestValidator.Validate(request);
                        }),
                    Case(
                        "ParserAcceptsOnlyUnknownValues",
                        "Parser accepts a Dialects array of only unknown values, leaving the failure to dialect selection",
                        () =>
                        {
                            byte[] body = CreateBody(UnknownFutureRevision, WildcardRevision);
                            Smb2NegotiateRequest request = Smb2NegotiateRequest.ReadFrom(body);
                            TestAssertions.Equal(2, request.DialectCount, "DialectCount must stay the wire value.");
                            TestAssertions.Equal(0, request.Dialects.Length, "No dialect is recognized.");
                            ExpectSequence(new[] { UnknownFutureRevision, WildcardRevision }, request.UnrecognizedDialectValues, "Unexpected unrecognized dialect values.");
                            Smb2NegotiateRequestValidator.Validate(request);
                            TestAssertions.SequenceEqual(body, request.ToByteArray(), "An all-unknown request must round-trip.");
                        }),
                    Case(
                        "ParserKeepsSmb311ContextsBesideUnknownValues",
                        "Parser reads the SMB 3.1.1 context list at its offset when unknown values widen the Dialects array",
                        () =>
                        {
                            Smb2NegotiateRequest original = SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning);
                            original.UnrecognizedDialectValues = new[] { UnknownFutureRevision, AllBitsRevision, UnknownSmb3Revision };
                            byte[] body = original.ToByteArray();
                            Smb2NegotiateRequest parsed = Smb2NegotiateRequest.ReadFrom(body);
                            TestAssertions.Equal(8, parsed.DialectCount, "DialectCount must count the unknown values.");
                            TestAssertions.Equal(original.NegotiateContextCount, parsed.NegotiateContextCount, "Unexpected context count.");
                            TestAssertions.Equal(original.DecodeNegotiateContextEntries().Length, parsed.DecodeNegotiateContextEntries().Length, "The context list must decode at the wire offset.");
                            TestAssertions.SequenceEqual(body, parsed.ToByteArray(), "The request must round-trip.");
                        }),
                    Case(
                        "ParserRejectsDialectArrayPastPayload",
                        "Parser rejects a DialectCount that runs past the payload",
                        () =>
                        {
                            byte[] body = CreateBody(0x0202, UnknownSmb2Revision);
                            body[DialectCountOffset] = 3;
                            TestAssertions.Throws<ProtocolEncodingException>(() => Smb2NegotiateRequest.ReadFrom(body), "Expected a truncated Dialects array to fail to parse.");
                        }),
                    Case(
                        "SelectsGreatestCommonDialectAmongUnknownValues",
                        "Server selects the greatest common dialect and ignores unknown values mixed among known ones ([MS-SMB2] 3.3.5.4)",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb302, RequireEncryptionForSmb3 = false });
                            byte[] body = CreateBody(AllBitsRevision, 0x0202, UnknownSmb3Revision, 0x0302, UnknownFutureRevision, 0x0210);
                            SecurityNegotiateOutcome outcome = SecurityTestSupport.SendNegotiate(host, body);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Unknown dialect values must not fail the request.");
                            TestAssertions.Equal(SmbDialect.Smb302, outcome.Response!.Dialect, "Expected the greatest common dialect, SMB 3.0.2.");
                        }),
                    Case(
                        "SelectsSmb311BesideUnknownValuesAndHashesRawRequest",
                        "Server selects SMB 3.1.1 beside unknown values and hashes the request bytes as received",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions());
                            Smb2NegotiateRequest request = SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning);
                            request.UnrecognizedDialectValues = new[] { NextSmb3Revision, UnknownFutureRevision };
                            byte[] body = request.ToByteArray();

                            // Move an unknown value to the front so the raw order differs from the order ToByteArray writes.
                            int lastDialectOffset = DialectArrayOffset + ((request.DialectCount - 1) * sizeof(ushort));
                            SwapWords(body, DialectArrayOffset, lastDialectOffset);

                            Smb2Header header = SecurityTestSupport.CreateHeader(Smb2Command.Negotiate, 0, 0);
                            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[] { new Smb2CompoundPacketEntry(header, body) }));
                            TestAssertions.Equal(NtStatus.Success, response.Entries[0].Header.Status, "Unknown dialect values must not fail the request.");
                            Smb2NegotiateResponse negotiateResponse = Smb2NegotiateResponse.ReadFrom(response.Entries[0].Payload);
                            TestAssertions.Equal(SmbDialect.Smb311, negotiateResponse.Dialect, "Expected SMB 3.1.1.");
                            TestAssertions.True(SecurityTestSupport.FindContext(negotiateResponse, Smb2NegotiateContextType.PreauthIntegrityCapabilities) != null, "Expected the preauth context in the response.");

                            PreauthIntegrityHashAccumulator expected = new PreauthIntegrityHashAccumulator(HashAlgorithmId.Sha512);
                            expected.Append(Concat(header.ToByteArray(), body));
                            expected.Append(Concat(response.Entries[0].Header.ToByteArray(), response.Entries[0].Payload));
                            TestAssertions.SequenceEqual(expected.CurrentHash, host.GetCurrentPreauthIntegrityHash()!, "The preauth hash must cover the request as received.");
                        }),
                    Case(
                        "RejectsOnlyUnknownValuesWithNotSupported",
                        "Server fails a Dialects array of only unknown values with STATUS_NOT_SUPPORTED and accepts a later valid NEGOTIATE",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions());
                            byte[] body = CreateBody(UnknownFutureRevision, AllBitsRevision, WildcardRevision);
                            TestAssertions.Equal(NtStatus.NotSupported, SecurityTestSupport.SendNegotiate(host, body).Status, "Expected STATUS_NOT_SUPPORTED.");
                            Smb2CompoundPacket retry = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[]
                            {
                                new Smb2CompoundPacketEntry(SecurityTestSupport.CreateHeader(Smb2Command.Negotiate, 1, 0), SecurityTestSupport.CreateSmb311Request(AllCiphers, AllSigning).ToByteArray())
                            }));
                            TestAssertions.Equal(NtStatus.Success, retry.Entries[0].Header.Status, "A failed NEGOTIATE must leave the connection unnegotiated.");
                        }),
                    Case(
                        "RejectsUnknownValuesBesideUnimplementedDialectsWithNotSupported",
                        "Server fails unknown values beside dialects it does not implement with STATUS_NOT_SUPPORTED",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MinimumDialect = SmbDialect.Smb311, MaximumDialect = SmbDialect.Smb311 });
                            byte[] body = CreateBody(0x0202, UnknownSmb3Revision, 0x0210);
                            TestAssertions.Equal(NtStatus.NotSupported, SecurityTestSupport.SendNegotiate(host, body).Status, "Expected STATUS_NOT_SUPPORTED.");
                        }),
                    Case(
                        "KeepsDialectCountZeroAsInvalidParameter",
                        "Server still fails DialectCount 0 with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.4)",
                        () =>
                        {
                            byte[] body = CreateBody(UnknownFutureRevision);
                            body[DialectCountOffset] = 0;
                            TestAssertions.Equal(NtStatus.InvalidParameter, SecurityTestSupport.SendNegotiate(new OpenCifsServerHost(new OpenCifsServerOptions()), body).Status, "Expected STATUS_INVALID_PARAMETER.");
                        }),
                    Case(
                        "AcceptsDuplicateDialectValues",
                        "Server selects from a Dialects array that repeats values; 3.3.5.4 has no duplicate check",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb302, RequireEncryptionForSmb3 = false });
                            byte[] body = CreateBody(0x0210, 0x0302, 0x0210, 0x0302);
                            SecurityNegotiateOutcome outcome = SecurityTestSupport.SendNegotiate(host, body);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Duplicate dialect values must not fail the request.");
                            TestAssertions.Equal(SmbDialect.Smb302, outcome.Response!.Dialect, "Expected SMB 3.0.2.");
                        }),
                    Case(
                        "AcceptsUndefinedSecurityModeBits",
                        "Server stores SecurityMode as received and does not fail undefined bits",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb21 });
                            byte[] body = CreateBody(0x0202, 0x0210);
                            body[SecurityModeOffset] = 0xFD;
                            body[SecurityModeOffset + 1] = 0x80;
                            SecurityNegotiateOutcome outcome = SecurityTestSupport.SendNegotiate(host, body);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "Undefined SecurityMode bits must not fail the request.");
                            TestAssertions.Equal(SmbDialect.Smb21, outcome.Response!.Dialect, "Expected SMB 2.1.");
                        }),
                    Case(
                        "AcceptsEmptyClientGuid",
                        "Server stores an all-zero ClientGuid as received and negotiates SMB 2.1",
                        () =>
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions { MaximumDialect = SmbDialect.Smb21 });
                            byte[] body = CreateBody(0x0202, 0x0210);
                            Array.Clear(body, ClientGuidOffset, ClientGuidLength);
                            SecurityNegotiateOutcome outcome = SecurityTestSupport.SendNegotiate(host, body);
                            TestAssertions.Equal(NtStatus.Success, outcome.Status, "An all-zero ClientGuid must not fail the request.");
                            TestAssertions.Equal(SmbDialect.Smb21, outcome.Response!.Dialect, "Expected SMB 2.1.");
                        }),
                    Case(
                        "ValidateNegotiateParserSetsAsideUnknownValues",
                        "VALIDATE_NEGOTIATE_INFO parser keeps known dialects and sets aside unknown values ([MS-SMB2] 3.3.5.15.12)",
                        () =>
                        {
                            ValidateNegotiateInfoRequest original = new ValidateNegotiateInfoRequest
                            {
                                ClientGuid = Guid.NewGuid(),
                                Dialects = new[] { SmbDialect.Smb2002, SmbDialect.Smb21 },
                                UnrecognizedDialectValues = new[] { UnknownSmb2Revision }
                            };
                            byte[] encoded = original.ToByteArray();
                            ValidateNegotiateInfoRequest parsed = ValidateNegotiateInfoRequest.ReadFrom(encoded);
                            ExpectSequence(new[] { SmbDialect.Smb2002, SmbDialect.Smb21 }, parsed.Dialects, "Unexpected recognized dialects.");
                            ExpectSequence(new[] { UnknownSmb2Revision }, parsed.UnrecognizedDialectValues, "Unexpected unrecognized dialect values.");
                            TestAssertions.SequenceEqual(encoded, parsed.ToByteArray(), "The request must round-trip.");
                        }),
                    Case(
                        "ValidateNegotiateIgnoresUnknownValues",
                        "Server validates a VALIDATE_NEGOTIATE_INFO request whose Dialects array carries the unknown values the NEGOTIATE carried",
                        () =>
                        {
                            RunValidateNegotiate(new[] { UnknownSmb2Revision, AllBitsRevision }, false);
                        }),
                    Case(
                        "ValidateNegotiateWithOnlyUnknownValuesTerminates",
                        "Server terminates the connection when a VALIDATE_NEGOTIATE_INFO Dialects array has no common dialect ([MS-SMB2] 3.3.5.15.12)",
                        () =>
                        {
                            RunValidateNegotiate(new[] { UnknownSmb2Revision }, true);
                        })
                });
        }

        private static void RunValidateNegotiate(ushort[] unrecognizedValues, bool validateWithOnlyUnrecognizedValues)
        {
            string sharePath = Path.Combine(Path.GetTempPath(), "OpenCifsDialects_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(sharePath);

            try
            {
                OpenCifsServerHost host = ServerTestSupport.CreateServerHost(sharePath);
                Smb2NegotiateRequest original = new Smb2NegotiateRequest
                {
                    ClientGuid = Guid.NewGuid(),
                    SecurityMode = Smb2SecurityMode.SigningEnabled,
                    Capabilities = Smb2GlobalCapabilities.None,
                    Dialects = new[] { SmbDialect.Smb2002, SmbDialect.Smb21 },
                    UnrecognizedDialectValues = unrecognizedValues
                };
                Smb2NegotiateRequest negotiateRequest = Smb2NegotiateRequest.ReadFrom(original.ToByteArray());
                Smb2NegotiateResponse negotiateResponse = host.HandleNegotiate(negotiateRequest);
                TestAssertions.Equal(SmbDialect.Smb21, negotiateResponse.Dialect, "Expected SMB 2.1.");
                AuthenticatedTreeContext treeContext = ServerTestSupport.AuthenticateAndConnectTree(host);
                byte[] validateBody = new ValidateNegotiateInfoRequest
                {
                    Capabilities = negotiateRequest.Capabilities,
                    ClientGuid = negotiateRequest.ClientGuid,
                    SecurityMode = negotiateRequest.SecurityMode,
                    Dialects = negotiateRequest.Dialects,
                    UnrecognizedDialectValues = unrecognizedValues
                }.ToByteArray();

                if (validateWithOnlyUnrecognizedValues)
                {
                    validateBody = DropRecognizedValidateDialects(validateBody, negotiateRequest.Dialects.Length, unrecognizedValues.Length);
                }

                Smb2IoctlRequest ioctlRequest = new Smb2IoctlRequest
                {
                    CtlCode = (uint)FsctlCode.ValidateNegotiateInfo,
                    PersistentFileId = UInt64.MaxValue,
                    VolatileFileId = UInt64.MaxValue,
                    MaxInputResponse = 0,
                    MaxOutputResponse = 256,
                    Flags = Smb2IoctlFlags.IsFsctl,
                    InputBuffer = validateBody
                };

                if (validateWithOnlyUnrecognizedValues)
                {
                    TestAssertions.Throws<ProtocolValidationException>(
                        () => host.HandleIoctl(treeContext.SessionId, treeContext.TreeId, ioctlRequest),
                        "Expected the connection to be terminated without a common dialect.");
                    return;
                }

                OpenCifsServerOperationResult<Smb2IoctlResponse> result = host.HandleIoctl(treeContext.SessionId, treeContext.TreeId, ioctlRequest);
                TestAssertions.Equal(NtStatus.Success, result.Status, "Unknown dialect values must not fail VALIDATE_NEGOTIATE_INFO.");
                ValidateNegotiateInfoResponse validateResponse = ValidateNegotiateInfoResponse.ReadFrom(result.Response.OutputBuffer);
                TestAssertions.Equal(negotiateResponse.Dialect, validateResponse.Dialect, "Expected the negotiated dialect.");
            }
            finally
            {
                Directory.Delete(sharePath, true);
            }
        }

        private static byte[] DropRecognizedValidateDialects(byte[] encoded, int recognizedCount, int unrecognizedCount)
        {
            // The typed Dialects property always carries a recognized dialect, so build the all-unknown body from bytes.
            byte[] trimmed = new byte[ValidateDialectArrayOffset + (unrecognizedCount * sizeof(ushort))];
            Array.Copy(encoded, trimmed, ValidateDialectArrayOffset);
            Array.Copy(encoded, ValidateDialectArrayOffset + (recognizedCount * sizeof(ushort)), trimmed, ValidateDialectArrayOffset, unrecognizedCount * sizeof(ushort));
            trimmed[ValidateDialectCountOffset] = (byte)unrecognizedCount;
            trimmed[ValidateDialectCountOffset + 1] = (byte)(unrecognizedCount >> 8);
            return trimmed;
        }

        private static void ExpectSequence<T>(T[] expected, T[] actual, string message)
        {
            TestAssertions.Equal(expected.Length, actual.Length, message);

            for (int index = 0; index < expected.Length; index++)
            {
                TestAssertions.Equal(expected[index], actual[index], message);
            }
        }

        private static byte[] CreateBody(params ushort[] wireDialects)
        {
            Smb2NegotiateRequest template = new Smb2NegotiateRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                Capabilities = Smb2GlobalCapabilities.Encryption,
                ClientGuid = Guid.NewGuid(),
                Dialects = new[] { SmbDialect.Smb2002 }
            };
            byte[] header = template.ToByteArray();
            byte[] body = new byte[DialectArrayOffset + (wireDialects.Length * sizeof(ushort))];
            Array.Copy(header, body, DialectArrayOffset);
            body[DialectCountOffset] = (byte)wireDialects.Length;
            body[DialectCountOffset + 1] = (byte)(wireDialects.Length >> 8);

            for (int index = 0; index < wireDialects.Length; index++)
            {
                int offset = DialectArrayOffset + (index * sizeof(ushort));
                body[offset] = (byte)wireDialects[index];
                body[offset + 1] = (byte)(wireDialects[index] >> 8);
            }

            return body;
        }

        private static void SwapWords(byte[] buffer, int firstOffset, int secondOffset)
        {
            for (int index = 0; index < sizeof(ushort); index++)
            {
                byte saved = buffer[firstOffset + index];
                buffer[firstOffset + index] = buffer[secondOffset + index];
                buffer[secondOffset + index] = saved;
            }
        }

        private static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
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
    }
}
