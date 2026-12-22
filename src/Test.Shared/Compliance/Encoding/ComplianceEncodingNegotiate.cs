namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// NEGOTIATE request and response ([MS-SMB2] 2.2.3, 2.2.4) and the SMB 3.1.1 negotiate contexts the library models
    /// (2.2.3.1, 2.2.3.1.1, 2.2.3.1.2, 2.2.3.1.4, 2.2.3.1.7, 2.2.4.1.x).
    /// </summary>
    internal static class ComplianceEncodingNegotiate
    {
        private static readonly Guid ClientGuid = new Guid("00112233-4455-6677-8899-aabbccddeeff");
        private static readonly Guid ServerGuid = new Guid("f0e1d2c3-b4a5-9687-7869-5a4b3c2d1e0f");

        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.NEGOTIATE_REQUEST", "NegotiateRequest", "SMB2 NEGOTIATE request (StructureSize 36; ClientStartTime below 3.1.1, NegotiateContextOffset/Count with 8-byte aligned contexts in 3.1.1)", "[MS-SMB2] 2.2.3", ComplianceCatalog.AllDialects, NegotiateRequest));
            items.Add(new ComplianceEncodingItem("ENC.NEGOTIATE_RESPONSE", "NegotiateResponse", "SMB2 NEGOTIATE response (StructureSize 65, SecurityBufferOffset from the header, 3.1.1 NegotiateContextOffset aligned to 8)", "[MS-SMB2] 2.2.4", ComplianceCatalog.AllDialects, NegotiateResponse));
            items.Add(new ComplianceEncodingItem("ENC.NEGOTIATE_CONTEXT", "NegotiateContextList", "SMB2_NEGOTIATE_CONTEXT header and list (ContextType, DataLength, Reserved; each later context 8-byte aligned, no pad after the last)", "[MS-SMB2] 2.2.3.1, 2.2.4.1", ComplianceCatalog.Smb311Only, dialect => ContextList()));
            items.Add(new ComplianceEncodingItem("ENC.NEGCTX_PREAUTH_INTEGRITY", "NegotiateContextPreauthIntegrity", "SMB2_PREAUTH_INTEGRITY_CAPABILITIES (HashAlgorithmCount, SaltLength, HashAlgorithms, Salt)", "[MS-SMB2] 2.2.3.1.1, 2.2.4.1.1", ComplianceCatalog.Smb311Only, dialect => Preauth()));
            items.Add(new ComplianceEncodingItem("ENC.NEGCTX_ENCRYPTION", "NegotiateContextEncryption", "SMB2_ENCRYPTION_CAPABILITIES (CipherCount, Ciphers)", "[MS-SMB2] 2.2.3.1.2, 2.2.4.1.2", ComplianceCatalog.Smb311Only, dialect => Encryption()));
            items.Add(new ComplianceEncodingItem("ENC.NEGCTX_NETNAME", "NegotiateContextNetname", "SMB2_NETNAME_NEGOTIATE_CONTEXT_ID (Unicode NetName)", "[MS-SMB2] 2.2.3.1.4", ComplianceCatalog.Smb311Only, dialect => Netname()));
            items.Add(new ComplianceEncodingItem("ENC.NEGCTX_SIGNING", "NegotiateContextSigning", "SMB2_SIGNING_CAPABILITIES (SigningAlgorithmCount, SigningAlgorithms)", "[MS-SMB2] 2.2.3.1.7, 2.2.4.1.7", ComplianceCatalog.Smb311Only, dialect => Signing()));
        }

        private static void NegotiateRequest(SmbDialect dialect)
        {
            const string What = "NEGOTIATE request";
            ushort revision = ComplianceDialects.Revision(dialect);
            ComplianceWriter writer = new ComplianceWriter()
                .U16(36)
                .U16(dialect == SmbDialect.Smb311 ? (ushort)2 : (ushort)1)
                .U16(0x0001)
                .U16(0)
                .U32(0x00000045U)
                .Guid(ClientGuid);
            Smb2NegotiateRequest request = new Smb2NegotiateRequest
            {
                SecurityMode = (Smb2SecurityMode)0x0001,
                Capabilities = (Smb2GlobalCapabilities)0x00000045U,
                ClientGuid = ClientGuid
            };

            if (dialect != SmbDialect.Smb311)
            {
                writer.U64(0).U16(revision);
                request.Dialects = new SmbDialect[] { dialect };
                byte[] expected = writer.ToArray();
                ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
                Smb2NegotiateRequest parsed = Smb2NegotiateRequest.ReadFrom(expected);
                ComplianceEncodingAssert.Field(1, parsed.DialectCount, What, "DialectCount");
                ComplianceEncodingAssert.Field(dialect, parsed.Dialects[0], What, "Dialects[0]");
                ComplianceEncodingAssert.Field((Smb2SecurityMode)0x0001, parsed.SecurityMode, What, "SecurityMode");
                ComplianceEncodingAssert.Field((Smb2GlobalCapabilities)0x45U, parsed.Capabilities, What, "Capabilities");
                ComplianceEncodingAssert.Field(ClientGuid, parsed.ClientGuid, What, "ClientGuid");
                ComplianceEncodingAssert.Field(0UL, parsed.ClientStartTime, What, "ClientStartTime");
                ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

                byte[] unknown = new ComplianceWriter().Bytes(expected.AsSpan(0, 2)).U16(2).Bytes(expected.AsSpan(4, 32)).U16(revision).U16(0x0333).ToArray();
                Smb2NegotiateRequest withUnknown = Smb2NegotiateRequest.ReadFrom(unknown);
                ComplianceEncodingAssert.Field(1, withUnknown.Dialects.Length, What, "an unknown dialect revision is set aside, not fatal (3.3.5.4)");
                ComplianceEncodingAssert.Field((ushort)0x0333, withUnknown.UnrecognizedDialectValues[0], What, "the unknown revision is kept");
                ComplianceEncodingAssert.Rejects(() => Smb2NegotiateRequest.ReadFrom(new ComplianceWriter().Bytes(expected.AsSpan(0, 2)).U16(0).Bytes(expected.AsSpan(4, 32)).ToArray()), What, "DialectCount 0");
                return;
            }

            // 3.1.1: two dialects (0x0302, 0x0311) end at body offset 40; the context list starts at body 40, wire 104.
            byte[] preauthData = new ComplianceWriter().U16(1).U16(32).U16(0x0001).Bytes(ComplianceEncodingAssert.Sequence(32, 0x40)).ToArray();
            byte[] cipherData = new ComplianceWriter().U16(2).U16(0x0002).U16(0x0001).ToArray();
            writer.U32(64 + 40).U16(2).U16(0).U16(0x0302).U16(0x0311);
            writer.Align(8);
            int listStart = writer.Length;
            writer.U16(0x0001).U16((ushort)preauthData.Length).U32(0).Bytes(preauthData).Align(8);
            writer.U16(0x0002).U16((ushort)cipherData.Length).U32(0).Bytes(cipherData);
            byte[] wire = writer.ToArray();
            ComplianceEncodingAssert.Field(40, listStart, What, "the negotiate context list starts at the first 8-byte boundary after the dialects");
            request.Dialects = new SmbDialect[] { SmbDialect.Smb302, SmbDialect.Smb311 };
            request.SetNegotiateContextEntries(new List<Smb2NegotiateContextEntry>
            {
                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities, Payload = preauthData },
                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.EncryptionCapabilities, Payload = cipherData }
            });
            ComplianceEncodingAssert.Bytes(wire, request.ToByteArray(), What + " (3.1.1) encoding");
            Smb2NegotiateRequest parsed311 = Smb2NegotiateRequest.ReadFrom(wire);
            ComplianceEncodingAssert.Field(104U, parsed311.NegotiateContextOffset, What, "NegotiateContextOffset is measured from the SMB2 header");
            ComplianceEncodingAssert.Field((ushort)2, parsed311.NegotiateContextCount, What, "NegotiateContextCount");
            ComplianceEncodingAssert.Field(2, parsed311.Dialects.Length, What, "Dialects");
            Smb2NegotiateContextEntry[] entries = parsed311.DecodeNegotiateContextEntries();
            ComplianceEncodingAssert.Field(2, entries.Length, What, "decoded contexts");
            ComplianceEncodingAssert.FieldBytes(preauthData, entries[0].Payload, What, "preauth context data");
            ComplianceEncodingAssert.FieldBytes(cipherData, entries[1].Payload, What, "encryption context data");
            ComplianceEncodingAssert.Bytes(wire, parsed311.ToByteArray(), What + " (3.1.1) round trip");

            byte[] badOffset = (byte[])wire.Clone();
            badOffset[28] = 64 + 38;
            ComplianceEncodingAssert.Rejects(() => Smb2NegotiateRequest.ReadFrom(badOffset), What, "a NegotiateContextOffset that points inside the dialect array");
        }

        private static void NegotiateResponse(SmbDialect dialect)
        {
            const string What = "NEGOTIATE response";
            ushort revision = ComplianceDialects.Revision(dialect);
            byte[] securityBuffer = new byte[] { 0x60, 0x03, 0x06, 0x01, 0x05 };
            bool is311 = dialect == SmbDialect.Smb311;
            byte[] preauthData = new ComplianceWriter().U16(1).U16(32).U16(0x0001).Bytes(ComplianceEncodingAssert.Sequence(32, 0x80)).ToArray();
            byte[] cipherData = new ComplianceWriter().U16(1).U16(0x0002).ToArray();
            ComplianceWriter writer = new ComplianceWriter()
                .U16(65)
                .U16(0x0003)
                .U16(revision)
                .U16(is311 ? (ushort)2 : (ushort)0)
                .Guid(ServerGuid)
                .U32(0x0000002FU)
                .U32(0x00100000U)
                .U32(0x00800000U)
                .U32(0x00800000U)
                .U64(0x01D9A1B2C3D4E5F6UL)
                .U64(0)
                .U16(0x80)
                .U16((ushort)securityBuffer.Length)
                .U32(is311 ? (uint)(64 + 72) : 0U)
                .Bytes(securityBuffer);
            Smb2NegotiateResponse response = new Smb2NegotiateResponse
            {
                SecurityMode = (Smb2SecurityMode)0x0003,
                Dialect = dialect,
                ServerGuid = ServerGuid,
                Capabilities = (Smb2GlobalCapabilities)0x2FU,
                MaxTransactSize = 0x00100000U,
                MaxReadSize = 0x00800000U,
                MaxWriteSize = 0x00800000U,
                SystemTime = 0x01D9A1B2C3D4E5F6UL,
                ServerStartTime = 0,
                SecurityBuffer = securityBuffer
            };

            if (is311)
            {
                writer.Align(8);
                writer.U16(0x0001).U16((ushort)preauthData.Length).U32(0).Bytes(preauthData).Align(8);
                writer.U16(0x0002).U16((ushort)cipherData.Length).U32(0).Bytes(cipherData);
                response.SetNegotiateContextEntries(new List<Smb2NegotiateContextEntry>
                {
                    new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities, Payload = preauthData },
                    new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.EncryptionCapabilities, Payload = cipherData }
                });
            }

            byte[] expected = writer.ToArray();
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2NegotiateResponse parsed = Smb2NegotiateResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2SecurityMode)0x0003, parsed.SecurityMode, What, "SecurityMode");
            ComplianceEncodingAssert.Field(dialect, parsed.Dialect, What, "DialectRevision");
            ComplianceEncodingAssert.Field(ServerGuid, parsed.ServerGuid, What, "ServerGuid");
            ComplianceEncodingAssert.Field((Smb2GlobalCapabilities)0x2FU, parsed.Capabilities, What, "Capabilities");
            ComplianceEncodingAssert.Field(0x00100000U, parsed.MaxTransactSize, What, "MaxTransactSize");
            ComplianceEncodingAssert.Field(0x00800000U, parsed.MaxReadSize, What, "MaxReadSize");
            ComplianceEncodingAssert.Field(0x00800000U, parsed.MaxWriteSize, What, "MaxWriteSize");
            ComplianceEncodingAssert.Field(0x01D9A1B2C3D4E5F6UL, parsed.SystemTime, What, "SystemTime");
            ComplianceEncodingAssert.FieldBytes(securityBuffer, parsed.SecurityBuffer, What, "SecurityBuffer");

            if (is311)
            {
                ComplianceEncodingAssert.Field((ushort)2, parsed.NegotiateContextCount, What, "NegotiateContextCount");
                ComplianceEncodingAssert.Field((uint)(64 + 72), parsed.NegotiateContextOffset, What, "NegotiateContextOffset (8-byte aligned, from the header)");
                Smb2NegotiateContextEntry[] entries = parsed.DecodeNegotiateContextEntries();
                ComplianceEncodingAssert.Field(2, entries.Length, What, "decoded contexts");
                ComplianceEncodingAssert.FieldBytes(cipherData, entries[1].Payload, What, "encryption context data");
            }

            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            byte[] badSize = (byte[])expected.Clone();
            badSize[0] = 64;
            ComplianceEncodingAssert.Rejects(() => Smb2NegotiateResponse.ReadFrom(badSize), What, "a StructureSize other than 65");
        }

        private static void ContextList()
        {
            const string What = "negotiate context list";
            byte[] first = new byte[] { 0x01, 0x02, 0x03 };
            byte[] second = new byte[] { 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C };
            byte[] third = new byte[] { 0x0D };
            byte[] expected = new ComplianceWriter()
                .U16(0x0005).U16(3).U32(0).Bytes(first).Align(8)
                .U16(0x0008).U16(9).U32(0).Bytes(second).Align(8)
                .U16(0x0002).U16(1).U32(0).Bytes(third)
                .ToArray();
            ComplianceEncodingAssert.Field(16 + 24 + 9, expected.Length, What, "the last context carries no trailing pad");
            List<Smb2NegotiateContextEntry> entries = new List<Smb2NegotiateContextEntry>
            {
                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.Netname, Payload = first },
                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.SigningCapabilities, Payload = second },
                new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.EncryptionCapabilities, Payload = third }
            };
            ComplianceEncodingAssert.Bytes(expected, Smb2NegotiateContextList.Encode(entries), What + " encoding");
            Smb2NegotiateContextEntry[] parsed = Smb2NegotiateContextList.Decode(expected, 3);
            ComplianceEncodingAssert.Field(Smb2NegotiateContextType.Netname, parsed[0].ContextType, What, "ContextType[0]");
            ComplianceEncodingAssert.Field(Smb2NegotiateContextType.SigningCapabilities, parsed[1].ContextType, What, "ContextType[1]");
            ComplianceEncodingAssert.FieldBytes(second, parsed[1].Payload, What, "Data[1]");
            ComplianceEncodingAssert.FieldBytes(third, parsed[2].Payload, What, "Data[2]");
            ComplianceEncodingAssert.Bytes(expected, Smb2NegotiateContextList.Encode(parsed), What + " round trip");

            byte[] header = new ComplianceWriter().U16(0x0001).U16(38).U32(0).ToArray();
            Smb2NegotiateContextHeader contextHeader = new Smb2NegotiateContextHeader { ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities, DataLength = 38 };
            ComplianceEncodingAssert.Bytes(header, contextHeader.ToByteArray(), "SMB2_NEGOTIATE_CONTEXT header encoding");
            Smb2NegotiateContextHeader parsedHeader = Smb2NegotiateContextHeader.ReadFrom(header);
            ComplianceEncodingAssert.Field((ushort)38, parsedHeader.DataLength, What, "DataLength");
            ComplianceEncodingAssert.Rejects(() => Smb2NegotiateContextList.Decode(expected.AsMemory(0, expected.Length - 1), 3), What, "a truncated last context");
        }

        private static void Preauth()
        {
            const string What = "SMB2_PREAUTH_INTEGRITY_CAPABILITIES";
            byte[] salt = ComplianceEncodingAssert.Sequence(32, 0x01);
            byte[] expected = new ComplianceWriter().U16(1).U16(32).U16(0x0001).Bytes(salt).ToArray();
            PreauthIntegrityCapabilities capabilities = new PreauthIntegrityCapabilities { HashAlgorithms = new HashAlgorithmId[] { HashAlgorithmId.Sha512 }, Salt = salt };
            ComplianceEncodingAssert.Bytes(expected, capabilities.ToByteArray(), What + " encoding");
            PreauthIntegrityCapabilities parsed = PreauthIntegrityCapabilities.ReadFrom(expected);
            ComplianceEncodingAssert.Field(1, parsed.HashAlgorithms.Length, What, "HashAlgorithmCount");
            ComplianceEncodingAssert.Field(HashAlgorithmId.Sha512, parsed.HashAlgorithms[0], What, "HashAlgorithms[0] SHA-512 (0x0001)");
            ComplianceEncodingAssert.FieldBytes(salt, parsed.Salt, What, "Salt");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            byte[] noSalt = new ComplianceWriter().U16(1).U16(0).U16(0x0001).ToArray();
            ComplianceEncodingAssert.Field(0, PreauthIntegrityCapabilities.ReadFrom(noSalt).Salt.Length, What, "SaltLength 0");
            ComplianceEncodingAssert.Rejects(() => PreauthIntegrityCapabilities.ReadFrom(new ComplianceWriter().U16(1).U16(32).U16(0x0001).Zeros(4).ToArray()), What, "a SaltLength beyond the data");
        }

        private static void Encryption()
        {
            const string What = "SMB2_ENCRYPTION_CAPABILITIES";
            byte[] expected = new ComplianceWriter().U16(4).U16(0x0004).U16(0x0002).U16(0x0003).U16(0x0001).ToArray();
            EncryptionCapabilities capabilities = new EncryptionCapabilities { Ciphers = new SmbCipherAlgorithmId[] { SmbCipherAlgorithmId.Aes256Gcm, SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes128Ccm } };
            ComplianceEncodingAssert.Bytes(expected, capabilities.ToByteArray(), What + " encoding");
            EncryptionCapabilities parsed = EncryptionCapabilities.ReadFrom(expected);
            ComplianceEncodingAssert.Field(4, parsed.Ciphers.Length, What, "CipherCount");
            ComplianceEncodingAssert.Field(SmbCipherAlgorithmId.Aes256Gcm, parsed.Ciphers[0], What, "Ciphers[0] AES-256-GCM (0x0004)");
            ComplianceEncodingAssert.Field(SmbCipherAlgorithmId.Aes128Ccm, parsed.Ciphers[3], What, "Ciphers[3] AES-128-CCM (0x0001)");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Rejects(() => EncryptionCapabilities.ReadFrom(new ComplianceWriter().U16(2).U16(0x0001).ToArray()), What, "a CipherCount beyond the data");
        }

        private static void Netname()
        {
            const string What = "SMB2_NETNAME_NEGOTIATE_CONTEXT_ID";
            byte[] expected = Encoding.Unicode.GetBytes("fileserver.example");
            NetnameNegotiateContext context = new NetnameNegotiateContext { ServerName = "fileserver.example" };
            ComplianceEncodingAssert.Bytes(expected, context.ToByteArray(), What + " encoding (Unicode, no terminator)");
            ComplianceEncodingAssert.Field("fileserver.example", NetnameNegotiateContext.ReadFrom(expected).ServerName, What, "NetName");
        }

        private static void Signing()
        {
            const string What = "SMB2_SIGNING_CAPABILITIES";
            byte[] expected = new ComplianceWriter().U16(3).U16(0x0002).U16(0x0001).U16(0x0000).ToArray();
            SigningCapabilities capabilities = new SigningCapabilities { SigningAlgorithms = new SigningAlgorithmId[] { SigningAlgorithmId.AesGmac, SigningAlgorithmId.AesCmac, SigningAlgorithmId.HmacSha256 } };
            ComplianceEncodingAssert.Bytes(expected, capabilities.ToByteArray(), What + " encoding");
            SigningCapabilities parsed = SigningCapabilities.ReadFrom(expected);
            ComplianceEncodingAssert.Field(3, parsed.SigningAlgorithms.Length, What, "SigningAlgorithmCount");
            ComplianceEncodingAssert.Field(SigningAlgorithmId.AesGmac, parsed.SigningAlgorithms[0], What, "SigningAlgorithms[0] AES-GMAC (0x0002)");
            ComplianceEncodingAssert.Field(SigningAlgorithmId.HmacSha256, parsed.SigningAlgorithms[2], What, "SigningAlgorithms[2] HMAC-SHA256 (0x0000)");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }
    }
}
