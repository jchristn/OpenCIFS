namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// The SMB2 packet header in both forms ([MS-SMB2] 2.2.1.1, 2.2.1.2), the SMB2 TRANSFORM_HEADER (2.2.41) and the
    /// ERROR response with its SMB 3.1.1 error contexts (2.2.2, 2.2.2.1).
    /// </summary>
    internal static class ComplianceEncodingHeaders
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.SMB2_HEADER_SYNC", "Smb2HeaderSync", "SMB2 packet header, synchronous form", "[MS-SMB2] 2.2.1.2", ComplianceCatalog.AllDialects, dialect => SyncHeader()));
            items.Add(new ComplianceEncodingItem("ENC.SMB2_HEADER_ASYNC", "Smb2HeaderAsync", "SMB2 packet header, asynchronous form (SMB2_FLAGS_ASYNC_COMMAND, AsyncId)", "[MS-SMB2] 2.2.1.1", ComplianceCatalog.AllDialects, dialect => AsyncHeader()));
            items.Add(new ComplianceEncodingItem("ENC.SMB2_TRANSFORM_HEADER", "Smb2TransformHeader", "SMB2 TRANSFORM_HEADER (ProtocolId 0x424D53FD, 52 bytes, Flags/EncryptionAlgorithm 0x0001, nonce layout per cipher)", "[MS-SMB2] 2.2.41", ComplianceCatalog.Smb3x, dialect => TransformHeader()));
            items.Add(new ComplianceEncodingItem("ENC.SMB2_ERROR_RESPONSE", "Smb2ErrorResponse", "SMB2 ERROR response (StructureSize 9, one-byte ErrorData when ByteCount is zero)", "[MS-SMB2] 2.2.2", ComplianceCatalog.AllDialects, dialect => ErrorResponse()));
            items.Add(new ComplianceEncodingItem("ENC.SMB2_ERROR_CONTEXT", "Smb2ErrorContext", "SMB2 ERROR response carrying SMB 3.1.1 error contexts (ErrorContextCount, 8-byte aligned SMB2_ERROR_CONTEXT entries)", "[MS-SMB2] 2.2.2, 2.2.2.1", ComplianceCatalog.Smb311Only, dialect => ErrorContexts()));
        }

        private static void SyncHeader()
        {
            const string What = "SMB2 sync header";
            byte[] signature = ComplianceEncodingAssert.Sequence(16, 0xA0);
            byte[] expected = new ComplianceWriter()
                .U8(0xFE).U8(0x53).U8(0x4D).U8(0x42)
                .U16(64)
                .U16(3)
                .U32(0xC0000022U)
                .U16(0x0008)
                .U16(31)
                .U32(0x00000001U | 0x00000004U | 0x00000008U | 0x00000030U | 0x10000000U)
                .U32(0x00000068U)
                .U64(0x0102030405060708UL)
                .U32(0x0000FEFFU)
                .U32(0x11223344U)
                .U64(0x8877665544332211UL)
                .Bytes(signature)
                .ToArray();
            Smb2Header header = new Smb2Header
            {
                CreditCharge = 3,
                Status = (NtStatus)0xC0000022U,
                Command = Smb2Command.Read,
                CreditRequest = 31,
                Flags = Smb2HeaderFlags.ServerToRedir | Smb2HeaderFlags.RelatedOperations | Smb2HeaderFlags.Signed | (Smb2HeaderFlags)0x30 | Smb2HeaderFlags.DfsOperations,
                NextCommand = 0x68,
                MessageId = 0x0102030405060708UL,
                ProcessId = 0x0000FEFFU,
                TreeId = 0x11223344U,
                SessionId = 0x8877665544332211UL,
                Signature = signature
            };
            ComplianceEncodingAssert.Field(64, expected.Length, What, "the header is 64 bytes");
            ComplianceEncodingAssert.Bytes(expected, header.ToByteArray(), What + " encoding");
            Smb2Header parsed = Smb2Header.ReadFrom(expected);
            ComplianceEncodingAssert.Field((ushort)3, parsed.CreditCharge, What, "CreditCharge");
            ComplianceEncodingAssert.Field((NtStatus)0xC0000022U, parsed.Status, What, "Status");
            ComplianceEncodingAssert.Field(Smb2Command.Read, parsed.Command, What, "Command");
            ComplianceEncodingAssert.Field((ushort)31, parsed.CreditRequest, What, "CreditRequest/CreditResponse");
            ComplianceEncodingAssert.Field(header.Flags, parsed.Flags, What, "Flags (priority bits 0x70 kept)");
            ComplianceEncodingAssert.Field(0x68U, parsed.NextCommand, What, "NextCommand");
            ComplianceEncodingAssert.Field(0x0102030405060708UL, parsed.MessageId, What, "MessageId");
            ComplianceEncodingAssert.Field(0x0000FEFFU, parsed.ProcessId, What, "Reserved (ProcessId)");
            ComplianceEncodingAssert.Field(0x11223344U, parsed.TreeId, What, "TreeId");
            ComplianceEncodingAssert.Field(0x8877665544332211UL, parsed.SessionId, What, "SessionId");
            ComplianceEncodingAssert.FieldBytes(signature, parsed.Signature, What, "Signature");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            byte[] wrongSize = (byte[])expected.Clone();
            wrongSize[4] = 63;
            ComplianceEncodingAssert.Rejects(() => Smb2Header.ReadFrom(wrongSize), What, "a StructureSize other than 64");
            byte[] wrongProtocol = (byte[])expected.Clone();
            wrongProtocol[0] = 0xFF;
            ComplianceEncodingAssert.Rejects(() => Smb2Header.ReadFrom(wrongProtocol), What, "a ProtocolId other than 0xFE 'SMB'");
            ComplianceEncodingAssert.Rejects(() => Smb2Header.ReadFrom(expected.AsMemory(0, 63)), What, "a header shorter than 64 bytes");
        }

        private static void AsyncHeader()
        {
            const string What = "SMB2 async header";
            byte[] signature = ComplianceEncodingAssert.Sequence(16, 0x10);
            byte[] expected = new ComplianceWriter()
                .U8(0xFE).U8(0x53).U8(0x4D).U8(0x42)
                .U16(64)
                .U16(1)
                .U32(0x00000103U)
                .U16(0x000F)
                .U16(1)
                .U32(0x00000001U | 0x00000002U)
                .U32(0)
                .U64(42)
                .U64(0x0000000100000007UL)
                .U64(0x0000AABB0000CCDDUL)
                .Bytes(signature)
                .ToArray();
            Smb2Header header = new Smb2Header
            {
                CreditCharge = 1,
                Status = NtStatus.Pending,
                Command = Smb2Command.ChangeNotify,
                CreditRequest = 1,
                Flags = Smb2HeaderFlags.ServerToRedir | Smb2HeaderFlags.AsyncCommand,
                MessageId = 42,
                AsyncId = 0x0000000100000007UL,
                SessionId = 0x0000AABB0000CCDDUL,
                Signature = signature
            };
            ComplianceEncodingAssert.Field(0x00000103U, (uint)NtStatus.Pending, What, "STATUS_PENDING is 0x00000103");
            ComplianceEncodingAssert.Bytes(expected, header.ToByteArray(), What + " encoding (AsyncId replaces Reserved and TreeId)");
            Smb2Header parsed = Smb2Header.ReadFrom(expected);
            ComplianceEncodingAssert.Field(0x0000000100000007UL, parsed.AsyncId, What, "AsyncId");
            ComplianceEncodingAssert.Field(0x0000AABB0000CCDDUL, parsed.SessionId, What, "SessionId");
            ComplianceEncodingAssert.Field(header.Flags, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Field(42UL, parsed.MessageId, What, "MessageId");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void TransformHeader()
        {
            const string What = "SMB2 TRANSFORM_HEADER";
            byte[] signature = ComplianceEncodingAssert.Sequence(16, 0x30);
            byte[] nonce = new byte[16];
            Buffer.BlockCopy(ComplianceEncodingAssert.Sequence(11, 0x50), 0, nonce, 0, 11);
            byte[] expected = new ComplianceWriter()
                .U8(0xFD).U8(0x53).U8(0x4D).U8(0x42)
                .Bytes(signature)
                .Bytes(nonce)
                .U32(0x00000150U)
                .U16(0)
                .U16(0x0001)
                .U64(0x0000400000000011UL)
                .ToArray();
            ComplianceEncodingAssert.Field(52, expected.Length, What, "the transform header is 52 bytes");
            Smb2TransformHeader header = new Smb2TransformHeader
            {
                Signature = signature,
                Nonce = nonce,
                OriginalMessageSize = 0x150,
                Flags = 0x0001,
                SessionId = 0x0000400000000011UL
            };
            ComplianceEncodingAssert.Bytes(expected, header.ToByteArray(), What + " encoding");
            Smb2TransformHeader parsed = Smb2TransformHeader.ReadFrom(expected);
            ComplianceEncodingAssert.FieldBytes(signature, parsed.Signature, What, "Signature");
            ComplianceEncodingAssert.FieldBytes(nonce, parsed.Nonce, What, "Nonce");
            ComplianceEncodingAssert.Field(0x150U, parsed.OriginalMessageSize, What, "OriginalMessageSize");
            ComplianceEncodingAssert.Field((ushort)0x0001, parsed.Flags, What, "Flags/EncryptionAlgorithm");
            ComplianceEncodingAssert.Field(0x0000400000000011UL, parsed.SessionId, What, "SessionId");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Bytes(expected.AsSpan(20).ToArray(), header.GetAuthenticatedData(), What + " AEAD associated data is the header from Nonce through SessionId (3.1.4.3)");
            ComplianceEncodingAssert.Rejects(() => Smb2TransformHeader.ReadFrom(expected.AsMemory(0, 51)), What, "a header shorter than 52 bytes");

            byte[] packet = new ComplianceWriter().U8(0xFE).U8(0x53).U8(0x4D).U8(0x42).U16(64).Zeros(58).ToArray();
            SmbCipherAlgorithmId[] ciphers = new SmbCipherAlgorithmId[] { SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes256Ccm, SmbCipherAlgorithmId.Aes256Gcm };

            for (int index = 0; index < ciphers.Length; index++)
            {
                SmbCipherAlgorithmId cipher = ciphers[index];
                int keyLength = cipher == SmbCipherAlgorithmId.Aes256Ccm || cipher == SmbCipherAlgorithmId.Aes256Gcm ? 32 : 16;
                int nonceLength = cipher == SmbCipherAlgorithmId.Aes128Ccm || cipher == SmbCipherAlgorithmId.Aes256Ccm ? 11 : 12;
                byte[] key = ComplianceEncodingAssert.Sequence(keyLength, 1);
                byte[] transformed = Smb3MessageTransform.EncryptPacket(packet, 0x77UL, key, cipher);
                string label = What + " from Smb3MessageTransform with " + cipher;
                ComplianceEncodingAssert.Field(52 + packet.Length, transformed.Length, label, "header plus ciphertext of the original length");
                ComplianceEncodingAssert.Field(0xFD, (int)transformed[0], label, "ProtocolId byte 0");
                Smb2TransformHeader produced = Smb2TransformHeader.ReadFrom(transformed);
                ComplianceEncodingAssert.Field((uint)packet.Length, produced.OriginalMessageSize, label, "OriginalMessageSize");
                ComplianceEncodingAssert.Field((ushort)0x0001, produced.Flags, label, "Flags (SMB2_TRANSFORM_HEADER_FLAG_ENCRYPTED / EncryptionAlgorithm AES-128-CCM)");
                ComplianceEncodingAssert.Field(0x77UL, produced.SessionId, label, "SessionId");
                ComplianceEncodingAssert.Field(0, (int)transformed[40] | transformed[41], label, "Reserved after OriginalMessageSize");

                for (int byteIndex = nonceLength; byteIndex < 16; byteIndex++)
                {
                    ComplianceEncodingAssert.Field((byte)0, produced.Nonce[byteIndex], label, "nonce byte " + byteIndex + " beyond the " + nonceLength + "-byte " + (nonceLength == 11 ? "AES-CCM" : "AES-GCM") + " nonce is reserved zero");
                }

                ComplianceEncodingAssert.Bytes(packet, Smb3MessageTransform.DecryptPacket(transformed, key, 0x77UL, cipher), label + " decrypts to the original message");
            }
        }

        private static void ErrorResponse()
        {
            const string What = "SMB2 ERROR response";
            byte[] empty = new ComplianceWriter().U16(9).U8(0).U8(0).U32(0).U8(0).ToArray();
            ComplianceEncodingAssert.Bytes(empty, new Smb2ErrorResponse().ToByteArray(), What + " with ByteCount 0 carries the one-byte ErrorData the spec requires");
            Smb2ErrorResponse parsedEmpty = Smb2ErrorResponse.ReadFrom(empty);
            ComplianceEncodingAssert.Field(0, parsedEmpty.ErrorData.Length, What, "ByteCount 0 means no error data");
            ComplianceEncodingAssert.Field(0, Smb2ErrorResponse.ReadFrom(empty.AsMemory(0, 8)).ErrorData.Length, What, "a peer that omits the pad byte is still read");

            byte[] data = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 };
            byte[] withData = new ComplianceWriter().U16(9).U8(0).U8(0).U32(5).Bytes(data).ToArray();
            Smb2ErrorResponse response = new Smb2ErrorResponse { ErrorData = data };
            ComplianceEncodingAssert.Bytes(withData, response.ToByteArray(), What + " with ErrorData");
            Smb2ErrorResponse parsed = Smb2ErrorResponse.ReadFrom(withData);
            ComplianceEncodingAssert.FieldBytes(data, parsed.ErrorData, What, "ErrorData");
            ComplianceEncodingAssert.Field((byte)0, parsed.ErrorContextCount, What, "ErrorContextCount");
            ComplianceEncodingAssert.Bytes(withData, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Rejects(() => Smb2ErrorResponse.ReadFrom(new ComplianceWriter().U16(8).U8(0).U8(0).U32(0).U8(0).ToArray()), What, "a StructureSize other than 9");
        }

        private static void ErrorContexts()
        {
            const string What = "SMB2 ERROR response with error contexts";
            byte[] firstData = new byte[] { 0x10, 0x00, 0x00, 0x00, 0xAA };
            byte[] secondData = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
            ComplianceWriter contexts = new ComplianceWriter();
            contexts.U32((uint)firstData.Length).U32(0x00000000U).Bytes(firstData).Align(8);
            contexts.U32((uint)secondData.Length).U32(0x72645253U).Bytes(secondData);
            byte[] errorData = contexts.ToArray();
            ComplianceEncodingAssert.Field(32, errorData.Length, What, "the second SMB2_ERROR_CONTEXT starts on the 8-byte boundary at 16");
            byte[] expected = new ComplianceWriter().U16(9).U8(2).U8(0).U32((uint)errorData.Length).Bytes(errorData).ToArray();
            Smb2ErrorResponse response = new Smb2ErrorResponse { ErrorContextCount = 2, ErrorData = errorData };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2ErrorResponse parsed = Smb2ErrorResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((byte)2, parsed.ErrorContextCount, What, "ErrorContextCount");
            ComplianceEncodingAssert.FieldBytes(errorData, parsed.ErrorData, What, "ErrorData holds the contexts");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }
    }
}
