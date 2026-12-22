namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Security;

    /// <summary>
    /// [MS-NLMP] message encodings and computations checked against hand-built bytes and the 4.2.4 NTLMv2 test vectors.
    /// </summary>
    internal static class ComplianceNtlmEncodingCases
    {
        internal static void Add(List<ComplianceNtlmItem> items)
        {
            items.Add(ComplianceNtlmItem.Sync("NTLM.NEGOTIATE_MESSAGE", "NegotiateMessage", "NEGOTIATE_MESSAGE layout, OEM DomainName and Workstation, VERSION", "[MS-NLMP] 2.2.1.1", NegotiateMessage));
            items.Add(ComplianceNtlmItem.Sync("NTLM.CHALLENGE_MESSAGE", "ChallengeMessage", "CHALLENGE_MESSAGE equals the 4.2.4.3 example", "[MS-NLMP] 2.2.1.2, 4.2.4.3", ChallengeMessage));
            items.Add(ComplianceNtlmItem.Sync("NTLM.AUTHENTICATE_MESSAGE", "AuthenticateMessage", "AUTHENTICATE_MESSAGE layout, Version and MIC fields, 4.2.4.3 example", "[MS-NLMP] 2.2.1.3, 4.2.4.3", AuthenticateMessage));
            items.Add(ComplianceNtlmItem.Sync("NTLM.AV_PAIR", "AvPair", "AV_PAIR list and NTLMv2_CLIENT_CHALLENGE equal the 4.2.4.1.3 temp", "[MS-NLMP] 2.2.2.1, 2.2.2.7, 4.2.4.1.3", AvPairs));
            items.Add(ComplianceNtlmItem.Sync("NTLM.VERSION", "Version", "VERSION field present in every message, zero and ignored without NTLMSSP_NEGOTIATE_VERSION", "[MS-NLMP] 2.2.1.1, 2.2.1.2, 2.2.1.3, 2.2.2.10", Version));
            items.Add(ComplianceNtlmItem.Sync("NTLM.NTOWF", "NtOwf", "NTOWFv1 and NTOWFv2 equal the 4.2.2.1.2 and 4.2.4.1.1 vectors", "[MS-NLMP] 3.3.1, 3.3.2, 4.2.2.1.2, 4.2.4.1.1", NtOwf));
            items.Add(ComplianceNtlmItem.Sync("NTLM.NTLMV2_RESPONSE", "NtlmV2Response", "NTLMv2 NTProofStr, LMv2 response and SessionBaseKey equal the 4.2.4 vectors", "[MS-NLMP] 3.3.2, 4.2.4.1.2, 4.2.4.2", NtlmV2Response));
            items.Add(ComplianceNtlmItem.Sync("NTLM.KEY_EXCHANGE", "KeyExchangeVector", "EncryptedRandomSessionKey is RC4(KeyExchangeKey, ExportedSessionKey) as in 4.2.4.2.3", "[MS-NLMP] 3.1.5.1.2, 3.4.5.1, 4.2.4.2.3", KeyExchange));
            items.Add(ComplianceNtlmItem.Sync("NTLM.MIC", "Mic", "MIC is HMAC_MD5(ExportedSessionKey, NEGOTIATE, CHALLENGE, AUTHENTICATE with zero MIC)", "[MS-NLMP] 3.1.5.1.2, 3.2.5.1.2", Mic));
        }

        private static byte[] H(string hex)
        {
            return ComplianceEncodingAssert.FromHex(hex);
        }

        private static void NegotiateMessage()
        {
            const string What = "NEGOTIATE_MESSAGE";
            // Flags: the client flags plus NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED and _OEM_WORKSTATION_SUPPLIED.
            byte[] expected = H(
                "4e544c4d53535000" + "01000000" + "b7b208e2" +
                "06000600" + "28000000" +
                "08000800" + "2e000000" +
                "0a00614a0000000f" +
                "446f6d61696e" + "434f4d5055544552");
            NtlmNegotiateMessage message = new NtlmNegotiateMessage
            {
                Flags = (NtlmNegotiateFlags)ComplianceNtlm.ClientFlags,
                DomainName = ComplianceNtlmVectors.Domain,
                Workstation = ComplianceNtlmVectors.Workstation,
                Version = ComplianceNtlm.ClientVersion
            };
            ComplianceEncodingAssert.Bytes(expected, message.ToByteArray(), What + " with UNICODE set (strings stay OEM)");
            ComplianceEncodingAssert.Bytes(expected, ComplianceNtlm.Negotiate(ComplianceNtlm.ClientFlags, ComplianceNtlmVectors.Domain, ComplianceNtlmVectors.Workstation), What + " harness builder");
            NtlmNegotiateMessage parsed = NtlmNegotiateMessage.ReadFrom(expected);
            ComplianceEncodingAssert.Field(0xE208B2B7U, (uint)parsed.Flags, What, "NegotiateFlags");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Domain, parsed.DomainName, What, "DomainName (OEM)");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Workstation, parsed.Workstation, What, "WorkstationName (OEM)");
            ComplianceEncodingAssert.FieldBytes(ComplianceNtlm.ClientVersion, parsed.Version ?? new byte[0], What, "Version");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            // No strings: both descriptors are zero-length and point at the end of the fixed part.
            byte[] empty = H("4e544c4d53535000" + "01000000" + "07820800" + "0000" + "0000" + "28000000" + "0000" + "0000" + "28000000" + "0000000000000000");
            NtlmNegotiateMessage bare = new NtlmNegotiateMessage { Flags = (NtlmNegotiateFlags)0x00088207U };
            ComplianceEncodingAssert.Bytes(empty, bare.ToByteArray(), What + " without DomainName and WorkstationName");
            ComplianceEncodingAssert.Rejects(() => NtlmNegotiateMessage.ReadFrom(H("4e544c4d53535000" + "02000000" + "07820800" + "0000000028000000" + "0000000028000000" + "0000000000000000")), What, "a MessageType other than 0x00000001");
            ComplianceEncodingAssert.Rejects(() => NtlmNegotiateMessage.ReadFrom(H("4e544c4d53535000" + "01000000" + "07820800" + "0600060040000000" + "0000000028000000" + "0000000000000000")), What, "a DomainName that runs past the message");
        }

        private static void ChallengeMessage()
        {
            const string What = "CHALLENGE_MESSAGE";
            byte[] expected = H(ComplianceNtlmVectors.ChallengeMessage);

            // The library sets NTLMSSP_REQUEST_TARGET whenever it writes a TargetName, as the 3.2.5.1.1 server
            // pseudocode always does; the 4.2.4.3 example leaves that flag clear, so the encoder check uses the flags
            // with it set and the decoder check uses the example as printed.
            byte[] encodedExpected = (byte[])expected.Clone();
            encodedExpected[20] |= (byte)ComplianceNtlm.FlagRequestTarget;
            NtlmChallengeMessage message = new NtlmChallengeMessage
            {
                Flags = (NtlmNegotiateFlags)ComplianceNtlmVectors.ChallengeFlags,
                ServerChallenge = H(ComplianceNtlmVectors.ServerChallenge),
                TargetName = ComplianceNtlmVectors.Server,
                TargetInfo = new NtlmAvPair[]
                {
                    new NtlmAvPair { AvId = NtlmAvPairId.NetBiosDomainName, Value = Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Domain) },
                    new NtlmAvPair { AvId = NtlmAvPairId.NetBiosComputerName, Value = Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Server) }
                },
                Version = H(ComplianceNtlmVectors.ChallengeVersion)
            };
            ComplianceEncodingAssert.Bytes(encodedExpected, message.ToByteArray(), What + " (4.2.4.3 with NTLMSSP_REQUEST_TARGET)");
            NtlmChallengeMessage parsed = NtlmChallengeMessage.ReadFrom(expected);
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.ChallengeFlags, (uint)parsed.Flags, What, "NegotiateFlags");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.ServerChallenge), parsed.ServerChallenge, What, "ServerChallenge");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Server, parsed.TargetName, What, "TargetName");
            ComplianceEncodingAssert.Field(2, parsed.TargetInfo.Length, What, "TargetInfo AV_PAIR count (MsvAvEOL excluded)");
            ComplianceEncodingAssert.Field(NtlmAvPairId.NetBiosDomainName, parsed.TargetInfo[0].AvId, What, "TargetInfo[0].AvId");
            ComplianceEncodingAssert.FieldBytes(Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Server), parsed.TargetInfo[1].Value, What, "TargetInfo[1].Value");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.ChallengeVersion), parsed.Version ?? new byte[0], What, "Version");

            ComplianceNtlmChallenge hand = ComplianceNtlmChallenge.Parse(expected);
            ComplianceEncodingAssert.Field(56U, (uint)expected[16], What, "TargetNameBufferOffset");
            ComplianceEncodingAssert.Field(68U, hand.TargetInfoOffset, What, "TargetInfoBufferOffset");
            ComplianceEncodingAssert.Field(3, hand.AvPairs.Count, What, "AV_PAIRs including MsvAvEOL");

            // With NTLMSSP_NEGOTIATE_OEM instead of UNICODE, TargetName is OEM.
            NtlmChallengeMessage oem = new NtlmChallengeMessage
            {
                Flags = (NtlmNegotiateFlags)(ComplianceNtlm.FlagOem | ComplianceNtlm.FlagRequestTarget | ComplianceNtlm.FlagNtlm),
                ServerChallenge = H(ComplianceNtlmVectors.ServerChallenge),
                TargetName = ComplianceNtlmVectors.Server
            };
            byte[] oemExpected = H("4e544c4d53535000" + "02000000" + "06000600" + "38000000" + "06020000" + "0123456789abcdef" + "0000000000000000" + "00000000" + "38000000" + "0000000000000000" + "536572766572");
            byte[] oemActual = oem.ToByteArray();

            // An empty TargetInfo's offset is not constrained; compare the rest.
            Array.Clear(oemActual, 44, 4);
            byte[] oemCompare = (byte[])oemExpected.Clone();
            Array.Clear(oemCompare, 44, 4);
            ComplianceEncodingAssert.Bytes(oemCompare, oemActual, What + " with OEM TargetName and no TargetInfo");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Server, NtlmChallengeMessage.ReadFrom(oemExpected).TargetName, What, "OEM TargetName");
            ComplianceEncodingAssert.Rejects(() => NtlmChallengeMessage.ReadFrom(expected.AsSpan(0, 40).ToArray()), What, "a message shorter than the fixed fields");
        }

        private static void AuthenticateMessage()
        {
            const string What = "AUTHENTICATE_MESSAGE";
            byte[] nt = ComplianceDer.Concat(H(ComplianceNtlmVectors.NtProofStr), H(ComplianceNtlmVectors.Temp));
            ComplianceNtlmAuthenticate fields = new ComplianceNtlmAuthenticate
            {
                Flags = ComplianceNtlmVectors.AuthenticateFlags,
                LmChallengeResponse = H(ComplianceNtlmVectors.LmV2Response),
                NtChallengeResponse = nt,
                DomainName = ComplianceNtlmVectors.Domain,
                UserName = ComplianceNtlmVectors.User,
                Workstation = ComplianceNtlmVectors.Workstation,
                EncryptedRandomSessionKey = H(ComplianceNtlmVectors.EncryptedSessionKey),
                Version = H(ComplianceNtlmVectors.AuthenticateVersion)
            };

            // The 4.2.4.3 fixed part, byte for byte; the payload follows in the order Domain, User, Workstation, LM, NT, key.
            byte[] vector = ComplianceNtlm.Authenticate(fields);
            byte[] fixedPart = H(
                "4e544c4d53535000" + "03000000" + "18001800" + "6c000000" + "54005400" + "84000000" + "0c000c00" + "48000000" +
                "08000800" + "54000000" + "10001000" + "5c000000" + "10001000" + "d8000000" + "358288e2" + ComplianceNtlmVectors.AuthenticateVersion);
            ComplianceEncodingAssert.Bytes(fixedPart, vector.AsSpan(0, 72).ToArray(), What + " 4.2.4.3 fixed part");
            ComplianceEncodingAssert.Field(0xE8, vector.Length, What, "4.2.4.3 message length");

            NtlmAuthenticateMessage parsed = NtlmAuthenticateMessage.ReadFrom(vector);
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.AuthenticateFlags, (uint)parsed.Flags, What, "NegotiateFlags");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.LmV2Response), parsed.LmChallengeResponse, What, "LmChallengeResponse");
            ComplianceEncodingAssert.FieldBytes(nt, parsed.NtChallengeResponse, What, "NtChallengeResponse");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Domain, parsed.DomainName, What, "DomainName");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.User, parsed.UserName, What, "UserName");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.Workstation, parsed.Workstation, What, "Workstation");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.EncryptedSessionKey), parsed.EncryptedRandomSessionKey, What, "EncryptedRandomSessionKey");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.AuthenticateVersion), parsed.Version ?? new byte[0], What, "Version");
            TestAssertions.True(parsed.MessageIntegrityCode == null && parsed.MessageIntegrityCodeOffset == 0, What + ": a payload at offset 72 has no MIC field.");

            // The library's own encoding: payload order differs, so compare field by field at the descriptor offsets.
            NtlmAuthenticateMessage encoded = new NtlmAuthenticateMessage
            {
                Flags = (NtlmNegotiateFlags)ComplianceNtlmVectors.AuthenticateFlags,
                LmChallengeResponse = H(ComplianceNtlmVectors.LmV2Response),
                NtChallengeResponse = nt,
                DomainName = ComplianceNtlmVectors.Domain,
                UserName = ComplianceNtlmVectors.User,
                Workstation = ComplianceNtlmVectors.Workstation,
                EncryptedRandomSessionKey = H(ComplianceNtlmVectors.EncryptedSessionKey),
                Version = H(ComplianceNtlmVectors.AuthenticateVersion)
            };
            byte[] library = encoded.ToByteArray();
            CheckFields(library, fields, 72, What + " library encoding");
            ComplianceEncodingAssert.Field(0xE8, library.Length, What, "library encoding length");

            encoded.IncludeMessageIntegrityCodeField = true;
            encoded.MessageIntegrityCode = ComplianceEncodingAssert.Sequence(16, 0x10);
            byte[] withMic = encoded.ToByteArray();
            CheckFields(withMic, fields, 88, What + " library encoding with MIC");
            ComplianceEncodingAssert.FieldBytes(ComplianceEncodingAssert.Sequence(16, 0x10), withMic.AsSpan(72, 16).ToArray(), What, "MIC at offset 72");
            ComplianceEncodingAssert.FieldBytes(new byte[16], encoded.ToByteArray(zeroMessageIntegrityCode: true).AsSpan(72, 16).ToArray(), What, "MIC zeroed for the MIC computation");
            NtlmAuthenticateMessage micParsed = NtlmAuthenticateMessage.ReadFrom(withMic);
            ComplianceEncodingAssert.Field(72, micParsed.MessageIntegrityCodeOffset, What, "MessageIntegrityCodeOffset");
            ComplianceEncodingAssert.FieldBytes(ComplianceEncodingAssert.Sequence(16, 0x10), micParsed.MessageIntegrityCode ?? new byte[0], What, "MIC");

            fields.IncludeMic = true;
            NtlmAuthenticateMessage handMic = NtlmAuthenticateMessage.ReadFrom(ComplianceNtlm.Authenticate(fields));
            ComplianceEncodingAssert.Field(72, handMic.MessageIntegrityCodeOffset, What, "MIC offset of a hand-built message");
            ComplianceEncodingAssert.Field(ComplianceNtlmVectors.User, handMic.UserName, What, "UserName with MIC");
            ComplianceEncodingAssert.Rejects(() => NtlmAuthenticateMessage.ReadFrom(vector.AsSpan(0, 60).ToArray()), What, "a message shorter than the fixed fields");
        }

        private static void CheckFields(byte[] message, ComplianceNtlmAuthenticate fields, int payloadStart, string what)
        {
            ComplianceEncodingAssert.FieldBytes(System.Text.Encoding.ASCII.GetBytes("NTLMSSP\0"), message.AsSpan(0, 8).ToArray(), what, "Signature");
            ComplianceEncodingAssert.Field(3U, ComplianceReader.U32(message, 8, "MessageType"), what, "MessageType");
            ComplianceEncodingAssert.Field(fields.Flags, ComplianceReader.U32(message, 60, "NegotiateFlags"), what, "NegotiateFlags");
            ComplianceEncodingAssert.FieldBytes(fields.Version, message.AsSpan(64, 8).ToArray(), what, "Version at offset 64");
            CheckField(message, 12, fields.LmChallengeResponse, payloadStart, what, "LmChallengeResponse");
            CheckField(message, 20, fields.NtChallengeResponse, payloadStart, what, "NtChallengeResponse");
            CheckField(message, 28, Encoding.Unicode.GetBytes(fields.DomainName), payloadStart, what, "DomainName");
            CheckField(message, 36, Encoding.Unicode.GetBytes(fields.UserName), payloadStart, what, "UserName");
            CheckField(message, 44, Encoding.Unicode.GetBytes(fields.Workstation), payloadStart, what, "Workstation");
            CheckField(message, 52, fields.EncryptedRandomSessionKey, payloadStart, what, "EncryptedRandomSessionKey");
        }

        private static void CheckField(byte[] message, int descriptor, byte[] expected, int payloadStart, string what, string field)
        {
            ushort length = ComplianceReader.U16(message, descriptor, field + "Len");
            ushort maxLength = ComplianceReader.U16(message, descriptor + 2, field + "MaxLen");
            uint offset = ComplianceReader.U32(message, descriptor + 4, field + "BufferOffset");
            ComplianceEncodingAssert.Field((ushort)expected.Length, length, what, field + "Len");
            ComplianceEncodingAssert.Field(length, maxLength, what, field + "MaxLen");
            TestAssertions.True(offset >= payloadStart, what + ": " + field + "BufferOffset " + offset + " lies inside the fixed part (payload starts at " + payloadStart + ").");
            ComplianceEncodingAssert.FieldBytes(expected, ComplianceReader.Slice(message, (int)offset, length, field), what, field);
        }

        private static void AvPairs()
        {
            const string What = "AV_PAIR";
            NtlmAvPair timestamp = new NtlmAvPair { AvId = NtlmAvPairId.Timestamp, Value = ComplianceEncodingAssert.Sequence(8, 1) };
            ComplianceEncodingAssert.Bytes(H("07000800" + "0102030405060708"), timestamp.ToByteArray(), What + " MsvAvTimestamp");
            NtlmAvPair flags = new NtlmAvPair { AvId = NtlmAvPairId.Flags, Value = H("02000000") };
            ComplianceEncodingAssert.Bytes(H("06000400" + "02000000"), flags.ToByteArray(), What + " MsvAvFlags");

            NtlmV2ClientChallenge challenge = new NtlmV2ClientChallenge
            {
                Timestamp = 0,
                ClientChallenge = H(ComplianceNtlmVectors.ClientChallenge),
                AvPairs = new NtlmAvPair[]
                {
                    new NtlmAvPair { AvId = NtlmAvPairId.NetBiosDomainName, Value = Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Domain) },
                    new NtlmAvPair { AvId = NtlmAvPairId.NetBiosComputerName, Value = Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Server) }
                },
                TrailingBytes = new byte[4]
            };
            ComplianceEncodingAssert.Bytes(H(ComplianceNtlmVectors.Temp), challenge.ToByteArray(), "NTLMv2_CLIENT_CHALLENGE (4.2.4.1.3 temp)");
            NtlmV2ClientChallenge parsed = NtlmV2ClientChallenge.ReadFrom(H(ComplianceNtlmVectors.Temp));
            ComplianceEncodingAssert.Field((byte)1, parsed.ResponseType, "NTLMv2_CLIENT_CHALLENGE", "RespType");
            ComplianceEncodingAssert.Field((byte)1, parsed.HighResponseType, "NTLMv2_CLIENT_CHALLENGE", "HiRespType");
            ComplianceEncodingAssert.Field(0UL, parsed.Timestamp, "NTLMv2_CLIENT_CHALLENGE", "TimeStamp");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.ClientChallenge), parsed.ClientChallenge, "NTLMv2_CLIENT_CHALLENGE", "ChallengeFromClient");
            ComplianceEncodingAssert.Field(2, parsed.AvPairs.Length, "NTLMv2_CLIENT_CHALLENGE", "AvPairs before MsvAvEOL");
            ComplianceEncodingAssert.Bytes(H(ComplianceNtlmVectors.Temp), parsed.ToByteArray(), "NTLMv2_CLIENT_CHALLENGE round trip");

            List<KeyValuePair<ushort, byte[]>> list = new List<KeyValuePair<ushort, byte[]>>
            {
                new KeyValuePair<ushort, byte[]>(ComplianceNtlm.AvNbDomainName, Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Domain)),
                new KeyValuePair<ushort, byte[]>(ComplianceNtlm.AvNbComputerName, Encoding.Unicode.GetBytes(ComplianceNtlmVectors.Server))
            };
            ComplianceEncodingAssert.Bytes(H(ComplianceNtlmVectors.Temp.Substring(56, ComplianceNtlmVectors.Temp.Length - 64)), ComplianceNtlm.AvPairs(list), What + " list terminated by MsvAvEOL");
        }

        private static void Version()
        {
            NtlmNegotiateMessage negotiate = new NtlmNegotiateMessage { Flags = (NtlmNegotiateFlags)0x00088207U };
            byte[] negotiateBytes = negotiate.ToByteArray();
            ComplianceEncodingAssert.Field(40, negotiateBytes.Length, "NEGOTIATE_MESSAGE", "length with the zero Version field and no payload");
            ComplianceEncodingAssert.FieldBytes(new byte[8], negotiateBytes.AsSpan(32, 8).ToArray(), "NEGOTIATE_MESSAGE", "Version without NTLMSSP_NEGOTIATE_VERSION");
            TestAssertions.True(NtlmNegotiateMessage.ReadFrom(ComplianceNtlm.Negotiate(0x00088207U, string.Empty, string.Empty)).Version == null, "NEGOTIATE_MESSAGE: Version is ignored without NTLMSSP_NEGOTIATE_VERSION.");
            ComplianceEncodingAssert.FieldBytes(ComplianceNtlm.ClientVersion, NtlmNegotiateMessage.ReadFrom(ComplianceNtlm.Negotiate(ComplianceNtlm.ClientFlags, string.Empty, string.Empty)).Version ?? new byte[0], "NEGOTIATE_MESSAGE", "Version with NTLMSSP_NEGOTIATE_VERSION");

            NtlmChallengeMessage challenge = new NtlmChallengeMessage
            {
                Flags = (NtlmNegotiateFlags)(ComplianceNtlm.FlagUnicode | ComplianceNtlm.FlagNtlm),
                ServerChallenge = H(ComplianceNtlmVectors.ServerChallenge)
            };
            byte[] challengeBytes = challenge.ToByteArray();
            ComplianceEncodingAssert.Field(56, challengeBytes.Length, "CHALLENGE_MESSAGE", "length with the zero Version field and no payload");
            ComplianceEncodingAssert.FieldBytes(new byte[8], challengeBytes.AsSpan(48, 8).ToArray(), "CHALLENGE_MESSAGE", "Version without NTLMSSP_NEGOTIATE_VERSION");
            TestAssertions.True(NtlmChallengeMessage.ReadFrom(challengeBytes).Version == null, "CHALLENGE_MESSAGE: Version is ignored without NTLMSSP_NEGOTIATE_VERSION.");

            NtlmAuthenticateMessage authenticate = new NtlmAuthenticateMessage { Flags = (NtlmNegotiateFlags)(ComplianceNtlm.FlagUnicode | ComplianceNtlm.FlagNtlm), UserName = "u" };
            byte[] authenticateBytes = authenticate.ToByteArray();
            ComplianceEncodingAssert.FieldBytes(new byte[8], authenticateBytes.AsSpan(64, 8).ToArray(), "AUTHENTICATE_MESSAGE", "Version without NTLMSSP_NEGOTIATE_VERSION");
            ComplianceEncodingAssert.Field(72U, ComplianceReader.U32(authenticateBytes, 40, "UserNameBufferOffset"), "AUTHENTICATE_MESSAGE", "payload offset with the zero Version field");
            TestAssertions.True(NtlmAuthenticateMessage.ReadFrom(authenticateBytes).Version == null, "AUTHENTICATE_MESSAGE: Version is ignored without NTLMSSP_NEGOTIATE_VERSION.");
        }

        private static void NtOwf()
        {
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtOwfV1), NtlmV2Authentication.ComputeNtHash(ComplianceNtlmVectors.Password), "NTOWFv1", "MD4(UNICODE(Password))");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtOwfV2), NtlmV2Authentication.ComputeResponseKey(ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain), "NTOWFv2", "HMAC_MD5(NTOWFv1, UNICODE(Uppercase(User) || UserDom))");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtOwfV2), ComplianceNtlm.NtOwfV2(ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain), "NTOWFv2", "harness computation");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtOwfV2), NtlmV2Authentication.ComputeResponseKey(ComplianceNtlmVectors.Password, "USER", ComplianceNtlmVectors.Domain), "NTOWFv2", "user name upper-cased, so case does not matter");
            TestAssertions.False(
                H(ComplianceNtlmVectors.NtOwfV2).AsSpan().SequenceEqual(NtlmV2Authentication.ComputeResponseKey(ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, "DOMAIN")),
                "NTOWFv2: the domain is not upper-cased, so its case changes the key.");
        }

        private static NtlmV2ClientChallenge VectorClientChallenge()
        {
            return NtlmV2ClientChallenge.ReadFrom(H(ComplianceNtlmVectors.Temp));
        }

        private static void NtlmV2Response()
        {
            NtlmV2ChallengeResponseSet set = NtlmV2Authentication.CreateChallengeResponseSet(
                ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain, H(ComplianceNtlmVectors.ServerChallenge), VectorClientChallenge());
            const string What = "NTLMv2";
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtOwfV2), set.ResponseKeyNt, What, "ResponseKeyNT");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtProofStr), set.NtChallengeResponse.Proof, What, "NTProofStr");
            ComplianceEncodingAssert.FieldBytes(ComplianceDer.Concat(H(ComplianceNtlmVectors.NtProofStr), H(ComplianceNtlmVectors.Temp)), set.NtChallengeResponse.ToByteArray(), What, "NtChallengeResponse (NTProofStr || temp)");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.LmV2Response), set.LmChallengeResponse, What, "LmChallengeResponse (LMv2)");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.SessionBaseKey), set.SessionBaseKey, What, "SessionBaseKey");

            ComplianceNtlmResponse hand = ComplianceNtlm.NtlmV2(
                ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain, H(ComplianceNtlmVectors.ServerChallenge), H(ComplianceNtlmVectors.ClientChallenge), 0,
                H(ComplianceNtlmVectors.Temp.Substring(56, ComplianceNtlmVectors.Temp.Length - 64)));
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.Temp), hand.Temp, What, "harness temp");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.NtProofStr), hand.NtProofStr, What, "harness NTProofStr");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.LmV2Response), hand.LmChallengeResponse, What, "harness LMv2");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.SessionBaseKey), hand.SessionBaseKey, What, "harness SessionBaseKey");

            TestAssertions.True(
                NtlmV2Authentication.TryVerifyChallengeResponseSet(ComplianceNtlmVectors.Password, ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain, H(ComplianceNtlmVectors.ServerChallenge), hand.NtChallengeResponse, hand.LmChallengeResponse, out NtlmV2ChallengeResponseSet? _),
                "NTLMv2: the 4.2.4 response verifies.");
            TestAssertions.False(
                NtlmV2Authentication.TryVerifyChallengeResponseSet("password", ComplianceNtlmVectors.User, ComplianceNtlmVectors.Domain, H(ComplianceNtlmVectors.ServerChallenge), hand.NtChallengeResponse, hand.LmChallengeResponse, out NtlmV2ChallengeResponseSet? _),
                "NTLMv2: the 4.2.4 response does not verify with another password.");
            TestAssertions.False(NtlmV2Authentication.IsNtlmV2ChallengeResponse(new byte[24]), "NTLMv2: a 24-byte NtChallengeResponse is NTLMv1 ([MS-NLMP] 2.2.2.6).");
        }

        private static void KeyExchange()
        {
            byte[] encrypted = Rc4.Transform(H(ComplianceNtlmVectors.SessionBaseKey), H(ComplianceNtlmVectors.RandomSessionKey));
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.EncryptedSessionKey), encrypted, "KEY_EXCH", "EncryptedRandomSessionKey = RC4K(KeyExchangeKey, ExportedSessionKey)");
            ComplianceEncodingAssert.FieldBytes(H(ComplianceNtlmVectors.RandomSessionKey), Rc4.Transform(H(ComplianceNtlmVectors.SessionBaseKey), encrypted), "KEY_EXCH", "server recovers ExportedSessionKey");
            // RFC 6229 key 0x0102030405, keystream offset 0: b2 39 63 05 f0 3d c0 27.
            ComplianceEncodingAssert.FieldBytes(H("b2396305f03dc027"), Rc4.Transform(H("0102030405"), new byte[8]), "RC4", "RFC 6229 40-bit key keystream");
        }

        private static void Mic()
        {
            byte[] negotiate = ComplianceNtlm.Negotiate(ComplianceNtlm.ClientFlags, string.Empty, string.Empty);
            byte[] challenge = H(ComplianceNtlmVectors.ChallengeMessage);
            ComplianceNtlmAuthenticate fields = new ComplianceNtlmAuthenticate
            {
                Flags = ComplianceNtlmVectors.AuthenticateFlags,
                LmChallengeResponse = new byte[24],
                NtChallengeResponse = ComplianceDer.Concat(H(ComplianceNtlmVectors.NtProofStr), H(ComplianceNtlmVectors.Temp)),
                DomainName = ComplianceNtlmVectors.Domain,
                UserName = ComplianceNtlmVectors.User,
                Workstation = ComplianceNtlmVectors.Workstation,
                EncryptedRandomSessionKey = H(ComplianceNtlmVectors.EncryptedSessionKey),
                Version = H(ComplianceNtlmVectors.AuthenticateVersion),
                IncludeMic = true
            };
            byte[] zeroMic = ComplianceNtlm.Authenticate(fields);
            byte[] key = H(ComplianceNtlmVectors.RandomSessionKey);
            byte[] expected = HMACMD5.HashData(key, ComplianceDer.Concat(negotiate, challenge, zeroMic));
            byte[] computed = NtlmMessageIntegrityCode.Compute(key, negotiate, challenge, zeroMic);
            ComplianceEncodingAssert.FieldBytes(expected, computed, "MIC", "HMAC_MD5(ExportedSessionKey, NEGOTIATE || CHALLENGE || AUTHENTICATE)");
            TestAssertions.True(NtlmMessageIntegrityCode.Verify(key, negotiate, challenge, zeroMic, expected), "MIC: the computed MIC verifies.");
            byte[] wrong = (byte[])expected.Clone();
            wrong[15] ^= 0x01;
            TestAssertions.False(NtlmMessageIntegrityCode.Verify(key, negotiate, challenge, zeroMic, wrong), "MIC: a MIC with one bit changed does not verify.");
            TestAssertions.False(NtlmMessageIntegrityCode.Verify(H(ComplianceNtlmVectors.SessionBaseKey), negotiate, challenge, zeroMic, expected), "MIC: under KEY_EXCH the MIC is keyed with the ExportedSessionKey, not the SessionBaseKey.");
            ComplianceEncodingAssert.FieldBytes(expected, ComplianceNtlm.WithMic(zeroMic, key, negotiate, challenge).AsSpan(72, 16).ToArray(), "MIC", "harness MIC at offset 72");
        }
    }
}
