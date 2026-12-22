namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Text;
    using OpenCIFS.Security;

    /// <summary>
    /// NTLM messages and computations built by hand from [MS-NLMP]: NEGOTIATE_MESSAGE (2.2.1.1), AUTHENTICATE_MESSAGE
    /// (2.2.1.3), AV_PAIR lists (2.2.2.1), NTOWFv2 and the NTLMv2 response (3.3.2), the MIC (3.1.5.1.2) and the NTLM
    /// GSS_GetMIC signature used for the SPNEGO mechListMIC (3.4.4.2, [MS-SPNG] 3.1.5.1). HMAC-MD5, MD5 and RC4 come
    /// from the platform or from the primitives the library exposes (MD4 and RC4 have no platform implementation).
    /// </summary>
    internal static class ComplianceNtlm
    {
        internal const uint FlagUnicode = 0x00000001U;
        internal const uint FlagOem = 0x00000002U;
        internal const uint FlagRequestTarget = 0x00000004U;
        internal const uint FlagSign = 0x00000010U;
        internal const uint FlagSeal = 0x00000020U;
        internal const uint FlagLmKey = 0x00000080U;
        internal const uint FlagNtlm = 0x00000200U;
        internal const uint FlagAnonymous = 0x00000800U;
        internal const uint FlagOemDomainSupplied = 0x00001000U;
        internal const uint FlagOemWorkstationSupplied = 0x00002000U;
        internal const uint FlagAlwaysSign = 0x00008000U;
        internal const uint FlagTargetTypeDomain = 0x00010000U;
        internal const uint FlagTargetTypeServer = 0x00020000U;
        internal const uint FlagExtendedSessionSecurity = 0x00080000U;
        internal const uint FlagTargetInfo = 0x00800000U;
        internal const uint FlagVersion = 0x02000000U;
        internal const uint Flag128 = 0x20000000U;
        internal const uint FlagKeyExchange = 0x40000000U;
        internal const uint Flag56 = 0x80000000U;

        /// <summary>
        /// What a Windows client offers: 56, KEY_EXCH, 128, VERSION, EXTENDED_SESSIONSECURITY, ALWAYS_SIGN, NTLM, LM_KEY,
        /// SEAL, SIGN, REQUEST_TARGET, OEM, UNICODE.
        /// </summary>
        internal const uint ClientFlags = 0xE20882B7U;

        internal const ushort AvEol = 0x0000;
        internal const ushort AvNbComputerName = 0x0001;
        internal const ushort AvNbDomainName = 0x0002;
        internal const ushort AvDnsComputerName = 0x0003;
        internal const ushort AvDnsDomainName = 0x0004;
        internal const ushort AvFlags = 0x0006;
        internal const ushort AvTimestamp = 0x0007;

        /// <summary>A VERSION structure (2.2.2.10): Windows 10.0 build 19041, NTLMSSP_REVISION_W2K3 (0x0F).</summary>
        internal static readonly byte[] ClientVersion = new byte[] { 0x0A, 0x00, 0x61, 0x4A, 0x00, 0x00, 0x00, 0x0F };

        internal static byte[] Negotiate(uint flags, string domain, string workstation)
        {
            byte[] domainBytes = Encoding.ASCII.GetBytes(domain);
            byte[] workstationBytes = Encoding.ASCII.GetBytes(workstation);
            uint effective = flags | (domainBytes.Length != 0 ? FlagOemDomainSupplied : 0U) | (workstationBytes.Length != 0 ? FlagOemWorkstationSupplied : 0U);
            return new ComplianceWriter()
                .Bytes(Encoding.ASCII.GetBytes("NTLMSSP\0"))
                .U32(1)
                .U32(effective)
                .U16((ushort)domainBytes.Length).U16((ushort)domainBytes.Length).U32(40)
                .U16((ushort)workstationBytes.Length).U16((ushort)workstationBytes.Length).U32((uint)(40 + domainBytes.Length))
                .Bytes((effective & FlagVersion) != 0 ? ClientVersion : new byte[8])
                .Bytes(domainBytes)
                .Bytes(workstationBytes)
                .ToArray();
        }

        internal static byte[] AvPairs(IList<KeyValuePair<ushort, byte[]>> pairs)
        {
            ComplianceWriter writer = new ComplianceWriter();

            for (int index = 0; index < pairs.Count; index++)
            {
                if (pairs[index].Key == AvEol)
                {
                    continue;
                }

                writer.U16(pairs[index].Key).U16((ushort)pairs[index].Value.Length).Bytes(pairs[index].Value);
            }

            return writer.U16(AvEol).U16(0).ToArray();
        }

        internal static byte[] NtOwfV2(string password, string user, string domain)
        {
            byte[] ntHash = Md4.HashData(Encoding.Unicode.GetBytes(password));
            return HMACMD5.HashData(ntHash, Encoding.Unicode.GetBytes(user.ToUpperInvariant() + domain));
        }

        /// <summary>
        /// ComputeResponse for NTLMv2 ([MS-NLMP] 3.3.2) with the given client challenge, timestamp and AV_PAIR bytes
        /// (MsvAvEOL included).
        /// </summary>
        internal static ComplianceNtlmResponse NtlmV2(string password, string user, string domain, byte[] serverChallenge, byte[] clientChallenge, ulong timestamp, byte[] avPairs)
        {
            byte[] responseKey = NtOwfV2(password, user, domain);
            byte[] temp = new ComplianceWriter().U8(1).U8(1).U16(0).U32(0).U64(timestamp).Bytes(clientChallenge).U32(0).Bytes(avPairs).U32(0).ToArray();
            byte[] proof = HMACMD5.HashData(responseKey, ComplianceDer.Concat(serverChallenge, temp));
            return new ComplianceNtlmResponse
            {
                ResponseKeyNt = responseKey,
                NtProofStr = proof,
                Temp = temp,
                NtChallengeResponse = ComplianceDer.Concat(proof, temp),
                LmChallengeResponse = ComplianceDer.Concat(HMACMD5.HashData(responseKey, ComplianceDer.Concat(serverChallenge, clientChallenge)), clientChallenge),
                SessionBaseKey = HMACMD5.HashData(responseKey, proof)
            };
        }

        /// <summary>
        /// AUTHENTICATE_MESSAGE with the payload in the order the [MS-NLMP] 4.2.4.3 example uses: DomainName, UserName,
        /// Workstation, LmChallengeResponse, NtChallengeResponse, EncryptedRandomSessionKey.
        /// </summary>
        internal static byte[] Authenticate(ComplianceNtlmAuthenticate fields)
        {
            bool unicode = (fields.Flags & FlagUnicode) != 0;
            Encoding encoding = unicode ? Encoding.Unicode : Encoding.ASCII;
            byte[] domain = encoding.GetBytes(fields.DomainName);
            byte[] user = encoding.GetBytes(fields.UserName);
            byte[] workstation = encoding.GetBytes(fields.Workstation);
            uint offset = fields.IncludeMic ? 88U : 72U;
            ComplianceWriter writer = new ComplianceWriter().Bytes(Encoding.ASCII.GetBytes("NTLMSSP\0")).U32(3);
            uint domainOffset = offset;
            uint userOffset = domainOffset + (uint)domain.Length;
            uint workstationOffset = userOffset + (uint)user.Length;
            uint lmOffset = workstationOffset + (uint)workstation.Length;
            uint ntOffset = lmOffset + (uint)fields.LmChallengeResponse.Length;
            uint keyOffset = ntOffset + (uint)fields.NtChallengeResponse.Length;
            Descriptor(writer, fields.LmChallengeResponse.Length, lmOffset);
            Descriptor(writer, fields.NtChallengeResponse.Length, ntOffset);
            Descriptor(writer, domain.Length, domainOffset);
            Descriptor(writer, user.Length, userOffset);
            Descriptor(writer, workstation.Length, workstationOffset);
            Descriptor(writer, fields.EncryptedRandomSessionKey.Length, keyOffset);
            writer.U32(fields.Flags).Bytes(fields.Version);

            if (fields.IncludeMic)
            {
                writer.Zeros(16);
            }

            return writer.Bytes(domain).Bytes(user).Bytes(workstation).Bytes(fields.LmChallengeResponse).Bytes(fields.NtChallengeResponse).Bytes(fields.EncryptedRandomSessionKey).ToArray();
        }

        private static void Descriptor(ComplianceWriter writer, int length, uint offset)
        {
            writer.U16((ushort)length).U16((ushort)length).U32(offset);
        }

        /// <summary>
        /// MIC = HMAC_MD5(ExportedSessionKey, NEGOTIATE_MESSAGE, CHALLENGE_MESSAGE, AUTHENTICATE_MESSAGE with a zero MIC)
        /// ([MS-NLMP] 3.1.5.1.2), written into the MIC field at offset 72.
        /// </summary>
        internal static byte[] WithMic(byte[] authenticateZeroMic, byte[] exportedSessionKey, byte[] negotiate, byte[] challenge)
        {
            byte[] mic = HMACMD5.HashData(exportedSessionKey, ComplianceDer.Concat(negotiate, challenge, authenticateZeroMic));
            byte[] result = (byte[])authenticateZeroMic.Clone();
            Buffer.BlockCopy(mic, 0, result, 72, 16);
            return result;
        }

        /// <summary>
        /// The NTLM GSS_GetMIC signature with extended session security ([MS-NLMP] 3.4.4.2, 3.4.5.2, 3.4.5.3): Version 1,
        /// the first 8 bytes of HMAC_MD5(SignKey, SeqNum || message), RC4-sealed with a fresh SealKey handle under
        /// KEY_EXCH, then SeqNum.
        /// </summary>
        internal static byte[] GetMic(byte[] exportedSessionKey, uint flags, bool serverToClient, uint sequenceNumber, byte[] message)
        {
            string direction = serverToClient ? "server-to-client" : "client-to-server";
            byte[] signKey = MD5.HashData(ComplianceDer.Concat(exportedSessionKey, Encoding.ASCII.GetBytes("session key to " + direction + " signing key magic constant\0")));
            byte[] sequence = new ComplianceWriter().U32(sequenceNumber).ToArray();
            byte[] checksum = HMACMD5.HashData(signKey, ComplianceDer.Concat(sequence, message)).AsSpan(0, 8).ToArray();

            if ((flags & FlagKeyExchange) != 0)
            {
                byte[] sealBase = (flags & Flag128) != 0 ? exportedSessionKey : exportedSessionKey.AsSpan(0, (flags & Flag56) != 0 ? 7 : 5).ToArray();
                byte[] sealKey = MD5.HashData(ComplianceDer.Concat(sealBase, Encoding.ASCII.GetBytes("session key to " + direction + " sealing key magic constant\0")));
                checksum = Rc4.Transform(sealKey, checksum);
            }

            return new ComplianceWriter().U32(1).Bytes(checksum).U32(sequenceNumber).ToArray();
        }
    }
}
