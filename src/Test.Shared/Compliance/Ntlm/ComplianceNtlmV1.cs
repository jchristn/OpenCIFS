namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Security.Cryptography;
    using System.Text;
    using OpenCIFS.Security;

    /// <summary>
    /// NTLMv1 and LMv1 responses computed as [MS-NLMP] 3.3.1 defines them, so the server can be shown a correct v1
    /// response (refusing a random one would prove nothing).
    /// </summary>
    internal static class ComplianceNtlmV1
    {
        private static readonly byte[] _LmMagic = Encoding.ASCII.GetBytes("KGS!@#$%");

        internal static byte[] NtOwfV1(string password)
        {
            return Md4.HashData(Encoding.Unicode.GetBytes(password));
        }

        internal static byte[] LmOwfV1(string password)
        {
            byte[] upper = new byte[14];
            byte[] oem = Encoding.ASCII.GetBytes(password.ToUpperInvariant());
            Buffer.BlockCopy(oem, 0, upper, 0, Math.Min(14, oem.Length));
            return ComplianceDer.Concat(Des(upper.AsSpan(0, 7).ToArray(), _LmMagic), Des(upper.AsSpan(7, 7).ToArray(), _LmMagic));
        }

        /// <summary>
        /// DESL(K, D): DES(K[0..6], D) || DES(K[7..13], D) || DES(K[14..15] || Z(5), D) ([MS-NLMP] 6).
        /// </summary>
        internal static byte[] Desl(byte[] key, byte[] data)
        {
            byte[] last = new byte[7];
            Buffer.BlockCopy(key, 14, last, 0, 2);
            return ComplianceDer.Concat(Des(key.AsSpan(0, 7).ToArray(), data), Des(key.AsSpan(7, 7).ToArray(), data), Des(last, data));
        }

        /// <summary>
        /// The NTLMv1 NtChallengeResponse; with extended session security the challenge is
        /// MD5(ServerChallenge || ClientChallenge)[0..7].
        /// </summary>
        internal static byte[] NtResponse(string password, byte[] serverChallenge, byte[]? essClientChallenge)
        {
            byte[] challenge = essClientChallenge == null ? serverChallenge : MD5.HashData(ComplianceDer.Concat(serverChallenge, essClientChallenge)).AsSpan(0, 8).ToArray();
            return Desl(NtOwfV1(password), challenge);
        }

        internal static byte[] LmResponse(string password, byte[] serverChallenge)
        {
            return Desl(LmOwfV1(password), serverChallenge);
        }

        private static byte[] Des(byte[] key7, byte[] data)
        {
            byte[] key = new byte[8];
            key[0] = key7[0];
            key[1] = (byte)((key7[0] << 7) | (key7[1] >> 1));
            key[2] = (byte)((key7[1] << 6) | (key7[2] >> 2));
            key[3] = (byte)((key7[2] << 5) | (key7[3] >> 3));
            key[4] = (byte)((key7[3] << 4) | (key7[4] >> 4));
            key[5] = (byte)((key7[4] << 3) | (key7[5] >> 5));
            key[6] = (byte)((key7[5] << 2) | (key7[6] >> 6));
            key[7] = (byte)(key7[6] << 1);

            for (int index = 0; index < 8; index++)
            {
                key[index] &= 0xFE;
            }

            using (DES des = DES.Create())
            {
                des.Key = key;
                return des.EncryptEcb(data, PaddingMode.None);
            }
        }
    }
}
