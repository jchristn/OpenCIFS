namespace OpenCIFS.Security
{
    using System.Security.Cryptography;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Creates and verifies NTLMv2 challenge-response values.
    /// </summary>
    /// <remarks>
    /// Only NTLMv2 is implemented. NTLMv1 and LM responses are never accepted by the verification helpers.
    /// Comparisons of computed and received proofs use <see cref="CryptographicOperations.FixedTimeEquals" />.
    /// This type is stateless and thread safe.
    /// </remarks>
    public static class NtlmV2Authentication
    {
        /// <summary>
        /// Length in bytes of the NT one-way function value (MD4 output).
        /// </summary>
        public const int NtHashLength = 16;

        private const int MinimumNtlmV2ResponseLength = 16 + 28;

        /// <summary>
        /// Compute the NT password hash used by NTLM and NTLMv2.
        /// </summary>
        /// <param name="password">User password.</param>
        /// <returns>Sixteen-byte NT password hash.</returns>
        public static byte[] ComputeNtHash(string password)
        {
            if (password == null)
            {
                throw new ArgumentNullException(nameof(password), "Password cannot be null.");
            }

            return Md4.HashData(Encoding.Unicode.GetBytes(password));
        }

        /// <summary>
        /// Compute the NTLMv2 response key for the supplied credentials.
        /// </summary>
        /// <param name="password">User password.</param>
        /// <param name="userName">Account name.</param>
        /// <param name="userDomain">Account domain.</param>
        /// <returns>Sixteen-byte NTLMv2 response key.</returns>
        public static byte[] ComputeResponseKey(string password, string userName, string userDomain)
        {
            if (password == null)
            {
                throw new ArgumentNullException(nameof(password), "Password cannot be null.");
            }

            if (userName == null)
            {
                throw new ArgumentNullException(nameof(userName), "UserName cannot be null.");
            }

            if (userDomain == null)
            {
                throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            }

            byte[] ntHash = ComputeNtHash(password);

            try
            {
                return ComputeResponseKeyFromNtHash(ntHash, userName, userDomain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ntHash);
            }
        }

        /// <summary>
        /// Compute the NTLMv2 response key (NTOWFv2, [MS-NLMP] 3.3.2) from the NT one-way function value.
        /// </summary>
        /// <param name="ntHash">Sixteen-byte NT one-way function value: MD4 of the UTF-16LE password.</param>
        /// <param name="userName">Account name as carried in the AUTHENTICATE message; it is upper-cased for the computation.</param>
        /// <param name="userDomain">Account domain as carried in the AUTHENTICATE message; it is used as is.</param>
        /// <returns>Sixteen-byte NTLMv2 response key.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="userName" /> or <paramref name="userDomain" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="ntHash" /> is not sixteen bytes.</exception>
        public static byte[] ComputeResponseKeyFromNtHash(ReadOnlySpan<byte> ntHash, string userName, string userDomain)
        {
            if (userName == null)
            {
                throw new ArgumentNullException(nameof(userName), "UserName cannot be null.");
            }

            if (userDomain == null)
            {
                throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            }

            if (ntHash.Length != NtHashLength)
            {
                throw new ArgumentOutOfRangeException(nameof(ntHash), "The NT one-way function value must be exactly 16 bytes.");
            }

            string normalizedIdentity = userName.ToUpperInvariant() + userDomain;
            byte[] identityBytes = Encoding.Unicode.GetBytes(normalizedIdentity);
            return HmacMd5.HashData(ntHash, identityBytes);
        }

        /// <summary>
        /// Determine whether a serialized NT challenge response has the NTLMv2 shape.
        /// NTLMv1 (and NTLM2 session security) responses are exactly 24 bytes; NTLMv2 responses carry a sixteen-byte
        /// proof followed by the variable-length client challenge structure and are always longer.
        /// </summary>
        /// <param name="ntChallengeResponse">Serialized NT challenge response.</param>
        /// <returns><c>true</c> when the response can be an NTLMv2 response.</returns>
        public static bool IsNtlmV2ChallengeResponse(ReadOnlySpan<byte> ntChallengeResponse)
        {
            return ntChallengeResponse.Length >= MinimumNtlmV2ResponseLength;
        }

        /// <summary>
        /// Compute NTLMv2 NT and LM challenge responses for a server challenge.
        /// </summary>
        /// <param name="password">User password.</param>
        /// <param name="userName">Account name.</param>
        /// <param name="userDomain">Account domain.</param>
        /// <param name="serverChallenge">Eight-byte server challenge.</param>
        /// <param name="clientChallenge">Client-challenge structure.</param>
        /// <returns>Computed response set.</returns>
        public static NtlmV2ChallengeResponseSet CreateChallengeResponseSet(string password, string userName, string userDomain, ReadOnlySpan<byte> serverChallenge, NtlmV2ClientChallenge clientChallenge)
        {
            if (clientChallenge == null)
            {
                throw new ArgumentNullException(nameof(clientChallenge), "ClientChallenge cannot be null.");
            }

            ValidateServerChallenge(serverChallenge);
            byte[] ntHash = ComputeNtHash(password);

            try
            {
                return CreateChallengeResponseSetFromNtHash(ntHash, userName, userDomain, serverChallenge, clientChallenge);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ntHash);
            }
        }

        /// <summary>
        /// Compute NTLMv2 NT and LM challenge responses for a server challenge from the NT one-way function value.
        /// </summary>
        /// <param name="ntHash">Sixteen-byte NT one-way function value.</param>
        /// <param name="userName">Account name.</param>
        /// <param name="userDomain">Account domain.</param>
        /// <param name="serverChallenge">Eight-byte server challenge.</param>
        /// <param name="clientChallenge">Client-challenge structure.</param>
        /// <returns>Computed response set.</returns>
        /// <exception cref="ArgumentNullException">Thrown when a reference argument is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the hash or challenge length is wrong.</exception>
        public static NtlmV2ChallengeResponseSet CreateChallengeResponseSetFromNtHash(ReadOnlySpan<byte> ntHash, string userName, string userDomain, ReadOnlySpan<byte> serverChallenge, NtlmV2ClientChallenge clientChallenge)
        {
            if (clientChallenge == null)
            {
                throw new ArgumentNullException(nameof(clientChallenge), "ClientChallenge cannot be null.");
            }

            ValidateServerChallenge(serverChallenge);
            byte[] responseKeyNt = ComputeResponseKeyFromNtHash(ntHash, userName, userDomain);
            byte[] responseKeyLm = new byte[responseKeyNt.Length];
            Buffer.BlockCopy(responseKeyNt, 0, responseKeyLm, 0, responseKeyNt.Length);
            byte[] clientChallengeBytes = clientChallenge.ToByteArray();
            byte[] ntProofInput = Combine(serverChallenge, clientChallengeBytes);
            byte[] ntProof = HmacMd5.HashData(responseKeyNt, ntProofInput);
            NtlmV2Response ntResponse = new NtlmV2Response
            {
                Proof = ntProof,
                ClientChallenge = clientChallenge
            };

            byte[] lmProofInput = Combine(serverChallenge, clientChallenge.ClientChallenge);
            byte[] lmProof = HmacMd5.HashData(responseKeyLm, lmProofInput);
            byte[] lmChallengeResponse = Combine(lmProof, clientChallenge.ClientChallenge);
            byte[] sessionBaseKey = HmacMd5.HashData(responseKeyNt, ntProof);
            return new NtlmV2ChallengeResponseSet(responseKeyNt, responseKeyLm, ntResponse, lmChallengeResponse, sessionBaseKey);
        }

        /// <summary>
        /// Verify serialized NTLMv2 responses for a server challenge.
        /// </summary>
        /// <param name="password">User password.</param>
        /// <param name="userName">Account name.</param>
        /// <param name="userDomain">Account domain.</param>
        /// <param name="serverChallenge">Eight-byte server challenge.</param>
        /// <param name="ntChallengeResponse">Serialized NT challenge response.</param>
        /// <param name="lmChallengeResponse">Serialized LM challenge response.</param>
        /// <param name="verifiedResponseSet">Computed response set when verification succeeds.</param>
        /// <returns><c>true</c> if the responses are valid.</returns>
        public static bool TryVerifyChallengeResponseSet(string password, string userName, string userDomain, ReadOnlySpan<byte> serverChallenge, ReadOnlySpan<byte> ntChallengeResponse, ReadOnlySpan<byte> lmChallengeResponse, out NtlmV2ChallengeResponseSet? verifiedResponseSet)
        {
            if (password == null)
            {
                throw new ArgumentNullException(nameof(password), "Password cannot be null.");
            }

            byte[] ntHash = ComputeNtHash(password);

            try
            {
                return TryVerifyChallengeResponseSet(ntHash, userName, userDomain, serverChallenge, ntChallengeResponse, lmChallengeResponse, out verifiedResponseSet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ntHash);
            }
        }

        /// <summary>
        /// Verify serialized NTLMv2 responses for a server challenge from the NT one-way function value ([MS-NLMP] 3.3.2).
        /// </summary>
        /// <remarks>
        /// The full expected NTLMv2 response is computed and compared with a fixed-time comparison, so the time taken does
        /// not depend on how many bytes of the received proof match. NTLMv1 (24-byte) responses and LM-only authentication
        /// return <c>false</c>. A present LMv2 response must also match; an omitted or all-zero LMv2 response is accepted,
        /// as clients send <c>Z(24)</c> when the challenge carries <c>MsvAvTimestamp</c>.
        /// </remarks>
        /// <param name="ntHash">Sixteen-byte NT one-way function value.</param>
        /// <param name="userName">Account name as carried in the AUTHENTICATE message.</param>
        /// <param name="userDomain">Account domain as carried in the AUTHENTICATE message.</param>
        /// <param name="serverChallenge">Eight-byte server challenge.</param>
        /// <param name="ntChallengeResponse">Serialized NT challenge response.</param>
        /// <param name="lmChallengeResponse">Serialized LM challenge response.</param>
        /// <param name="verifiedResponseSet">Computed response set when verification succeeds; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> if the responses are valid.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="userName" /> or <paramref name="userDomain" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the hash or challenge length is wrong.</exception>
        public static bool TryVerifyChallengeResponseSet(ReadOnlySpan<byte> ntHash, string userName, string userDomain, ReadOnlySpan<byte> serverChallenge, ReadOnlySpan<byte> ntChallengeResponse, ReadOnlySpan<byte> lmChallengeResponse, out NtlmV2ChallengeResponseSet? verifiedResponseSet)
        {
            verifiedResponseSet = null;
            ValidateServerChallenge(serverChallenge);

            if (ntHash.Length != NtHashLength)
            {
                throw new ArgumentOutOfRangeException(nameof(ntHash), "The NT one-way function value must be exactly 16 bytes.");
            }

            bool lmChallengeResponseOmitted = lmChallengeResponse.Length == 0 ||
                (lmChallengeResponse.Length == 24 && IsAllZero(lmChallengeResponse));

            if (!lmChallengeResponseOmitted && lmChallengeResponse.Length != 24)
            {
                return false;
            }

            if (!IsNtlmV2ChallengeResponse(ntChallengeResponse))
            {
                return false;
            }

            NtlmV2Response parsedNtResponse;

            try
            {
                parsedNtResponse = NtlmV2Response.ReadFrom(ntChallengeResponse.ToArray());
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }

            NtlmV2ChallengeResponseSet expected = CreateChallengeResponseSetFromNtHash(ntHash, userName, userDomain, serverChallenge, parsedNtResponse.ClientChallenge);
            byte[] expectedNtResponse = expected.NtChallengeResponse.ToByteArray();
            bool ntMatches = CryptographicOperations.FixedTimeEquals(expectedNtResponse, ntChallengeResponse);
            bool lmMatches = lmChallengeResponseOmitted ||
                CryptographicOperations.FixedTimeEquals(expected.LmChallengeResponse, lmChallengeResponse);

            if (!ntMatches || !lmMatches)
            {
                return false;
            }

            verifiedResponseSet = expected;
            return true;
        }

        private static void ValidateServerChallenge(ReadOnlySpan<byte> serverChallenge)
        {
            if (serverChallenge.Length != 8)
            {
                throw new ArgumentOutOfRangeException(nameof(serverChallenge), "ServerChallenge must be exactly 8 bytes.");
            }
        }

        private static byte[] Combine(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
        {
            byte[] buffer = new byte[first.Length + second.Length];
            first.CopyTo(buffer.AsSpan(0, first.Length));
            second.CopyTo(buffer.AsSpan(first.Length, second.Length));
            return buffer;
        }

        private static bool IsAllZero(ReadOnlySpan<byte> value)
        {
            for (int index = 0; index < value.Length; index++)
            {
                if (value[index] != 0)
                {
                    return false;
                }
            }

            return true;
        }
    }
}
