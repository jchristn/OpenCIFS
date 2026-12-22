namespace OpenCIFS.Server
{
    using System;
    using System.Security.Cryptography;
    using OpenCIFS.Security;

    /// <summary>
    /// A resolved NTLM credential: the NT one-way function value of a user's password plus an optional host principal.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe. The hash is copied on construction and on read.</remarks>
    public sealed class OpenCifsServerCredential
    {
        private OpenCifsServerCredential(byte[] ntHash, string? principal)
        {
            _NtHash = ntHash;
            Principal = principal;
        }

        /// <summary>
        /// Optional host-defined principal identifier (for example a stable user id in the host's store) that is carried
        /// into <see cref="OpenCifsServerSessionIdentity.Principal" /> for the authenticated session. Default: <c>null</c>.
        /// </summary>
        public string? Principal { get; }

        /// <summary>
        /// Create a credential from the NT one-way function value.
        /// </summary>
        /// <param name="ntHash">Sixteen bytes: MD4 of the UTF-16LE password ([MS-NLMP] 3.3.2).</param>
        /// <param name="principal">Optional host-defined principal identifier.</param>
        /// <returns>The credential.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="ntHash" /> is not sixteen bytes.</exception>
        public static OpenCifsServerCredential FromNtHash(ReadOnlySpan<byte> ntHash, string? principal = null)
        {
            if (ntHash.Length != NtlmV2Authentication.NtHashLength)
            {
                throw new ArgumentOutOfRangeException(nameof(ntHash), "The NT one-way function value must be exactly 16 bytes.");
            }

            return new OpenCifsServerCredential(ntHash.ToArray(), principal);
        }

        /// <summary>
        /// Create a credential from a plaintext password. Only the NT one-way function value is kept.
        /// </summary>
        /// <param name="password">Password. May be empty, not null.</param>
        /// <param name="principal">Optional host-defined principal identifier.</param>
        /// <returns>The credential.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="password" /> is null.</exception>
        public static OpenCifsServerCredential FromPassword(string password, string? principal = null)
        {
            if (password == null)
            {
                throw new ArgumentNullException(nameof(password), "Password cannot be null.");
            }

            return new OpenCifsServerCredential(NtlmV2Authentication.ComputeNtHash(password), principal);
        }

        /// <summary>
        /// Compute the NT one-way function value of a password: MD4 of its UTF-16LE encoding.
        /// </summary>
        /// <param name="password">Password. May be empty, not null.</param>
        /// <returns>Sixteen-byte hash.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="password" /> is null.</exception>
        public static byte[] ComputeNtHash(string password)
        {
            return NtlmV2Authentication.ComputeNtHash(password);
        }

        /// <summary>
        /// Get a copy of the sixteen-byte NT one-way function value.
        /// </summary>
        /// <returns>Hash copy.</returns>
        public byte[] GetNtHash()
        {
            return (byte[])_NtHash.Clone();
        }

        internal ReadOnlySpan<byte> NtHashSpan => _NtHash;

        internal static OpenCifsServerCredential CreateUnknownUserDecoy()
        {
            byte[] decoy = new byte[NtlmV2Authentication.NtHashLength];
            RandomNumberGenerator.Fill(decoy);
            return new OpenCifsServerCredential(decoy, null);
        }

        private readonly byte[] _NtHash;
    }
}
