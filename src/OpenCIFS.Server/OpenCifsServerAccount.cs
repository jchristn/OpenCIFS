namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Security;

    /// <summary>
    /// Account registration for the built-in credential store. Only the NT one-way function value of the password is kept.
    /// </summary>
    /// <remarks>
    /// Setting <see cref="Password" /> hashes the value immediately (MD4 of its UTF-16LE encoding, [MS-NLMP] 3.3.2) and
    /// discards the plaintext; alternatively set <see cref="NtHash" /> directly. Instances are not thread safe while
    /// being configured.
    /// </remarks>
    public sealed class OpenCifsServerAccount
    {
        /// <summary>
        /// Initialize an empty account; set <see cref="UserName" /> and <see cref="Password" /> or <see cref="NtHash" />.
        /// </summary>
        public OpenCifsServerAccount()
        {
        }

        /// <summary>
        /// Initialize an account from a user name and password. Only the password's NT hash is kept.
        /// </summary>
        /// <param name="userName">User name. Cannot be null or whitespace.</param>
        /// <param name="password">Password. Cannot be null or whitespace.</param>
        /// <param name="userDomain">Domain; empty matches any domain. Default: empty.</param>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null or whitespace.</exception>
        public OpenCifsServerAccount(string userName, string password, string userDomain = "")
        {
            UserName = userName;
            UserDomain = userDomain;
            Password = password;
        }

        /// <summary>
        /// User name.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null or whitespace.</exception>
        public string UserName
        {
            get
            {
                return _UserName;
            }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(UserName), "UserName cannot be null or whitespace.");
                }

                _UserName = value;
            }
        }

        /// <summary>
        /// Optional user domain. An empty domain matches the user name in any domain the client sends.
        /// Default value: empty.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null.</exception>
        public string UserDomain
        {
            get
            {
                return _UserDomain;
            }
            set
            {
                _UserDomain = value ?? throw new ArgumentNullException(nameof(UserDomain), "UserDomain cannot be null.");
            }
        }

        /// <summary>
        /// Write-only password. The value is converted to its NT one-way function value at once and the plaintext is not retained.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null or whitespace.</exception>
        public string Password
        {
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(Password), "Password cannot be null or whitespace.");
                }

                _NtHash = NtlmV2Authentication.ComputeNtHash(value);
            }
        }

        /// <summary>
        /// NT one-way function value of the password (sixteen bytes), or an empty array when no password has been set.
        /// Reads return a copy.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when set to a value that is not sixteen bytes.</exception>
        public byte[] NtHash
        {
            get
            {
                return (byte[])_NtHash.Clone();
            }
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException(nameof(NtHash), "NtHash cannot be null.");
                }

                if (value.Length != NtlmV2Authentication.NtHashLength)
                {
                    throw new ArgumentOutOfRangeException(nameof(NtHash), "NtHash must be exactly 16 bytes.");
                }

                _NtHash = (byte[])value.Clone();
            }
        }

        internal bool HasCredential => _NtHash.Length == NtlmV2Authentication.NtHashLength;

        internal OpenCifsServerAccount Clone()
        {
            OpenCifsServerAccount clone = new OpenCifsServerAccount
            {
                UserName = UserName,
                UserDomain = UserDomain
            };
            clone._NtHash = (byte[])_NtHash.Clone();
            return clone;
        }

        private string _UserName = string.Empty;
        private string _UserDomain = string.Empty;
        private byte[] _NtHash = Array.Empty<byte>();
    }
}
