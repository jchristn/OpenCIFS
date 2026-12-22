namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Concurrent;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Built-in in-memory credential resolver. It keeps only the NT one-way function value of each password.
    /// </summary>
    /// <remarks>
    /// <para>
    /// User names and domains are matched case-insensitively. A user registered with an empty domain matches that user
    /// name in any domain the client sends; a user registered with a domain matches only that domain. An exact
    /// user-and-domain registration wins over an empty-domain one.
    /// </para>
    /// <para>This type is thread safe; registrations may change while sessions authenticate.</para>
    /// </remarks>
    public sealed class OpenCifsServerStaticCredentialResolver : IOpenCifsCredentialResolver
    {
        /// <summary>
        /// Number of registered users.
        /// </summary>
        public int Count => _Credentials.Count;

        /// <summary>
        /// Register or replace a user from a plaintext password. The password is hashed immediately and not retained.
        /// </summary>
        /// <param name="userName">User name. Cannot be null or whitespace.</param>
        /// <param name="password">Password. Cannot be null; may be empty.</param>
        /// <param name="userDomain">Domain; empty matches any domain. Default: empty.</param>
        /// <param name="principal">Optional host-defined principal identifier carried into the session identity.</param>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null or <paramref name="userName" /> is whitespace.</exception>
        public void AddUser(string userName, string password, string userDomain = "", string? principal = null)
        {
            ValidateNames(userName, userDomain);
            _Credentials[GetKey(userName, userDomain)] = OpenCifsServerCredential.FromPassword(password, principal);
        }

        /// <summary>
        /// Register or replace a user from the NT one-way function value.
        /// </summary>
        /// <param name="userName">User name. Cannot be null or whitespace.</param>
        /// <param name="ntHash">Sixteen-byte MD4 of the UTF-16LE password.</param>
        /// <param name="userDomain">Domain; empty matches any domain. Default: empty.</param>
        /// <param name="principal">Optional host-defined principal identifier carried into the session identity.</param>
        /// <exception cref="ArgumentNullException">Thrown when a name is null or <paramref name="userName" /> is whitespace.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="ntHash" /> is not sixteen bytes.</exception>
        public void AddUserNtHash(string userName, ReadOnlySpan<byte> ntHash, string userDomain = "", string? principal = null)
        {
            ValidateNames(userName, userDomain);
            _Credentials[GetKey(userName, userDomain)] = OpenCifsServerCredential.FromNtHash(ntHash, principal);
        }

        /// <summary>
        /// Remove a registered user.
        /// </summary>
        /// <param name="userName">User name.</param>
        /// <param name="userDomain">Domain used at registration. Default: empty.</param>
        /// <returns><c>true</c> when a registration was removed.</returns>
        /// <exception cref="ArgumentNullException">Thrown when a name is null or <paramref name="userName" /> is whitespace.</exception>
        public bool RemoveUser(string userName, string userDomain = "")
        {
            ValidateNames(userName, userDomain);
            return _Credentials.TryRemove(GetKey(userName, userDomain), out OpenCifsServerCredential? _);
        }

        /// <summary>
        /// Whether a user is registered for exactly this user name and domain.
        /// </summary>
        /// <param name="userName">User name.</param>
        /// <param name="userDomain">Domain used at registration. Default: empty.</param>
        /// <returns><c>true</c> when registered.</returns>
        /// <exception cref="ArgumentNullException">Thrown when a name is null or <paramref name="userName" /> is whitespace.</exception>
        public bool Contains(string userName, string userDomain = "")
        {
            ValidateNames(userName, userDomain);
            return _Credentials.ContainsKey(GetKey(userName, userDomain));
        }

        /// <inheritdoc />
        public ValueTask<OpenCifsServerCredential?> ResolveAsync(OpenCifsServerCredentialRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<OpenCifsServerCredential?>(Resolve(request.UserName, request.UserDomain));
        }

        internal OpenCifsServerCredential? Resolve(string userName, string userDomain)
        {
            if (_Credentials.TryGetValue(GetKey(userName, userDomain), out OpenCifsServerCredential? exact))
            {
                return exact;
            }

            if (userDomain.Length != 0 && _Credentials.TryGetValue(GetKey(userName, string.Empty), out OpenCifsServerCredential? anyDomain))
            {
                return anyDomain;
            }

            return null;
        }

        private static void ValidateNames(string userName, string userDomain)
        {
            if (String.IsNullOrWhiteSpace(userName))
            {
                throw new ArgumentNullException(nameof(userName), "UserName cannot be null or whitespace.");
            }

            if (userDomain == null)
            {
                throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            }
        }

        private static string GetKey(string userName, string userDomain)
        {
            return userName.ToUpperInvariant() + "\\" + userDomain.ToUpperInvariant();
        }

        private readonly ConcurrentDictionary<string, OpenCifsServerCredential> _Credentials = new ConcurrentDictionary<string, OpenCifsServerCredential>(StringComparer.Ordinal);
    }
}
