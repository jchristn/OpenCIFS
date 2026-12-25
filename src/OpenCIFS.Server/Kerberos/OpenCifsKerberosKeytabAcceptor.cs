namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Security;

    /// <summary>
    /// An <see cref="IOpenCifsKerberosAcceptor" /> that takes service keys from keytab entries (for example a keytab
    /// exported with <c>kadmin ktadd</c>) and maps principals with an optional delegate.
    /// </summary>
    /// <remarks>
    /// Service principals and realms are matched case-insensitively. Without a mapper every client principal is
    /// accepted with <see cref="OpenCifsKerberosPrincipalMapping.CreateDefault" />. Immutable after construction and
    /// thread safe as long as the mapper is.
    /// </remarks>
    public sealed class OpenCifsKerberosKeytabAcceptor : IOpenCifsKerberosAcceptor
    {
        /// <summary>
        /// Initialize the acceptor from keytab entries.
        /// </summary>
        /// <param name="entries">Keytab entries; copied.</param>
        /// <param name="principalMapper">Optional mapping from an authenticated principal to a session identity; return
        /// <c>null</c> to refuse a principal. Default: <see cref="OpenCifsKerberosPrincipalMapping.CreateDefault" />.</param>
        /// <exception cref="ArgumentNullException"><paramref name="entries" /> is null.</exception>
        public OpenCifsKerberosKeytabAcceptor(IReadOnlyList<KerberosKeytabEntry> entries, Func<OpenCifsKerberosPrincipalContext, OpenCifsKerberosPrincipalMapping?>? principalMapper = null)
        {
            ArgumentNullException.ThrowIfNull(entries);
            _Entries = new List<KerberosKeytabEntry>(entries).ToArray();
            _PrincipalMapper = principalMapper;
        }

        /// <summary>
        /// Keytab entries the acceptor holds.
        /// </summary>
        public IReadOnlyList<KerberosKeytabEntry> Entries => _Entries;

        /// <summary>
        /// Create an acceptor from a keytab file.
        /// </summary>
        /// <param name="path">Keytab path, with or without a <c>FILE:</c> prefix.</param>
        /// <param name="principalMapper">Optional principal mapper; see the constructor.</param>
        /// <returns>Acceptor.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="path" /> is null.</exception>
        /// <exception cref="IOException">The file cannot be read.</exception>
        /// <exception cref="InvalidDataException">The file is not a keytab.</exception>
        public static OpenCifsKerberosKeytabAcceptor FromFile(string path, Func<OpenCifsKerberosPrincipalContext, OpenCifsKerberosPrincipalMapping?>? principalMapper = null)
        {
            ArgumentNullException.ThrowIfNull(path);
            string filePath = path.StartsWith("FILE:", StringComparison.Ordinal) ? path.Substring(5) : path;
            return new OpenCifsKerberosKeytabAcceptor(KerberosKeytab.ReadFile(filePath), principalMapper);
        }

        /// <inheritdoc />
        public ValueTask<IReadOnlyList<KerberosKey>> GetServiceKeysAsync(OpenCifsKerberosKeyRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            List<KerberosKey> keys = new List<KerberosKey>();

            for (int index = 0; index < _Entries.Length; index++)
            {
                KerberosKeytabEntry entry = _Entries[index];

                if (string.Equals(entry.Realm, request.ServiceRealm, StringComparison.OrdinalIgnoreCase) &&
                    entry.Principal.ComponentsEqual(request.ServiceName, StringComparison.OrdinalIgnoreCase))
                {
                    keys.Add(entry.Key);
                }
            }

            return new ValueTask<IReadOnlyList<KerberosKey>>(keys);
        }

        /// <inheritdoc />
        public ValueTask<OpenCifsKerberosPrincipalMapping?> MapPrincipalAsync(OpenCifsKerberosPrincipalContext context, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(context);
            cancellationToken.ThrowIfCancellationRequested();
            OpenCifsKerberosPrincipalMapping? mapping = _PrincipalMapper != null
                ? _PrincipalMapper(context)
                : OpenCifsKerberosPrincipalMapping.CreateDefault(context);
            return new ValueTask<OpenCifsKerberosPrincipalMapping?>(mapping);
        }

        private readonly KerberosKeytabEntry[] _Entries;
        private readonly Func<OpenCifsKerberosPrincipalContext, OpenCifsKerberosPrincipalMapping?>? _PrincipalMapper;
    }
}
