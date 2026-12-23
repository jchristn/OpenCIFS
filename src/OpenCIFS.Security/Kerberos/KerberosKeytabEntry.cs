namespace OpenCIFS.Security
{
    /// <summary>
    /// One entry of a keytab: a principal, its realm, and a key.
    /// </summary>
    /// <remarks>Immutable and thread safe.</remarks>
    public sealed class KerberosKeytabEntry
    {
        /// <summary>
        /// Initialize a keytab entry.
        /// </summary>
        /// <param name="realm">Realm.</param>
        /// <param name="principal">Principal name.</param>
        /// <param name="key">Key, with its version number.</param>
        /// <param name="timestamp">Time the entry was written.</param>
        /// <exception cref="ArgumentNullException">An argument is null.</exception>
        public KerberosKeytabEntry(string realm, KerberosPrincipalName principal, KerberosKey key, DateTimeOffset timestamp)
        {
            Realm = realm ?? throw new ArgumentNullException(nameof(realm), "Realm cannot be null.");
            Principal = principal ?? throw new ArgumentNullException(nameof(principal), "Principal cannot be null.");
            Key = key ?? throw new ArgumentNullException(nameof(key), "Key cannot be null.");
            Timestamp = timestamp;
        }

        /// <summary>
        /// Realm.
        /// </summary>
        public string Realm { get; }

        /// <summary>
        /// Principal name.
        /// </summary>
        public KerberosPrincipalName Principal { get; }

        /// <summary>
        /// Key and key version number.
        /// </summary>
        public KerberosKey Key { get; }

        /// <summary>
        /// Time the entry was written.
        /// </summary>
        public DateTimeOffset Timestamp { get; }
    }
}
