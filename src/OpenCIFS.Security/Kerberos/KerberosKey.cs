namespace OpenCIFS.Security
{
    using System.Security.Cryptography;

    /// <summary>
    /// A Kerberos key: an encryption type, the key bytes, and an optional key version number.
    /// </summary>
    /// <remarks>Immutable and thread safe. The constructor copies the key bytes.</remarks>
    public sealed class KerberosKey
    {
        /// <summary>
        /// Initialize a key.
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="keyValue">Key bytes; copied. Must be the length of the encryption type when the type is one
        /// OpenCIFS implements.</param>
        /// <param name="keyVersionNumber">Key version number (kvno), or <c>null</c> when unknown.</param>
        /// <exception cref="ArgumentNullException"><paramref name="keyValue" /> is null.</exception>
        /// <exception cref="ArgumentException">The key length does not match an implemented encryption type.</exception>
        public KerberosKey(KerberosEncryptionType encryptionType, byte[] keyValue, uint? keyVersionNumber = null)
        {
            ArgumentNullException.ThrowIfNull(keyValue);

            if (KerberosCryptography.IsSupported(encryptionType) && keyValue.Length != KerberosCryptography.GetKeyLength(encryptionType))
            {
                throw new ArgumentException("A " + encryptionType + " key is " + KerberosCryptography.GetKeyLength(encryptionType) + " bytes; " + keyValue.Length + " were supplied.", nameof(keyValue));
            }

            EncryptionType = encryptionType;
            _KeyValue = (byte[])keyValue.Clone();
            KeyVersionNumber = keyVersionNumber;
        }

        /// <summary>
        /// Encryption type.
        /// </summary>
        public KerberosEncryptionType EncryptionType { get; }

        /// <summary>
        /// Key version number (kvno), or <c>null</c> when unknown. A key without a version number matches a ticket of
        /// any version.
        /// </summary>
        public uint? KeyVersionNumber { get; }

        /// <summary>
        /// Key bytes. Read-only view; the key never changes.
        /// </summary>
        public ReadOnlySpan<byte> KeyValue => _KeyValue;

        /// <summary>
        /// Derive a key from a password (RFC 3962 section 4, RFC 8009 section 4).
        /// </summary>
        /// <param name="encryptionType">Encryption type.</param>
        /// <param name="password">Password.</param>
        /// <param name="salt">Salt; for the default salt, the realm followed by the principal's name components.</param>
        /// <param name="keyVersionNumber">Key version number, or <c>null</c>.</param>
        /// <param name="iterations">PBKDF2 iterations, or <c>null</c> for the encryption type's default.</param>
        /// <returns>Key.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="password" /> or <paramref name="salt" /> is null.</exception>
        /// <exception cref="NotSupportedException">The encryption type is not implemented.</exception>
        public static KerberosKey FromPassword(KerberosEncryptionType encryptionType, string password, string salt, uint? keyVersionNumber = null, int? iterations = null)
        {
            byte[] value = KerberosCryptography.StringToKey(encryptionType, password, salt, iterations);

            try
            {
                return new KerberosKey(encryptionType, value, keyVersionNumber);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }

        /// <summary>
        /// The default salt of a principal (RFC 4120 section 4): the realm followed by every name component.
        /// </summary>
        /// <param name="realm">Realm.</param>
        /// <param name="principal">Principal name.</param>
        /// <returns>Salt string.</returns>
        /// <exception cref="ArgumentNullException">An argument is null.</exception>
        public static string GetDefaultSalt(string realm, KerberosPrincipalName principal)
        {
            ArgumentNullException.ThrowIfNull(realm);
            ArgumentNullException.ThrowIfNull(principal);
            return realm + string.Concat(principal.Components);
        }

        internal byte[] CopyKeyValue()
        {
            return (byte[])_KeyValue.Clone();
        }

        private readonly byte[] _KeyValue;
    }
}
