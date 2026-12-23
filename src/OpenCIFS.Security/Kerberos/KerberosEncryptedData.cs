namespace OpenCIFS.Security
{
    /// <summary>
    /// EncryptedData (RFC 4120 section 5.2.9): an encryption type, an optional key version number, and the ciphertext.
    /// </summary>
    public sealed class KerberosEncryptedData
    {
        /// <summary>
        /// Encryption type number (etype). May name a type OpenCIFS does not implement.
        /// </summary>
        public int EncryptionType { get; set; }

        /// <summary>
        /// Key version number (kvno), or <c>null</c> when absent.
        /// </summary>
        public uint? KeyVersionNumber { get; set; }

        /// <summary>
        /// Ciphertext. Default: empty.
        /// </summary>
        public byte[] Cipher
        {
            get
            {
                return _Cipher;
            }
            set
            {
                _Cipher = value ?? throw new ArgumentNullException(nameof(Cipher), "Cipher cannot be null.");
            }
        }

        private byte[] _Cipher = Array.Empty<byte>();
    }
}
