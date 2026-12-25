namespace OpenCIFS.Security
{
    /// <summary>
    /// Kerberos encryption types (RFC 3961 section 8, IANA "Kerberos Encryption Type Numbers").
    /// </summary>
    /// <remarks>
    /// OpenCIFS implements the four AES types: <see cref="Aes128CtsHmacSha196" /> and <see cref="Aes256CtsHmacSha196" />
    /// (RFC 3962), and <see cref="Aes128CtsHmacSha256128" /> and <see cref="Aes256CtsHmacSha384192" /> (RFC 8009). DES,
    /// triple DES, and RC4-HMAC are not implemented; a ticket or key of those types is refused.
    /// </remarks>
    public enum KerberosEncryptionType
    {
        /// <summary>
        /// des-cbc-crc (1). Not implemented; listed so it can be named in diagnostics.
        /// </summary>
        DesCbcCrc = 1,

        /// <summary>
        /// des-cbc-md5 (3). Not implemented; listed so it can be named in diagnostics.
        /// </summary>
        DesCbcMd5 = 3,

        /// <summary>
        /// des3-cbc-sha1-kd (16). Not implemented; listed so it can be named in diagnostics.
        /// </summary>
        Des3CbcSha1 = 16,

        /// <summary>
        /// aes128-cts-hmac-sha1-96 (17), RFC 3962.
        /// </summary>
        Aes128CtsHmacSha196 = 17,

        /// <summary>
        /// aes256-cts-hmac-sha1-96 (18), RFC 3962.
        /// </summary>
        Aes256CtsHmacSha196 = 18,

        /// <summary>
        /// aes128-cts-hmac-sha256-128 (19), RFC 8009.
        /// </summary>
        Aes128CtsHmacSha256128 = 19,

        /// <summary>
        /// aes256-cts-hmac-sha384-192 (20), RFC 8009.
        /// </summary>
        Aes256CtsHmacSha384192 = 20,

        /// <summary>
        /// rc4-hmac (23), RFC 4757. Not implemented; listed so it can be named in diagnostics.
        /// </summary>
        Rc4Hmac = 23
    }
}
