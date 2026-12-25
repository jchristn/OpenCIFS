namespace OpenCIFS.Security
{
    using System.Collections.Generic;

    /// <summary>
    /// Authenticator (RFC 4120 section 5.5.1): the decrypted proof of freshness inside an AP-REQ.
    /// </summary>
    public sealed class KerberosAuthenticator
    {
        /// <summary>
        /// Client realm. Default: empty.
        /// </summary>
        public string ClientRealm { get; set; } = string.Empty;

        /// <summary>
        /// Client principal name. Default: <c>null</c> until set.
        /// </summary>
        public KerberosPrincipalName? ClientName { get; set; }

        /// <summary>
        /// Checksum type (cksum.cksumtype), or <c>null</c> when the checksum is absent. GSS-API uses 0x8003 (RFC 4121
        /// section 4.1.1).
        /// </summary>
        public int? ChecksumType { get; set; }

        /// <summary>
        /// Checksum value, or <c>null</c> when absent.
        /// </summary>
        public byte[]? Checksum { get; set; }

        /// <summary>
        /// Microsecond part of the client time (cusec), 0 to 999999.
        /// </summary>
        public int Microseconds { get; set; }

        /// <summary>
        /// Client time (ctime), whole seconds.
        /// </summary>
        public DateTimeOffset ClientTime { get; set; }

        /// <summary>
        /// Initiator subkey, or <c>null</c>.
        /// </summary>
        public KerberosKey? Subkey { get; set; }

        /// <summary>
        /// Initial sequence number, or <c>null</c>.
        /// </summary>
        public uint? SequenceNumber { get; set; }

        /// <summary>
        /// Authorization data. Default: empty.
        /// </summary>
        public IReadOnlyList<KerberosAuthorizationData> AuthorizationData { get; set; } = Array.Empty<KerberosAuthorizationData>();
    }
}
