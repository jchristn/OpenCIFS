namespace OpenCIFS.Server
{
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Outcome of validating one Kerberos AP-REQ.
    /// </summary>
    internal sealed class OpenCifsServerKerberosResult
    {
        public NtStatus Status { get; set; } = NtStatus.LogonFailure;

        public KerberosErrorCode ErrorCode { get; set; } = KerberosErrorCode.Generic;

        public string Diagnostic { get; set; } = string.Empty;

        /// <summary>
        /// The GSS session key ([MS-KILE] 3.1.1.2): the authenticator subkey, else the ticket session key.
        /// </summary>
        public byte[]? SessionKey { get; set; }

        /// <summary>
        /// DER-encoded KRB_AP_REP when the client asked for mutual authentication; otherwise <c>null</c>.
        /// </summary>
        public byte[]? ApReply { get; set; }

        public OpenCifsKerberosPrincipalMapping? Mapping { get; set; }

        public string ClientPrincipal { get; set; } = string.Empty;

        public uint ContextFlags { get; set; }

        public bool IsSuccess => Status == NtStatus.Success;
    }
}
