namespace OpenCIFS.Server
{
    /// <summary>
    /// Authentication mechanism that established a server session.
    /// </summary>
    public enum OpenCifsServerAuthenticationMechanism
    {
        /// <summary>
        /// NTLM carried inside SPNEGO ([MS-SPNG]); the form Windows, Samba, and the Linux kernel client use.
        /// </summary>
        SpnegoNtlm = 0,

        /// <summary>
        /// Raw NTLMSSP tokens without a SPNEGO wrapper.
        /// </summary>
        RawNtlm = 1,

        /// <summary>
        /// The OpenCIFS legacy NTLM token flavor used by early OpenCIFS clients.
        /// </summary>
        LegacyOpenCifsNtlm = 2,

        /// <summary>
        /// Kerberos V5 carried inside SPNEGO ([MS-SPNG], [MS-KILE]); the form Windows, Samba, and the Linux kernel client
        /// use.
        /// </summary>
        SpnegoKerberos = 3,

        /// <summary>
        /// A Kerberos V5 GSS-API token without a SPNEGO wrapper (RFC 4121).
        /// </summary>
        RawKerberos = 4
    }
}
