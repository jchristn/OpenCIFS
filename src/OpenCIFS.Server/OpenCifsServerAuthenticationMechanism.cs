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
        LegacyOpenCifsNtlm = 2
    }
}
