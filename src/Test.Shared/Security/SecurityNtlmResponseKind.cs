namespace OpenCIFS.Security.Tests.Shared
{
    /// <summary>
    /// Shape of the NTLM AUTHENTICATE message a security test sends.
    /// </summary>
    internal enum SecurityNtlmResponseKind
    {
        /// <summary>
        /// NTLMv2 response computed from the supplied password.
        /// </summary>
        NtlmV2,

        /// <summary>
        /// 24-byte NTLMv1 NT response.
        /// </summary>
        NtlmV1,

        /// <summary>
        /// Empty NT response with a 24-byte LM response.
        /// </summary>
        LmOnly,

        /// <summary>
        /// Anonymous: empty user name, empty NT response, and a Z(1) LM response ([MS-NLMP] 3.2.5.1.2).
        /// </summary>
        Anonymous
    }
}
