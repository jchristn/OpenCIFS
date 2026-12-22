namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// An NTLMv2 response computed by hand ([MS-NLMP] 3.3.2): the NtChallengeResponse (NTProofStr followed by temp),
    /// the LMv2 LmChallengeResponse and the SessionBaseKey.
    /// </summary>
    internal sealed class ComplianceNtlmResponse
    {
        internal byte[] ResponseKeyNt { get; set; } = new byte[16];

        internal byte[] NtProofStr { get; set; } = new byte[16];

        internal byte[] Temp { get; set; } = new byte[0];

        internal byte[] NtChallengeResponse { get; set; } = new byte[0];

        internal byte[] LmChallengeResponse { get; set; } = new byte[0];

        internal byte[] SessionBaseKey { get; set; } = new byte[16];
    }
}
