namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Security;

    /// <summary>
    /// The reply to the second SESSION_SETUP leg.
    /// </summary>
    internal sealed class ComplianceNtlmResult
    {
        internal ComplianceMessage Final { get; set; } = null!;

        internal ushort SessionFlags { get; set; }

        internal ComplianceSession? Session { get; set; }

        internal bool? FinalSignatureValid { get; set; }

        internal SpnegoNegTokenResp? SpnegoReply { get; set; }

        internal byte[] SecurityBuffer { get; set; } = new byte[0];
    }
}
