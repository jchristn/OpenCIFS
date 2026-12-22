namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// Result of a two-leg SESSION_SETUP: both responses, the session when it succeeded, and whether the final
    /// response's signature verified with the derived signing key.
    /// </summary>
    internal sealed class ComplianceSessionSetupOutcome
    {
        internal ComplianceMessage First { get; set; } = null!;

        internal ComplianceMessage Final { get; set; } = null!;

        internal ComplianceSession? Session { get; set; }

        internal bool? FinalSignatureValid { get; set; }
    }
}
