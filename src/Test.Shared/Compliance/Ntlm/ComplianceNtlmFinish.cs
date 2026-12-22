namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// How the second SESSION_SETUP leg departs from a correct client.
    /// </summary>
    internal sealed class ComplianceNtlmFinish
    {
        internal bool CorruptMic { get; set; }

        internal ulong? SessionId { get; set; }

        internal bool SendMechListMic { get; set; }

        internal bool CorruptMechListMic { get; set; }
    }
}
