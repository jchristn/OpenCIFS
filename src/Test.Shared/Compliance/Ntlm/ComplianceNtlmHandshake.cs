namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Security;

    /// <summary>
    /// The state after the first SESSION_SETUP leg of a hand-built NTLM exchange.
    /// </summary>
    internal sealed class ComplianceNtlmHandshake
    {
        internal ComplianceConnection Connection { get; set; } = null!;

        internal PreauthIntegrityHashAccumulator? Preauth { get; set; }

        internal bool Raw { get; set; }

        internal byte[][] MechTypes { get; set; } = new byte[0][];

        internal byte[] NegotiateMessage { get; set; } = new byte[0];

        internal ComplianceMessage First { get; set; } = null!;

        internal ulong SessionId { get; set; }

        /// <summary>The first reply's SPNEGO token (null for raw NTLMSSP or when the reply carries none).</summary>
        internal SpnegoNegTokenResp? SpnegoReply { get; set; }

        internal byte[] ChallengeMessage { get; set; } = new byte[0];

        internal ComplianceNtlmChallenge? Challenge { get; set; }
    }
}
