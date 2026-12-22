namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// One transport frame received from the peer, split into its SMB2 messages.
    /// </summary>
    internal sealed class ComplianceFrame
    {
        internal ComplianceFrame(byte[] payload, IReadOnlyList<ComplianceMessage> messages, bool wasEncrypted)
        {
            Payload = payload;
            Messages = messages;
            WasEncrypted = wasEncrypted;
        }

        internal byte[] Payload { get; }

        internal IReadOnlyList<ComplianceMessage> Messages { get; }

        internal bool WasEncrypted { get; }
    }
}
