namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// One SMB2 message of a received frame: the header, the body (up to NextCommand or the end of the frame), and the
    /// exact bytes the signature covers.
    /// </summary>
    internal sealed class ComplianceMessage
    {
        internal ComplianceMessage(ComplianceHeader header, byte[] body, byte[] raw, bool wasEncrypted, bool? signatureValid)
        {
            Header = header;
            Body = body;
            Raw = raw;
            WasEncrypted = wasEncrypted;
            SignatureValid = signatureValid;
        }

        internal ComplianceHeader Header { get; }

        internal byte[] Body { get; }

        internal byte[] Raw { get; }

        internal bool WasEncrypted { get; }

        /// <summary>
        /// Whether the signature verified with the session's signing key; <c>null</c> when the message is not signed
        /// or the harness has no key for its session.
        /// </summary>
        internal bool? SignatureValid { get; }

        internal NtStatus Status => (NtStatus)Header.Status;

        internal ushort BodyStructureSize => Body.Length >= 2 ? ComplianceReader.U16(Body, 0, "StructureSize") : (ushort)0;
    }
}
