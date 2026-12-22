namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// One SMB2 message of a captured frame, decrypted when the frame was encrypted, with the frame position the
    /// compounding rules ([MS-SMB2] 3.2.4.1.4) are checked against and the outcome of the signature check.
    /// </summary>
    internal sealed class ComplianceClientWireMessage
    {
        internal ComplianceClientWireMessage(
            ComplianceClientCapturedFrame frame,
            int indexInFrame,
            int countInFrame,
            int offsetInFrame,
            ComplianceHeader header,
            byte[] body,
            byte[] raw,
            ComplianceClientTransformInfo? transform,
            bool? signatureValid)
        {
            Frame = frame;
            IndexInFrame = indexInFrame;
            CountInFrame = countInFrame;
            OffsetInFrame = offsetInFrame;
            Header = header;
            Body = body;
            Raw = raw;
            Transform = transform;
            SignatureValid = signatureValid;
        }

        internal ComplianceClientCapturedFrame Frame { get; }

        internal ComplianceClientDirection Direction => Frame.Direction;

        internal bool IsRequest => Frame.Direction == ComplianceClientDirection.ClientToServer;

        internal int IndexInFrame { get; }

        /// <summary>
        /// Number of messages in the frame (more than one for a compound chain).
        /// </summary>
        internal int CountInFrame { get; set; }

        /// <summary>
        /// Offset of the message's header in the (decrypted) frame.
        /// </summary>
        internal int OffsetInFrame { get; }

        internal ComplianceHeader Header { get; }

        internal Smb2Command Command => (Smb2Command)Header.Command;

        internal NtStatus Status => (NtStatus)Header.Status;

        internal byte[] Body { get; }

        internal byte[] Raw { get; }

        /// <summary>
        /// The transform header when the frame was encrypted; <c>null</c> for plaintext frames.
        /// </summary>
        internal ComplianceClientTransformInfo? Transform { get; }

        internal bool WasEncrypted => Transform != null;

        /// <summary>
        /// Whether the signature verified with the session's signing key; <c>null</c> when the message is not signed or
        /// no key is known for its session.
        /// </summary>
        internal bool? SignatureValid { get; }

        public override string ToString()
        {
            return (IsRequest ? "C->S " : "S->C ") + Command + " mid=" + Header.MessageId + " status=0x" + Header.Status.ToString("X8") + " flags=0x" + Header.Flags.ToString("X8") +
                " charge=" + Header.CreditCharge + " credits=" + Header.Credits + " sid=0x" + Header.SessionId.ToString("X") + " tid=" + Header.TreeId + (WasEncrypted ? " encrypted" : string.Empty);
        }
    }
}
