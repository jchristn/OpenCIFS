namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// One direct TCP frame ([MS-SMB2] 2.1) the recording proxy or the scripted server saw, without its 4-byte
    /// transport header, in the order it crossed the wire.
    /// </summary>
    internal sealed class ComplianceClientCapturedFrame
    {
        internal ComplianceClientCapturedFrame(int connectionIndex, long sequence, ComplianceClientDirection direction, byte[] payload)
        {
            ConnectionIndex = connectionIndex;
            Sequence = sequence;
            Direction = direction;
            Payload = payload;
        }

        /// <summary>
        /// Zero-based index of the TCP connection, in accept order.
        /// </summary>
        internal int ConnectionIndex { get; }

        /// <summary>
        /// Capture order across every connection and both directions.
        /// </summary>
        internal long Sequence { get; }

        internal ComplianceClientDirection Direction { get; }

        internal byte[] Payload { get; }
    }
}
