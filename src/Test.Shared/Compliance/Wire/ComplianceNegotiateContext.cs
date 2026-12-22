namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// One SMB2 NEGOTIATE context ([MS-SMB2] 2.2.3.1): its type and the raw Data bytes.
    /// </summary>
    internal sealed class ComplianceNegotiateContext
    {
        internal ComplianceNegotiateContext(ushort contextType, byte[] data)
        {
            ContextType = contextType;
            Data = data;
        }

        internal ushort ContextType { get; }

        internal byte[] Data { get; }
    }
}
