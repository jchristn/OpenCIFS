namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// One SMB2_CREATE_CONTEXT ([MS-SMB2] 2.2.13.2): the ASCII name and the raw Data bytes.
    /// </summary>
    internal sealed class ComplianceCreateContext
    {
        internal ComplianceCreateContext(string name, byte[] data)
        {
            Name = name;
            Data = data;
        }

        internal string Name { get; }

        internal byte[] Data { get; }
    }
}
