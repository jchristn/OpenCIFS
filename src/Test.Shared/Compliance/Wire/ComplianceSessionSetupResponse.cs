namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;

    /// <summary>
    /// SMB2 SESSION_SETUP response fields ([MS-SMB2] 2.2.6).
    /// </summary>
    internal sealed class ComplianceSessionSetupResponse
    {
        internal ushort StructureSize { get; private set; }

        internal ushort SessionFlags { get; private set; }

        internal ushort SecurityBufferOffset { get; private set; }

        internal ushort SecurityBufferLength { get; private set; }

        internal byte[] SecurityBuffer { get; private set; } = Array.Empty<byte>();

        internal static ComplianceSessionSetupResponse Parse(byte[] body)
        {
            ComplianceSessionSetupResponse response = new ComplianceSessionSetupResponse
            {
                StructureSize = ComplianceReader.U16(body, 0, "StructureSize"),
                SessionFlags = ComplianceReader.U16(body, 2, "SessionFlags"),
                SecurityBufferOffset = ComplianceReader.U16(body, 4, "SecurityBufferOffset"),
                SecurityBufferLength = ComplianceReader.U16(body, 6, "SecurityBufferLength")
            };

            if (response.SecurityBufferLength > 0)
            {
                response.SecurityBuffer = ComplianceReader.Slice(body, response.SecurityBufferOffset - ComplianceHeader.Size, response.SecurityBufferLength, "SecurityBuffer");
            }

            return response;
        }
    }
}
