namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// SMB2 NEGOTIATE response fields ([MS-SMB2] 2.2.4), read at their fixed offsets.
    /// </summary>
    internal sealed class ComplianceNegotiateResponse
    {
        internal ushort StructureSize { get; private set; }

        internal ushort SecurityMode { get; private set; }

        internal ushort DialectRevision { get; private set; }

        internal ushort NegotiateContextCount { get; private set; }

        internal Guid ServerGuid { get; private set; }

        internal uint Capabilities { get; private set; }

        internal uint MaxTransactSize { get; private set; }

        internal uint MaxReadSize { get; private set; }

        internal uint MaxWriteSize { get; private set; }

        internal ulong SystemTime { get; private set; }

        internal ulong ServerStartTime { get; private set; }

        internal ushort SecurityBufferOffset { get; private set; }

        internal ushort SecurityBufferLength { get; private set; }

        internal uint NegotiateContextOffset { get; private set; }

        internal byte[] SecurityBuffer { get; private set; } = Array.Empty<byte>();

        internal List<ComplianceNegotiateContext> Contexts { get; } = new List<ComplianceNegotiateContext>();

        /// <summary>
        /// Bytes between consecutive contexts that are not zero (the padding must be zero-filled, 2.2.4).
        /// </summary>
        internal bool ContextPaddingIsZero { get; private set; } = true;

        internal static ComplianceNegotiateResponse Parse(byte[] body)
        {
            ComplianceNegotiateResponse response = new ComplianceNegotiateResponse
            {
                StructureSize = ComplianceReader.U16(body, 0, "StructureSize"),
                SecurityMode = ComplianceReader.U16(body, 2, "SecurityMode"),
                DialectRevision = ComplianceReader.U16(body, 4, "DialectRevision"),
                NegotiateContextCount = ComplianceReader.U16(body, 6, "NegotiateContextCount"),
                ServerGuid = ComplianceReader.Guid(body, 8, "ServerGuid"),
                Capabilities = ComplianceReader.U32(body, 24, "Capabilities"),
                MaxTransactSize = ComplianceReader.U32(body, 28, "MaxTransactSize"),
                MaxReadSize = ComplianceReader.U32(body, 32, "MaxReadSize"),
                MaxWriteSize = ComplianceReader.U32(body, 36, "MaxWriteSize"),
                SystemTime = ComplianceReader.U64(body, 40, "SystemTime"),
                ServerStartTime = ComplianceReader.U64(body, 48, "ServerStartTime"),
                SecurityBufferOffset = ComplianceReader.U16(body, 56, "SecurityBufferOffset"),
                SecurityBufferLength = ComplianceReader.U16(body, 58, "SecurityBufferLength"),
                NegotiateContextOffset = ComplianceReader.U32(body, 60, "NegotiateContextOffset")
            };

            if (response.SecurityBufferLength > 0)
            {
                response.SecurityBuffer = ComplianceReader.Slice(body, response.SecurityBufferOffset - ComplianceHeader.Size, response.SecurityBufferLength, "SecurityBuffer");
            }

            if (response.DialectRevision == 0x0311 && response.NegotiateContextCount > 0)
            {
                int offset = (int)response.NegotiateContextOffset - ComplianceHeader.Size;

                for (int index = 0; index < response.NegotiateContextCount; index++)
                {
                    ushort type = ComplianceReader.U16(body, offset, "ContextType");
                    ushort length = ComplianceReader.U16(body, offset + 2, "DataLength");
                    response.Contexts.Add(new ComplianceNegotiateContext(type, ComplianceReader.Slice(body, offset + 8, length, "Context data")));
                    int next = offset + 8 + length;

                    if (index < response.NegotiateContextCount - 1)
                    {
                        int aligned = (next + ComplianceHeader.Size + 7) / 8 * 8 - ComplianceHeader.Size;

                        for (int pad = next; pad < aligned && pad < body.Length; pad++)
                        {
                            if (body[pad] != 0)
                            {
                                response.ContextPaddingIsZero = false;
                            }
                        }

                        next = aligned;
                    }

                    offset = next;
                }
            }

            return response;
        }

        internal ComplianceNegotiateContext? FindContext(ushort type)
        {
            for (int index = 0; index < Contexts.Count; index++)
            {
                if (Contexts[index].ContextType == type)
                {
                    return Contexts[index];
                }
            }

            return null;
        }
    }
}
