namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Assertions shared by the compliance cases. Each names the [MS-SMB2] section it checks in its failure message.
    /// </summary>
    internal static class ComplianceAssert
    {
        /// <summary>
        /// The response header fields every response carries ([MS-SMB2] 2.2.1, 3.3.4.1): ProtocolId, StructureSize 64,
        /// SMB2_FLAGS_SERVER_TO_REDIR, the request's Command and MessageId.
        /// </summary>
        internal static void ResponseHeader(ComplianceMessage response, Smb2Command command, ulong messageId)
        {
            TestAssertions.Equal(ComplianceHeader.ProtocolIdSmb2, response.Header.ProtocolId, "ProtocolId is 0x424D53FE ([MS-SMB2] 2.2.1).");
            TestAssertions.Equal((ushort)64, response.Header.StructureSize, "The header StructureSize is 64 ([MS-SMB2] 2.2.1).");
            TestAssertions.True(response.Header.IsResponse, "SMB2_FLAGS_SERVER_TO_REDIR is set in a response ([MS-SMB2] 2.2.1.2).");
            TestAssertions.Equal((ushort)command, response.Header.Command, "The response echoes the request Command ([MS-SMB2] 2.2.1).");
            TestAssertions.Equal(messageId, response.Header.MessageId, "The response echoes the request MessageId ([MS-SMB2] 3.3.4.1).");
        }

        internal static void Status(NtStatus expected, ComplianceMessage response, string because)
        {
            TestAssertions.Equal(expected, response.Status, because + " (received 0x" + ((uint)response.Status).ToString("X8") + ").");
        }

        /// <summary>
        /// An error response ([MS-SMB2] 2.2.2, 3.3.4.4): the status, StructureSize 9, Reserved zero, and an
        /// ErrorContextCount of zero below SMB 3.1.1 (where the byte is reserved).
        /// </summary>
        internal static void Error(NtStatus expected, ComplianceMessage response, SmbDialect dialect, string because)
        {
            Status(expected, response, because);
            TestAssertions.Equal((ushort)9, response.BodyStructureSize, "An error response has StructureSize 9 ([MS-SMB2] 2.2.2).");
            TestAssertions.True(response.Body.Length >= 8, "The error response body holds at least its 8-byte fixed part ([MS-SMB2] 2.2.2).");

            if (dialect != SmbDialect.Smb311)
            {
                TestAssertions.Equal((byte)0, response.Body[2], "ErrorContextCount is reserved and zero below SMB 3.1.1 ([MS-SMB2] 2.2.2).");
            }

            TestAssertions.Equal((byte)0, response.Body[3], "The error response Reserved byte is zero ([MS-SMB2] 2.2.2).");
        }

        internal static void StructureSize(ushort expected, ComplianceMessage response, string structure)
        {
            TestAssertions.Equal(expected, response.BodyStructureSize, structure + " StructureSize is " + expected + ".");
        }
    }
}
