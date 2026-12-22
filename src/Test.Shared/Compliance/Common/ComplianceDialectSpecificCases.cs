namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Cases that exist for one dialect only: the SMB 3.1.1 negotiate contexts the server declines ([MS-SMB2] 3.3.5.4).
    /// </summary>
    internal static class ComplianceDialectSpecificCases
    {
        private const ushort CompressionContextType = 0x0003;
        private const ushort NetnameContextType = 0x0005;
        private const ushort RdmaTransformContextType = 0x0007;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect == SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "Negotiate.DeclinedContexts", "SMB2_COMPRESSION_CAPABILITIES, SMB2_RDMA_TRANSFORM_CAPABILITIES and SMB2_NETNAME_NEGOTIATE_CONTEXT_ID are accepted and not answered, so Connection.CompressionIds and Connection.RDMATransformIds stay empty ([MS-SMB2] 2.2.3.1.3, 2.2.3.1.4, 2.2.3.1.6, 3.3.5.4)",
                    ComplianceCase.Ids("FEAT.COMPRESSION", "FEAT.RDMA_TRANSFORM", "FEAT.NEGOTIATE.NETNAME"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        List<ComplianceNegotiateContext> contexts = ComplianceSteps.DefaultContexts();
                        // SMB2_COMPRESSION_CAPABILITIES: CompressionAlgorithmCount 2, Padding, Flags NONE, LZ77 and LZNT1.
                        contexts.Add(new ComplianceNegotiateContext(CompressionContextType, new ComplianceWriter().U16(2).U16(0).U32(0).U16(0x0002).U16(0x0001).ToArray()));
                        // SMB2_NETNAME_NEGOTIATE_CONTEXT_ID: the server name the client connects to.
                        contexts.Add(new ComplianceNegotiateContext(NetnameContextType, Encoding.Unicode.GetBytes("127.0.0.1")));
                        // SMB2_RDMA_TRANSFORM_CAPABILITIES: TransformCount 1, Reserved1, Reserved2, SMB2_RDMA_TRANSFORM_ENCRYPTION.
                        contexts.Add(new ComplianceNegotiateContext(RdmaTransformContextType, new ComplianceWriter().U16(1).U16(0).U32(0).U16(0x0001).ToArray()));
                        ComplianceMessage response = await ComplianceSteps.NegotiateAsync(
                            connection,
                            new ushort[] { 0x0311 },
                            ComplianceSteps.SigningEnabled,
                            ComplianceSteps.DefaultCapabilities(dialect),
                            Guid.NewGuid(),
                            contexts,
                            token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "NEGOTIATE with compression, netname and RDMA transform contexts");
                        ComplianceNegotiateResponse negotiate = ComplianceNegotiateResponse.Parse(response.Body);
                        TestAssertions.Equal((ushort)0x0311, negotiate.DialectRevision, "SMB 3.1.1 is selected.");
                        TestAssertions.True(negotiate.FindContext(CompressionContextType) == null, "No SMB2_COMPRESSION_CAPABILITIES in the response: compression is declined.");
                        TestAssertions.True(negotiate.FindContext(RdmaTransformContextType) == null, "No SMB2_RDMA_TRANSFORM_CAPABILITIES in the response: there is no RDMA transport.");
                        TestAssertions.True(negotiate.FindContext(NetnameContextType) == null, "The server does not answer SMB2_NETNAME_NEGOTIATE_CONTEXT_ID ([MS-SMB2] 3.3.5.4).");
                        ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP after the declined contexts");
                    }));
            }

            return cases;
        }
    }
}
