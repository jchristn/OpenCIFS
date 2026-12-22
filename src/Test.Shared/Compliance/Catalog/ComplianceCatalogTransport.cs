namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// Transport entries ([MS-SMB2] 2.1) and the multi-protocol negotiate ([MS-SMB2] 3.3.5.3), covered by Compliance-Transport.
    /// </summary>
    internal static class ComplianceCatalogTransport
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                SuiteEntry("TRANSPORT.DIRECT_TCP.FRAMING", ComplianceArea.Transport, "Direct TCP framing: zero byte and 3-byte length", "2.1", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.DIRECT_TCP.STREAM", ComplianceArea.Transport, "Frames split across writes and several frames in one write", "2.1", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.DIRECT_TCP.ZERO_BYTE", ComplianceArea.Transport, "A frame whose first byte is not zero disconnects", "2.1", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.DIRECT_TCP.MAX_LENGTH", ComplianceArea.Transport, "An oversized frame disconnects", "2.1, 3.3.5.2", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.SMB1.WILDCARD", ComplianceArea.Transport, "SMB_COM_NEGOTIATE with \"SMB 2.???\": DialectRevision 0x02FF", "3.3.5.3.1", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.SMB1.SMB2002", ComplianceArea.Transport, "SMB_COM_NEGOTIATE with only \"SMB 2.002\": DialectRevision 0x0202", "3.3.5.3.2", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.SMB1.NO_SMB2", ComplianceArea.Transport, "SMB_COM_NEGOTIATE without an SMB2 dialect disconnects", "3.3.5.3", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.SMB1.AFTER_NEGOTIATE", ComplianceArea.Transport, "SMB_COM_NEGOTIATE after negotiation disconnects", "3.3.5.3", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.SMB1.WILDCARD_STATE", ComplianceArea.Transport, "A non-NEGOTIATE request after 0x02FF disconnects", "3.3.5.2.2", ComplianceTestSuites.TransportSuiteId),
                SuiteEntry("TRANSPORT.NETBIOS", ComplianceArea.Transport, "NetBIOS over TCP session service (port 139)", "2.1", ComplianceTestSuites.TransportSuiteId, ComplianceSupport.Declined, "The server listens for direct TCP only; a NetBIOS session request on that port disconnects."),
                SuiteEntry("TRANSPORT.QUIC", ComplianceArea.Transport, "SMB over QUIC", "2.1", ComplianceTestSuites.TransportSuiteId, ComplianceSupport.NotImplemented, "No QUIC listener, so nothing reaches the server to check."),
                SuiteEntry("TRANSPORT.RDMA", ComplianceArea.Transport, "SMB2 over RDMA (SMB Direct)", "2.1, [MS-SMBD]", ComplianceTestSuites.TransportSuiteId, ComplianceSupport.NotImplemented, "No SMB Direct listener, so nothing reaches the server to check.")
            };
        }
    }
}
