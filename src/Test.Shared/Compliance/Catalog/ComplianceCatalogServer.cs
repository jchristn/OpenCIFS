namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Server entries of the compliance inventory: SMB2 commands, the statuses the specification names for them,
    /// dialect features, FSCTLs and information classes. The per-area lists are in the <c>ComplianceCatalogServer*</c>
    /// part classes.
    /// </summary>
    internal static class ComplianceCatalogServer
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();
            entries.AddRange(ComplianceCatalogServerSession.Entries());
            entries.AddRange(ComplianceCatalogServerFiles.Entries());
            entries.AddRange(ComplianceCatalogServerMessages.Entries());
            entries.AddRange(ComplianceCatalogServerCaching.Entries());
            entries.AddRange(ComplianceCatalogServerDirectoryLeasing.Entries());
            entries.AddRange(ComplianceCatalogServerSecurity.Entries());
            entries.AddRange(ComplianceCatalogServerIoctl.Entries());
            entries.AddRange(ComplianceCatalogServerInfo.Entries());
            entries.AddRange(ComplianceCatalogServerDescriptorsAndCopy.Entries());
            return entries;
        }
    }
}
