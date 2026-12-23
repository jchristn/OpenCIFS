namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The compliance inventory: every command, status, feature, FSCTL, information class, structure encoding,
    /// transport and authentication requirement the compliance suites track, per dialect. The entries live in the
    /// <c>ComplianceCatalog*</c> part classes; this class joins them and offers the dialect sets they use.
    /// </summary>
    internal static class ComplianceCatalog
    {
        internal static readonly SmbDialect[] AllDialects = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };
        internal static readonly SmbDialect[] Smb21AndLater = new SmbDialect[] { SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };
        internal static readonly SmbDialect[] Smb2x = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21 };
        internal static readonly SmbDialect[] Smb3x = new SmbDialect[] { SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };
        internal static readonly SmbDialect[] Smb30And302 = new SmbDialect[] { SmbDialect.Smb30, SmbDialect.Smb302 };
        internal static readonly SmbDialect[] Smb2002Only = new SmbDialect[] { SmbDialect.Smb2002 };
        internal static readonly SmbDialect[] Smb311Only = new SmbDialect[] { SmbDialect.Smb311 };
        internal static readonly SmbDialect[] BelowSmb311 = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302 };
        internal static readonly SmbDialect[] NoDialects = new SmbDialect[0];

        /// <summary>
        /// Every entry, in a stable order.
        /// </summary>
        internal static IReadOnlyList<ComplianceCatalogEntry> Entries
        {
            get
            {
                List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();
                entries.AddRange(ComplianceCatalogServer.Entries());
                entries.AddRange(ComplianceCatalogTransport.Entries());
                entries.AddRange(ComplianceCatalogNtlm.Entries());
                entries.AddRange(ComplianceCatalogKerberos.Entries());
                entries.AddRange(ComplianceCatalogEncoding.Entries());
                entries.AddRange(ComplianceCatalogClient.Entries());
                entries.AddRange(ComplianceCatalogDocker.Entries());
                return entries;
            }
        }

        internal static ComplianceCatalogEntry Entry(string id, ComplianceArea area, string title, string section, SmbDialect[] dialects, ComplianceSupport support = ComplianceSupport.Implemented, string? note = null)
        {
            return new ComplianceCatalogEntry(id, area, title, section, dialects, support, note);
        }

        internal static ComplianceCatalogEntry SuiteEntry(string id, ComplianceArea area, string title, string section, string suiteId, ComplianceSupport support = ComplianceSupport.Implemented, string? note = null)
        {
            return new ComplianceCatalogEntry(id, area, title, section, NoDialects, support, note, suiteId);
        }
    }
}
