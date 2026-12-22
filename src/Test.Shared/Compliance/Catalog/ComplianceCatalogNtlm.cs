namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Ntlm entries of the compliance inventory.
    /// </summary>
    internal static class ComplianceCatalogNtlm
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();
            IReadOnlyList<ComplianceNtlmItem> items = ComplianceNtlmRegistry.Items;

            for (int index = 0; index < items.Count; index++)
            {
                entries.Add(ComplianceCatalog.SuiteEntry(items[index].Id, ComplianceArea.Authentication, items[index].Title, items[index].Section, ComplianceTestSuites.NtlmSuiteId));
            }

            return entries;
        }
    }
}
