namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// Encoding entries of the compliance inventory, one per structure the library encodes or decodes, generated from
    /// <see cref="ComplianceEncodingRegistry" /> (identifiers <c>ENC.&lt;STRUCTURE&gt;</c>).
    /// </summary>
    internal static class ComplianceCatalogEncoding
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();
            IReadOnlyList<ComplianceEncodingItem> items = ComplianceEncodingRegistry.Items;

            for (int index = 0; index < items.Count; index++)
            {
                ComplianceEncodingItem item = items[index];
                entries.Add(ComplianceCatalog.Entry(item.Id, ComplianceArea.Encoding, item.Title, item.Section, item.Dialects));
            }

            return entries;
        }
    }
}
