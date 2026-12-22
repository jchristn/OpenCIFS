namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// The compliance inventory.
    /// </summary>
    internal static class ComplianceCatalog
    {
        internal static IReadOnlyList<ComplianceCatalogEntry> Entries => new List<ComplianceCatalogEntry>();
    }
}
