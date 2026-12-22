namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Encoding compliance cases: for each structure the library encodes or decodes, the codec output equals bytes
    /// built by hand from the [MS-SMB2] 2.2 / [MS-FSCC] layout, decoding those bytes yields every field, and the
    /// structure round-trips. One case per structure in every dialect suite the structure applies to.
    /// </summary>
    internal static class ComplianceEncodingCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            IReadOnlyList<ComplianceEncodingItem> items = ComplianceEncodingRegistry.Items;

            for (int index = 0; index < items.Count; index++)
            {
                ComplianceEncodingItem item = items[index];

                if (!item.AppliesTo(dialect))
                {
                    continue;
                }

                cases.Add(ComplianceCase.Create(
                    dialect,
                    "Encoding-" + item.CaseId,
                    item.Title + " (" + item.Section + ")",
                    ComplianceCase.Ids(item.Id),
                    token =>
                    {
                        token.ThrowIfCancellationRequested();
                        item.Check(dialect);
                        return Task.CompletedTask;
                    }));
            }

            return cases;
        }
    }
}
