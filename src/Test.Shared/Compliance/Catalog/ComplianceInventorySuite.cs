namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// The inventory guard: every catalog entry the implementation supports (or declines with a specified status)
    /// has at least one case in each suite it applies to, every <c>catalog:</c> tag names a real entry in a suite
    /// it applies to, and docs/compliance-matrix.md matches the catalog. Set
    /// <c>OPENCIFS_WRITE_COMPLIANCE_MATRIX=1</c> to rewrite the document from the catalog.
    /// </summary>
    internal static class ComplianceInventorySuite
    {
        internal const string MatrixPath = "docs/compliance-matrix.md";
        internal const string WriteMatrixVariable = "OPENCIFS_WRITE_COMPLIANCE_MATRIX";

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: ComplianceTestSuites.InventorySuiteId,
                    caseId: "EntryIdsAreUnique",
                    displayName: "Catalog entry identifiers are unique and every entry names a suite",
                    executeAsync: token =>
                    {
                        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                        List<string> problems = new List<string>();

                        foreach (ComplianceCatalogEntry entry in ComplianceCatalog.Entries)
                        {
                            if (!seen.Add(entry.Id))
                            {
                                problems.Add("duplicate " + entry.Id);
                            }

                            if (entry.SuiteIds.Count == 0)
                            {
                                problems.Add(entry.Id + " applies to no suite");
                            }
                        }

                        TestAssertions.True(problems.Count == 0, "Catalog problems: " + string.Join("; ", problems));
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: ComplianceTestSuites.InventorySuiteId,
                    caseId: "EveryImplementedEntryHasACase",
                    displayName: "Every implemented or declined catalog entry has a compliance case in each suite it applies to",
                    executeAsync: token =>
                    {
                        ComplianceCoverage coverage = ComplianceCoverage.Compute();
                        TestAssertions.True(coverage.Missing.Count == 0, coverage.Missing.Count + " catalog entries lack a case: " + string.Join(", ", coverage.Missing));
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: ComplianceTestSuites.InventorySuiteId,
                    caseId: "EveryCatalogTagNamesAnEntry",
                    displayName: "Every catalog tag on a compliance case names an entry that applies to the case's suite",
                    executeAsync: token =>
                    {
                        ComplianceCoverage coverage = ComplianceCoverage.Compute();
                        TestAssertions.True(coverage.UnknownTags.Count == 0, "Tags without a matching entry or suite: " + string.Join(", ", coverage.UnknownTags));
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: ComplianceTestSuites.InventorySuiteId,
                    caseId: "ComplianceMatrixDocumentIsCurrent",
                    displayName: "docs/compliance-matrix.md is the rendering of the catalog and its coverage",
                    executeAsync: token =>
                    {
                        string expected = ComplianceMatrixRenderer.Render(ComplianceCoverage.Compute());
                        string path = RepositoryPaths.FromRoot(MatrixPath);

                        if (Environment.GetEnvironmentVariable(WriteMatrixVariable) == "1")
                        {
                            File.WriteAllText(path, expected, new UTF8Encoding(false));
                        }

                        string actual = File.Exists(path) ? File.ReadAllText(path).Replace("\r\n", "\n") : string.Empty;
                        TestAssertions.True(actual == expected, MatrixPath + " is out of date; rerun the Compliance-Inventory suite with " + WriteMatrixVariable + "=1.");
                        return Task.CompletedTask;
                    })
            };
            return cases;
        }
    }
}
