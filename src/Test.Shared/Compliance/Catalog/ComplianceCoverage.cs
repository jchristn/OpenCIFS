namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// Which compliance cases claim which catalog entries, computed from the case tags.
    /// </summary>
    internal sealed class ComplianceCoverage
    {
        private ComplianceCoverage()
        {
        }

        /// <summary>
        /// Case identities (<c>Suite.Case</c>) per <c>entryId|suiteId</c>.
        /// </summary>
        internal Dictionary<string, List<string>> CasesByEntryAndSuite { get; } = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        internal List<string> Missing { get; } = new List<string>();

        internal List<string> UnknownTags { get; } = new List<string>();

        internal IReadOnlyList<ComplianceCatalogEntry> Entries { get; private set; } = Array.Empty<ComplianceCatalogEntry>();

        internal IReadOnlyList<TestSuiteDescriptor> Suites { get; private set; } = Array.Empty<TestSuiteDescriptor>();

        internal static string Key(string entryId, string suiteId)
        {
            return entryId + "|" + suiteId;
        }

        internal bool IsCovered(ComplianceCatalogEntry entry, string suiteId)
        {
            return CasesByEntryAndSuite.ContainsKey(Key(entry.Id, suiteId));
        }

        internal static ComplianceCoverage Compute()
        {
            ComplianceCoverage coverage = new ComplianceCoverage
            {
                Entries = ComplianceCatalog.Entries,
                Suites = ComplianceTestSuites.CreateProtocolSuites()
            };
            Dictionary<string, ComplianceCatalogEntry> byId = new Dictionary<string, ComplianceCatalogEntry>(StringComparer.Ordinal);

            foreach (ComplianceCatalogEntry entry in coverage.Entries)
            {
                byId[entry.Id] = entry;
            }

            foreach (TestSuiteDescriptor suite in coverage.Suites)
            {
                foreach (TestCaseDescriptor testCase in suite.Cases)
                {
                    foreach (string tag in testCase.Tags)
                    {
                        if (!tag.StartsWith("catalog:", StringComparison.Ordinal))
                        {
                            continue;
                        }

                        string id = tag.Substring("catalog:".Length);

                        if (!byId.TryGetValue(id, out ComplianceCatalogEntry? entry) || !Contains(entry.SuiteIds, suite.SuiteId))
                        {
                            coverage.UnknownTags.Add(testCase.TestId + " -> " + id);
                            continue;
                        }

                        string key = Key(id, suite.SuiteId);

                        if (!coverage.CasesByEntryAndSuite.TryGetValue(key, out List<string>? list))
                        {
                            list = new List<string>();
                            coverage.CasesByEntryAndSuite[key] = list;
                        }

                        list.Add(testCase.TestId);
                    }
                }
            }

            foreach (ComplianceCatalogEntry entry in coverage.Entries)
            {
                if (entry.Support == ComplianceSupport.NotImplemented)
                {
                    continue;
                }

                foreach (string suiteId in entry.SuiteIds)
                {
                    if (!coverage.IsCovered(entry, suiteId))
                    {
                        coverage.Missing.Add(entry.Id + " in " + suiteId);
                    }
                }
            }

            return coverage;
        }

        private static bool Contains(IReadOnlyList<string> values, string value)
        {
            for (int index = 0; index < values.Count; index++)
            {
                if (string.Equals(values[index], value, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }
    }
}
