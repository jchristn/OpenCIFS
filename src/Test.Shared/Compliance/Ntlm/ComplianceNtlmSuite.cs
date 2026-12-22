namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// Ntlm compliance cases: [MS-NLMP] and SPNEGO encodings and the server's NTLM behavior on the wire.
    /// </summary>
    internal static class ComplianceNtlmSuite
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            IReadOnlyList<ComplianceNtlmItem> items = ComplianceNtlmRegistry.Items;

            for (int index = 0; index < items.Count; index++)
            {
                ComplianceNtlmItem item = items[index];
                cases.Add(ComplianceCase.Create(
                    ComplianceTestSuites.NtlmSuiteId,
                    "Ntlm-" + item.CaseId,
                    item.Title + " (" + item.Section + ")",
                    new string[] { item.Id },
                    item.Body,
                    item.SkipReason));
            }

            return cases;
        }
    }
}
