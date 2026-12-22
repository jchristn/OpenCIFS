namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Builds compliance case descriptors: the catalog entries a case covers become its <c>catalog:</c> tags, and
    /// every case carries the <c>compliance</c> tag.
    /// </summary>
    internal static class ComplianceCase
    {
        internal const string ComplianceTag = "compliance";

        internal static TestCaseDescriptor Create(SmbDialect dialect, string caseId, string displayName, string[] catalogIds, Func<CancellationToken, Task> body, string? skipReason = null)
        {
            return Create(ComplianceDialects.SuiteId(dialect), caseId, ComplianceDialects.Name(dialect) + ": " + displayName, catalogIds, body, skipReason);
        }

        internal static TestCaseDescriptor Create(string suiteId, string caseId, string displayName, string[] catalogIds, Func<CancellationToken, Task> body, string? skipReason = null)
        {
            List<string> tags = new List<string> { ComplianceTag };

            for (int index = 0; index < catalogIds.Length; index++)
            {
                tags.Add("catalog:" + catalogIds[index]);
            }

            return new TestCaseDescriptor(
                suiteId: suiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: body,
                tags: tags,
                skipReason: skipReason);
        }

        internal static string[] Ids(params string[] ids)
        {
            return ids;
        }
    }
}
