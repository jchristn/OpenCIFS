namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// One Compliance-NTLM check: the catalog entry it covers and the case body. The catalog and the suite are both
    /// generated from <see cref="ComplianceNtlmRegistry.Items" />.
    /// </summary>
    internal sealed class ComplianceNtlmItem
    {
        internal ComplianceNtlmItem(string id, string caseId, string title, string section, Func<CancellationToken, Task> body, string? skipReason = null)
        {
            Id = id;
            CaseId = caseId;
            Title = title;
            Section = section;
            Body = body;
            SkipReason = skipReason;
        }

        internal string Id { get; }

        internal string CaseId { get; }

        internal string Title { get; }

        internal string Section { get; }

        internal Func<CancellationToken, Task> Body { get; }

        internal string? SkipReason { get; }

        internal static ComplianceNtlmItem Sync(string id, string caseId, string title, string section, Action check)
        {
            return new ComplianceNtlmItem(id, caseId, title, section, token =>
            {
                token.ThrowIfCancellationRequested();
                check();
                return Task.CompletedTask;
            });
        }
    }
}
