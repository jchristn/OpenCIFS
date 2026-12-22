namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// One structure-encoding requirement: its catalog entry (identifier, title, section, dialects) and the check that
    /// compares the library codec with bytes built by hand from the spec layout. The catalog entry and the per-dialect
    /// cases are both generated from these items, so they cannot drift apart.
    /// </summary>
    internal sealed class ComplianceEncodingItem
    {
        internal ComplianceEncodingItem(string id, string caseId, string title, string section, SmbDialect[] dialects, Action<SmbDialect> check)
        {
            Id = id;
            CaseId = caseId;
            Title = title;
            Section = section;
            Dialects = dialects;
            Check = check;
        }

        internal string Id { get; }

        internal string CaseId { get; }

        internal string Title { get; }

        internal string Section { get; }

        internal SmbDialect[] Dialects { get; }

        internal Action<SmbDialect> Check { get; }

        internal bool AppliesTo(SmbDialect dialect)
        {
            return Array.IndexOf(Dialects, dialect) >= 0;
        }
    }
}
