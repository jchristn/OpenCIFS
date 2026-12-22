namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// One requirement in the compliance inventory: what it is, where the spec states it, which dialects it applies
    /// to, and whether the implementation supports it. Cases claim an entry with the tag <see cref="Tag" />.
    /// </summary>
    internal sealed class ComplianceCatalogEntry
    {
        internal ComplianceCatalogEntry(string id, ComplianceArea area, string title, string section, IReadOnlyList<SmbDialect> dialects, ComplianceSupport support, string? note = null, string? suiteId = null)
        {
            Id = id ?? throw new ArgumentNullException(nameof(id));
            Area = area;
            Title = title;
            Section = section;
            Dialects = dialects;
            Support = support;
            Note = note;
            FixedSuiteId = suiteId;
        }

        /// <summary>
        /// Stable identifier, for example <c>CMD.CREATE</c> or <c>STATUS.READ.END_OF_FILE</c>.
        /// </summary>
        internal string Id { get; }

        internal ComplianceArea Area { get; }

        internal string Title { get; }

        /// <summary>
        /// Spec reference, for example <c>[MS-SMB2] 3.3.5.9</c>.
        /// </summary>
        internal string Section { get; }

        /// <summary>
        /// Dialects the entry applies to; empty for entries that belong to <see cref="FixedSuiteId" />.
        /// </summary>
        internal IReadOnlyList<SmbDialect> Dialects { get; }

        internal ComplianceSupport Support { get; }

        internal string? Note { get; }

        /// <summary>
        /// The suite that must cover the entry when it is not per dialect (Compliance-NTLM, Compliance-Transport).
        /// </summary>
        internal string? FixedSuiteId { get; }

        internal string Tag => "catalog:" + Id;

        internal IReadOnlyList<string> SuiteIds
        {
            get
            {
                List<string> suites = new List<string>();

                if (FixedSuiteId != null)
                {
                    suites.Add(FixedSuiteId);
                    return suites;
                }

                for (int index = 0; index < Dialects.Count; index++)
                {
                    suites.Add(ComplianceDialects.SuiteId(Dialects[index]));
                }

                return suites;
            }
        }
    }
}
