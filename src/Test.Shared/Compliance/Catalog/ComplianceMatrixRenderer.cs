namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Renders docs/compliance-matrix.md from the catalog and the computed coverage, so the document cannot drift from
    /// the tests.
    /// </summary>
    internal static class ComplianceMatrixRenderer
    {
        internal static string Render(ComplianceCoverage coverage)
        {
            StringBuilder builder = new StringBuilder();
            builder.Append("# Protocol compliance matrix\n\n");
            builder.Append("Generated from the compliance catalog in `src/Test.Shared/Compliance/Catalog` by the `Compliance-Inventory` suite ");
            builder.Append("(`OPENCIFS_WRITE_COMPLIANCE_MATRIX=1` rewrites it). Do not edit by hand.\n\n");
            builder.Append("Each entry is one requirement: an SMB2 command, a status a command returns for a condition the spec names, a feature, ");
            builder.Append("an FSCTL, an information class, a structure encoding, the transport, NTLM, Kerberos, or client behavior. ");
            builder.Append("**Implemented** entries and **Declined** entries (optional features answered with the exact status the spec names) ");
            builder.Append("must have a case in every suite they apply to; the `Compliance-Inventory.EveryImplementedEntryHasACase` case fails otherwise. ");
            builder.Append("**Not implemented** entries have no observable behavior to test and are listed for completeness.\n\n");
            builder.Append("## Coverage per suite\n\n");
            builder.Append("| Suite | Entries | Implemented | Declined | Not implemented | Covered |\n");
            builder.Append("|---|---:|---:|---:|---:|---:|\n");
            List<string> suiteIds = new List<string>();

            foreach (SmbDialect dialect in ComplianceDialects.All)
            {
                suiteIds.Add(ComplianceDialects.SuiteId(dialect));
            }

            suiteIds.Add(ComplianceTestSuites.NtlmSuiteId);
            suiteIds.Add(ComplianceTestSuites.KerberosSuiteId);
            suiteIds.Add(ComplianceTestSuites.TransportSuiteId);

            foreach (string suiteId in suiteIds)
            {
                int total = 0;
                int implemented = 0;
                int declined = 0;
                int notImplemented = 0;
                int covered = 0;

                foreach (ComplianceCatalogEntry entry in coverage.Entries)
                {
                    if (!Contains(entry.SuiteIds, suiteId))
                    {
                        continue;
                    }

                    total++;

                    switch (entry.Support)
                    {
                        case ComplianceSupport.Implemented:
                            implemented++;
                            break;
                        case ComplianceSupport.Declined:
                            declined++;
                            break;
                        default:
                            notImplemented++;
                            break;
                    }

                    if (coverage.IsCovered(entry, suiteId))
                    {
                        covered++;
                    }
                }

                builder.Append("| ").Append(suiteId).Append(" | ").Append(total).Append(" | ").Append(implemented).Append(" | ").Append(declined).Append(" | ").Append(notImplemented).Append(" | ").Append(covered).Append(" |\n");
            }

            foreach (ComplianceArea area in Enum.GetValues<ComplianceArea>())
            {
                List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();

                foreach (ComplianceCatalogEntry entry in coverage.Entries)
                {
                    if (entry.Area == area)
                    {
                        entries.Add(entry);
                    }
                }

                if (entries.Count == 0)
                {
                    continue;
                }

                builder.Append("\n## ").Append(AreaTitle(area)).Append("\n\n");
                builder.Append("| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |\n");
                builder.Append("|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|\n");

                foreach (ComplianceCatalogEntry entry in entries)
                {
                    builder.Append("| `").Append(entry.Id).Append("` | ").Append(Escape(entry.Title)).Append(" | ").Append(Escape(entry.Section)).Append(" |");

                    foreach (SmbDialect dialect in ComplianceDialects.All)
                    {
                        string suiteId = ComplianceDialects.SuiteId(dialect);
                        builder.Append(' ').Append(Cell(coverage, entry, suiteId)).Append(" |");
                    }

                    builder.Append(' ');

                    if (entry.FixedSuiteId != null)
                    {
                        builder.Append(entry.FixedSuiteId).Append(' ').Append(Cell(coverage, entry, entry.FixedSuiteId));
                    }

                    builder.Append(" | ").Append(SupportText(entry)).Append(" |\n");
                }
            }

            builder.Append("\nLegend: `x` covered by at least one case, `-` not applicable to that dialect, `MISSING` applicable and implemented but without a case, ");
            builder.Append("`n/i` applicable but not implemented.\n");
            return builder.ToString();
        }

        private static string Cell(ComplianceCoverage coverage, ComplianceCatalogEntry entry, string suiteId)
        {
            if (!Contains(entry.SuiteIds, suiteId))
            {
                return "-";
            }

            if (coverage.IsCovered(entry, suiteId))
            {
                return "x";
            }

            return entry.Support == ComplianceSupport.NotImplemented ? "n/i" : "MISSING";
        }

        private static string SupportText(ComplianceCatalogEntry entry)
        {
            string text = entry.Support == ComplianceSupport.Implemented ? "Implemented" : entry.Support == ComplianceSupport.Declined ? "Declined" : "Not implemented";
            return entry.Note == null ? text : text + ": " + Escape(entry.Note);
        }

        private static string AreaTitle(ComplianceArea area)
        {
            switch (area)
            {
                case ComplianceArea.Command:
                    return "Commands";
                case ComplianceArea.Status:
                    return "Status codes";
                case ComplianceArea.Feature:
                    return "Features";
                case ComplianceArea.Fsctl:
                    return "FSCTL and IOCTL codes";
                case ComplianceArea.InformationClass:
                    return "Information classes";
                case ComplianceArea.Encoding:
                    return "Structure encodings";
                case ComplianceArea.Transport:
                    return "Transport";
                case ComplianceArea.Authentication:
                    return "Authentication";
                default:
                    return "Client";
            }
        }

        private static string Escape(string value)
        {
            return value.Replace("|", "\\|");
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
