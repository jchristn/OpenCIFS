namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Checks eng/smbtorture/expected-failures-&lt;dialect&gt;.txt without Docker: every entry is
    /// <c>&lt;suite&gt;.&lt;subtest&gt;  # reason</c> (an expected failure) or
    /// <c>exclude &lt;suite&gt;[.&lt;subtest&gt;]  # reason</c> (does not apply to the dialect), names an smb2 test once,
    /// and gives a reason that starts with one of the four categories (<see cref="Categories" />). NOT-ADVERTISED and
    /// WINDOWS-SPECIFIC reasons cite the spec text ([MS-...]). A spec violation in the server is never listed: it is fixed.
    /// </summary>
    internal static class ComplianceDockerExpectedFailures
    {
        internal const string NotAdvertised = "NOT-ADVERTISED";

        internal const string WindowsSpecific = "WINDOWS-SPECIFIC";

        internal const string SmbtortureLimitation = "SMBTORTURE-LIMITATION";

        internal const string Environment = "ENVIRONMENT";

        internal static readonly string[] Categories = new string[] { NotAdvertised, WindowsSpecific, SmbtortureLimitation, Environment };

        internal static string RelativePath(string sambaDialect)
        {
            return "eng/smbtorture/expected-failures-" + sambaDialect + ".txt";
        }

        internal static Task ValidateAsync(string sambaDialect)
        {
            string relativePath = RelativePath(sambaDialect);
            string path = RepositoryPaths.FromRoot(relativePath);
            TestAssertions.True(File.Exists(path), relativePath + " exists.");
            string[] lines = File.ReadAllLines(path);
            List<string> problems = Check(relativePath, lines);

            TestAssertions.True(problems.Count == 0, string.Join("; ", problems));
            return Task.CompletedTask;
        }

        /// <summary>
        /// The problems in an expected-failures file's lines: an entry that names no smb2 test, names one twice, gives
        /// no reason, gives no category, or is NOT-ADVERTISED or WINDOWS-SPECIFIC without an [MS-...] section.
        /// </summary>
        internal static List<string> Check(string relativePath, string[] lines)
        {
            HashSet<string> names = new HashSet<string>(StringComparer.Ordinal);
            List<string> problems = new List<string>();

            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index].Trim();
                string where = relativePath + ":" + (index + 1);

                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal))
                {
                    continue;
                }

                int reasonIndex = line.IndexOf('#');

                if (reasonIndex <= 0)
                {
                    problems.Add(where + " has no '# reason'");
                    continue;
                }

                string name = line.Substring(0, reasonIndex).Trim();
                string reason = line.Substring(reasonIndex + 1).Trim();
                string test = name.StartsWith("exclude ", StringComparison.Ordinal) ? name.Substring("exclude ".Length).Trim() : name;

                if (!test.StartsWith("smb2.", StringComparison.Ordinal))
                {
                    problems.Add(where + " does not name an smb2 test");
                }

                if (reason.Length == 0)
                {
                    problems.Add(where + " gives no reason");
                }

                string? category = GetCategory(reason);

                if (category == null)
                {
                    problems.Add(where + " does not start its reason with NOT-ADVERTISED:, WINDOWS-SPECIFIC:, SMBTORTURE-LIMITATION: or ENVIRONMENT:");
                }
                else if ((category == NotAdvertised || category == WindowsSpecific) && reason.IndexOf("[MS-", StringComparison.Ordinal) < 0)
                {
                    problems.Add(where + " is a " + category + " entry without the [MS-...] section it relies on");
                }

                if (!names.Add(test))
                {
                    problems.Add(where + " lists '" + test + "' again");
                }
            }

            return problems;
        }

        /// <summary>
        /// The category a reason starts with (<c>CATEGORY: text</c>), or <c>null</c>.
        /// </summary>
        internal static string? GetCategory(string reason)
        {
            for (int index = 0; index < Categories.Length; index++)
            {
                if (reason.StartsWith(Categories[index] + ":", StringComparison.Ordinal) && reason.Length > Categories[index].Length + 1)
                {
                    return Categories[index];
                }
            }

            return null;
        }
    }
}
