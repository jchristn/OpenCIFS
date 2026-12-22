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
    /// and gives a reason; <c>SERVER-BUG:</c> reasons also cite the [MS-SMB2] or [MS-FSA] section.
    /// </summary>
    internal static class ComplianceDockerExpectedFailures
    {
        internal const string ServerBugPrefix = "SERVER-BUG:";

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

                if (reason.StartsWith(ServerBugPrefix, StringComparison.Ordinal) && reason.IndexOf("[MS-", StringComparison.Ordinal) < 0)
                {
                    problems.Add(where + " is a SERVER-BUG entry without an [MS-SMB2] or [MS-FSA] section");
                }

                if (!names.Add(test))
                {
                    problems.Add(where + " lists '" + test + "' again");
                }
            }

            TestAssertions.True(problems.Count == 0, string.Join("; ", problems));
            return Task.CompletedTask;
        }
    }
}
