namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// The expected-failures check accepts only the four categories (docs/conformance.md): an entry without one, a
    /// SERVER-BUG entry, and a NOT-ADVERTISED or WINDOWS-SPECIFIC entry without an [MS-...] section are rejected.
    /// </summary>
    internal static class ComplianceDockerExpectedFailuresRuleCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect != SmbDialect.Smb311)
            {
                return cases;
            }

            cases.Add(ComplianceCase.Create(
                dialect,
                "DockerSmbtortureExpectedFailuresNeedACategory",
                "The expected-failures check accepts the four categories and rejects SERVER-BUG, uncategorized and uncited entries",
                ComplianceCase.Ids(ComplianceCatalogDocker.Smbtorture),
                token =>
                {
                    string[] good = new string[]
                    {
                        "# comment",
                        "exclude smb2.lease  # NOT-ADVERTISED: leases need 2.1 ([MS-SMB2] 3.3.5.9.8)",
                        "smb2.compound.related6  # WINDOWS-SPECIFIC: [MS-SMB2] 3.3.5.2.7.2 <271>",
                        "smb2.notify.dir  # SMBTORTURE-LIMITATION: CANCEL with MessageId 0",
                        "smb2.oplock.batch22b  # ENVIRONMENT: needs iptables",
                    };
                    TestAssertions.Equal(0, ComplianceDockerExpectedFailures.Check("good.txt", good).Count, "Every category is accepted.");

                    AssertRejected("smb2.a.b  # SERVER-BUG: [MS-SMB2] 3.3.5.9", "A SERVER-BUG entry is rejected: a spec violation is fixed, not listed.");
                    AssertRejected("smb2.a.b  # some reason", "An entry without a category is rejected.");
                    AssertRejected("smb2.a.b  # NOT-ADVERTISED: no streams", "A NOT-ADVERTISED entry without [MS-...] is rejected.");
                    AssertRejected("smb2.a.b  # WINDOWS-SPECIFIC: Windows does it", "A WINDOWS-SPECIFIC entry without [MS-...] is rejected.");
                    AssertRejected("smb2.a.b  # ENVIRONMENT:", "A category without a reason is rejected.");
                    AssertRejected("smb2.a.b  # ENVIRONMENT: x" + "\n" + "smb2.a.b  # ENVIRONMENT: y", "A test listed twice is rejected.");
                    return Task.CompletedTask;
                }));

            return cases;
        }

        private static void AssertRejected(string text, string message)
        {
            string[] lines = text.Split('\n');
            TestAssertions.True(ComplianceDockerExpectedFailures.Check("bad.txt", lines).Count > 0, message);
        }
    }
}
