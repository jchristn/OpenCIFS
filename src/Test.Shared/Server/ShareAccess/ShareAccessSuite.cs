namespace OpenCIFS.Server.Tests.Shared
{
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// Share-level authorization ([MS-SMB2] 3.3.5.7, 3.3.5.9): the authorizer API and built-in policies, TREE_CONNECT
    /// MaximalAccess, the CREATE access checks and Open.GrantedAccess, the checks of later commands, and
    /// OpenCIFS.Client against per-share authorizers. The smbclient lanes are <see cref="ShareAccessDockerSuite" />.
    /// </summary>
    internal static class ShareAccessSuite
    {
        internal const string SuiteId = "Server-ShareAccess";

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            cases.AddRange(ShareAccessPolicyCases.CreateCases());
            cases.AddRange(ShareAccessTreeConnectCases.CreateCases());
            cases.AddRange(ShareAccessCreateCases.CreateCases());
            cases.AddRange(ShareAccessOperationCases.CreateCases());
            cases.AddRange(ShareAccessClientCases.CreateCases());
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Share-level authorization",
                cases: cases);
        }
    }
}
