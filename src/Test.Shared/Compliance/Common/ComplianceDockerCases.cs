namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Docker conformance cases (smbtorture, smbclient, mount.cifs) for one dialect.
    /// </summary>
    internal static class ComplianceDockerCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            return cases;
        }
    }
}
