namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Session compliance cases.
    /// </summary>
    internal static class ComplianceSessionCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            return cases;
        }
    }
}
