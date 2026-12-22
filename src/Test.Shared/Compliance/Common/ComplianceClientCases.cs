namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Client compliance cases: OpenCIFS.Client pinned to one dialect, checked on the wire, against scripted
    /// responses, and end to end against the in-process server and Samba in Docker.
    /// </summary>
    internal static class ComplianceClientCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            ComplianceClientCaseSet.AddWireCases(cases, dialect);
            ComplianceClientCaseSet.AddResponseCases(cases, dialect);
            ComplianceClientDispatchCaseSet.AddCases(cases, dialect);
            ComplianceClientCaseSet.AddEndToEndCases(cases, dialect);
            ComplianceClientCaseSet.AddSambaCases(cases, dialect);
            return cases;
        }
    }
}
