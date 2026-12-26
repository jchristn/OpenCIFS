namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Assembles one dialect's suite: the command cases every dialect runs (parameterized by dialect), the cases
    /// that exist only for that dialect, the encoding round trips and the client cases.
    /// </summary>
    internal static class ComplianceDialectSuite
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            cases.AddRange(ComplianceNegotiateCases.Create(dialect));
            cases.AddRange(ComplianceSessionCases.Create(dialect));
            cases.AddRange(ComplianceTreeCases.Create(dialect));
            cases.AddRange(ComplianceCreateCases.Create(dialect));
            cases.AddRange(ComplianceFileIoCases.Create(dialect));
            cases.AddRange(ComplianceLockCases.Create(dialect));
            cases.AddRange(ComplianceIoctlCases.Create(dialect));
            cases.AddRange(ComplianceDirectoryCases.Create(dialect));
            cases.AddRange(ComplianceInfoCases.Create(dialect));
            cases.AddRange(CompliancePreviousVersionCases.Create(dialect));
            cases.AddRange(ComplianceSecurityDescriptorCases.Create(dialect));
            cases.AddRange(ComplianceServerSideCopyCases.Create(dialect));
            cases.AddRange(ComplianceNotSupportedAuditCases.Create(dialect));
            cases.AddRange(ComplianceMessageCases.Create(dialect));
            cases.AddRange(ComplianceCancelMatchingCases.Create(dialect));
            cases.AddRange(ComplianceSessionFixCases.Create(dialect));
            cases.AddRange(ComplianceDotDirectoryNameCases.Create(dialect));
            cases.AddRange(ComplianceLeaseBreakWaitCases.Create(dialect));
            cases.AddRange(ComplianceDirectoryLeaseCases.Create(dialect));
            cases.AddRange(ComplianceRenameBreakCases.Create(dialect));
            cases.AddRange(ComplianceDurableDeleteOnCloseCases.Create(dialect));
            cases.AddRange(ComplianceDurableExpiryCases.Create(dialect));
            cases.AddRange(ComplianceDurableLeaseBreakOnDisconnectCases.Create(dialect));
            cases.AddRange(ComplianceCachingCases.Create(dialect));
            cases.AddRange(ComplianceSecurityCases.Create(dialect));
            cases.AddRange(ComplianceDialectSpecificCases.Create(dialect));
            cases.AddRange(ComplianceEncodingCases.Create(dialect));
            cases.AddRange(ComplianceConformanceFixCases.Create(dialect));
            cases.AddRange(ComplianceDurableReconnectCases.Create(dialect));
            cases.AddRange(ComplianceCompoundAsyncCases.Create(dialect));
            cases.AddRange(ComplianceAllocationSizeCases.Create(dialect));
            cases.AddRange(ComplianceAppInstanceCases.Create(dialect));
            cases.AddRange(ComplianceWriteThroughLockSequenceCases.Create(dialect));
            cases.AddRange(ComplianceWriteThroughFlushCases.Create(dialect));
            cases.AddRange(ComplianceReauthenticationCases.Create(dialect));
            cases.AddRange(ComplianceClientReauthenticationCases.Create(dialect));
            cases.AddRange(ComplianceClientCases.Create(dialect));
            cases.AddRange(ComplianceDockerCases.Create(dialect));
            cases.AddRange(ComplianceDockerExpectedFailuresRuleCases.Create(dialect));
            return cases;
        }
    }
}
