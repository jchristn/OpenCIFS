namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// The protocol compliance suites: one per SMB2/3 dialect, NTLM, Kerberos, transport, and the inventory guard. Every case
    /// claims the catalog entries it covers with <c>catalog:</c> tags (<see cref="ComplianceCatalog" />).
    /// </summary>
    internal static class ComplianceTestSuites
    {
        internal const string NtlmSuiteId = "Compliance-NTLM";
        internal const string KerberosSuiteId = "Compliance-Kerberos";
        internal const string TransportSuiteId = "Compliance-Transport";
        internal const string InventorySuiteId = "Compliance-Inventory";

        /// <summary>
        /// The compliance suites without the inventory guard.
        /// </summary>
        internal static IReadOnlyList<TestSuiteDescriptor> CreateProtocolSuites()
        {
            List<TestSuiteDescriptor> suites = new List<TestSuiteDescriptor>();

            for (int index = 0; index < ComplianceDialects.All.Length; index++)
            {
                SmbDialect dialect = ComplianceDialects.All[index];
                suites.Add(new TestSuiteDescriptor(
                    suiteId: ComplianceDialects.SuiteId(dialect),
                    displayName: "Protocol compliance, " + ComplianceDialects.Name(dialect) + " ([MS-SMB2], [MS-FSCC], [MS-FSA])",
                    cases: ComplianceDialectSuite.CreateCases(dialect)));
            }

            suites.Add(new TestSuiteDescriptor(
                suiteId: NtlmSuiteId,
                displayName: "Protocol compliance, NTLMv2 and SPNEGO ([MS-NLMP], [MS-SPNG])",
                cases: ComplianceNtlmSuite.CreateCases()));
            suites.Add(OpenCIFS.Security.Tests.Shared.KerberosSessionSetupSuiteBuilder.Build());
            suites.Add(new TestSuiteDescriptor(
                suiteId: TransportSuiteId,
                displayName: "Protocol compliance, transport ([MS-SMB2] 2.1, RFC 1002) and multi-protocol negotiate ([MS-SMB2] 3.3.5.3)",
                cases: ComplianceTransportSuite.CreateCases()));
            return suites;
        }

        /// <summary>
        /// Every compliance suite, the inventory guard last.
        /// </summary>
        internal static IReadOnlyList<TestSuiteDescriptor> All
        {
            get
            {
                List<TestSuiteDescriptor> suites = new List<TestSuiteDescriptor>(CreateProtocolSuites());
                suites.Add(new TestSuiteDescriptor(
                    suiteId: InventorySuiteId,
                    displayName: "Protocol compliance inventory: every implemented catalog entry has a case",
                    cases: ComplianceInventorySuite.CreateCases()));
                return suites;
            }
        }
    }
}
