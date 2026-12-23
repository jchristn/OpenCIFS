namespace OpenCIFS.Security.Tests.Shared
{
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// SMB 3.1.1 negotiation, key derivation, signing, encryption, and session-authentication suites.
    /// </summary>
    public static class SecurityTestSuites
    {
        /// <summary>
        /// All security suites, with fresh descriptors on each access.
        /// </summary>
        public static IReadOnlyList<TestSuiteDescriptor> All
        {
            get
            {
                return new List<TestSuiteDescriptor>
                {
                    SecurityAeadSuiteBuilder.Build(),
                    SecurityVectorSuiteBuilder.Build(),
                    SecurityNegotiateContextSuiteBuilder.Build(),
                    SecurityNegotiateDialectSuiteBuilder.Build(),
                    SecuritySessionSuiteBuilder.Build(),
                    SecurityLoopbackSuiteBuilder.Build(),
                    SecurityDockerInteropSuiteBuilder.Build(),
                    KerberosCryptographySuiteBuilder.Build(),
                    KerberosSessionSetupSuiteBuilder.Build(),
                    KerberosDockerInteropSuiteBuilder.Build()
                };
            }
        }
    }
}
