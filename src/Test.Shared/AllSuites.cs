namespace OpenCIFS.Test.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Client.Tests.Shared;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Hardening.Tests.Shared;
    using OpenCIFS.Interop.Tests.Shared;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server.Tests.Shared;
    using OpenCIFS.Telemetry.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Central Touchstone source of truth that aggregates every OpenCIFS shared suite
    /// across the Core, Server, Client, and Interop domains. Every runner adapter
    /// (automated CLI, AOT, xUnit v3, and NUnit) executes exactly this aggregate.
    /// Implements <see cref="ITestSuiteProvider"/> with a public parameterless constructor so the
    /// xUnit v3 adapter can rebuild rows by type in the process that runs them.
    /// </summary>
    public sealed class AllSuites : ITestSuiteProvider
    {
        /// <summary>
        /// All shared Touchstone suites for the entire OpenCIFS platform, in execution order:
        /// protocol/core foundations, then server, then client, then in-process interop loopback, then SMB 3.1.1 and session security, then telemetry emission,
        /// then the server and loopback suites again against the in-memory file system, then the protocol compliance suites.
        /// </summary>
        public static IReadOnlyList<TestSuiteDescriptor> All
        {
            get
            {
                List<TestSuiteDescriptor> suites = new List<TestSuiteDescriptor>();
                suites.AddRange(CoreTestSuites.All);
                suites.Add(CoreSecurityDescriptorSuite.Create());
                suites.AddRange(ServerTestSuites.All);
                suites.AddRange(ClientTestSuites.All);
                suites.AddRange(InteropTestSuites.All);
                suites.AddRange(SecurityTestSuites.All);
                suites.AddRange(TelemetryTestSuites.All);
                suites.Add(SeamSuite.Create());
                suites.Add(SampleShareStorageSuite.Create());
                suites.Add(SmbtortureSuite.Create());
                suites.Add(ServerConcurrencySuite.Create());
                suites.Add(ServerSharedStateSuite.Create());
                suites.Add(ServerCachingGrantSuite.Create());
                suites.Add(ServerLeaseV2Suite.Create());
                suites.Add(ServerDirectoryLeaseClusterSuite.Create());
                suites.Add(ClusterDockerInteropSuite.Create());
                suites.Add(ServerPreviousVersionsSuite.Create());
                suites.Add(PreviousVersionsDockerSuite.Create());
                suites.Add(DetachedDurableLeaseBreakSuite.Create());
                suites.Add(ServerStressSuite.Create());
                suites.Add(ServerAbruptDisconnectSuite.Create());
                suites.Add(ServerFailedChainCloseSuite.Create());
                suites.Add(ServerChangeNotifyDeletePendingSuite.Create());
                suites.Add(StressDockerInteropSuite.Create());
                suites.Add(ClientRobustnessSuite.Create());
                suites.Add(ClientResponseFuzzSuite.Create());
                suites.AddRange(ServerInMemoryBackendSuites.Create(suites));
                suites.Add(ShareAccessSuite.Create());
                suites.Add(ShareAccessDockerSuite.Create());
                suites.AddRange(ComplianceTestSuites.All);
                suites.AddRange(HardeningTestSuites.All);
                return suites;
            }
        }

        /// <summary>
        /// The same suites as <see cref="All"/>, with fresh descriptors on each access.
        /// </summary>
        public IReadOnlyList<TestSuiteDescriptor> Suites
        {
            get
            {
                return All;
            }
        }
    }
}
