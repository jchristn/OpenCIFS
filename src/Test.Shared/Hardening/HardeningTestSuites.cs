namespace OpenCIFS.Hardening.Tests.Shared
{
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// The hardening suites: seeded fuzzing of the parsers and of the server over the wire, and the resource limits
    /// that bound what one client can make the server hold.
    /// </summary>
    internal static class HardeningTestSuites
    {
        internal static IReadOnlyList<TestSuiteDescriptor> All
        {
            get
            {
                return new List<TestSuiteDescriptor>
                {
                    HardeningCodecFuzzSuite.Create(),
                    HardeningWireFuzzSuite.Create(),
                    HardeningRegressionSuite.Create(),
                    HardeningLimitsSuite.Create(),
                    HardeningPathNameSuite.Create(),
                    HardeningHostNameSuite.Create(),
                    HardeningSymlinkSuite.Create(),
                    HardeningHandleIsolationSuite.Create()
                };
            }
        }
    }
}
