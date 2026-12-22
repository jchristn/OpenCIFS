namespace OpenCIFS.Server.Tests.Shared
{
    using System.Collections.Generic;
    using Touchstone.Core;

    /// <summary>
    /// The storage seam suite. Every case drives the server through SMB2 requests only, so the in-memory copy
    /// (<see cref="ServerInMemoryBackendSuites" />) runs the same cases against
    /// <see cref="OpenCIFS.Server.OpenCifsServerInMemoryFileSystem" />.
    /// </summary>
    internal static class SeamSuite
    {
        internal const string SuiteId = "Server-FileSystemSeam";

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            cases.AddRange(SeamCreateCases.CreateCases());
            cases.AddRange(SeamRenameAndDeleteCases.CreateCases());
            cases.AddRange(SeamDirectoryCases.CreateCases());
            cases.AddRange(SeamInformationCases.CreateCases());
            cases.AddRange(SeamRequestFieldCases.CreateCases());
            cases.AddRange(SeamSharingCases.CreateCases());
            cases.AddRange(SeamCallerContextCases.CreateCases());
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server storage seam semantics",
                cases: cases);
        }
    }
}
