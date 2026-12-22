namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using Sample.OpenCifsServer;
    using Touchstone.Core;

    /// <summary>
    /// The sample server's share storage choice (local disk or in memory).
    /// </summary>
    internal static class SampleShareStorageSuite
    {
        internal const string SuiteId = "Sample-ShareStorage";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Sample server share storage",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ShareStorageDefaultsToLocalDiskAndAcceptsInMemory",
                        displayName: "The sample server keeps its share on local disk by default and in memory with --share-storage in-memory",
                        executeAsync: token =>
                        {
                            SampleServerConfiguration defaults = new SampleServerConfiguration();
                            TestAssertions.Equal(SampleServerShareStorage.LocalDisk, defaults.ShareStorage, "Local disk is the default.");

                            SampleServerCommandLineOptions inMemory = SampleServerCommandLineParser.Parse(new string[] { "--share-storage", "in-memory" });
                            TestAssertions.Equal(SampleServerShareStorage.InMemory, defaults.ApplyCommandLineOptions(inMemory).ShareStorage, "--share-storage in-memory selects the in-memory file system.");
                            SampleServerCommandLineOptions localDisk = SampleServerCommandLineParser.Parse(new string[] { "--share-storage", "LocalDisk" });
                            TestAssertions.Equal(SampleServerShareStorage.LocalDisk, defaults.ApplyCommandLineOptions(localDisk).ShareStorage, "The enum name is accepted too.");
                            TestAssertions.Throws<ArgumentException>(() => SampleServerCommandLineParser.Parse(new string[] { "--share-storage", "tape" }), "Unknown storage values are rejected.");
                            TestAssertions.Throws<ArgumentException>(() => SampleServerCommandLineParser.Parse(new string[] { "--share-storage", "7" }), "Numeric values outside the enum are rejected.");

                            string configuration = File.ReadAllText(RepositoryPaths.FromRoot(Path.Combine("src", "Sample.OpenCifsServer", "sample.opencifs.server.json")));
                            TestAssertions.True(configuration.Contains("\"ShareStorage\": \"LocalDisk\"", StringComparison.Ordinal), "The bundled configuration names the storage.");
                            return Task.CompletedTask;
                        })
                });
        }
    }
}
