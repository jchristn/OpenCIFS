namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using Touchstone.Core;

    /// <summary>
    /// Re-runs the in-process server and loopback suites against <see cref="OpenCIFS.Server.OpenCifsServerInMemoryFileSystem" />.
    /// Each copy keeps the case identifiers and appends <c>-InMemory</c> to the suite identifier. Cases that inspect the
    /// local directory after the server changed it cannot observe an in-memory share and are skipped with the reason
    /// recorded in <see cref="ServerInMemoryBackendExclusions" />.
    /// </summary>
    internal static class ServerInMemoryBackendSuites
    {
        /// <summary>
        /// Suite identifier suffix of the in-memory copies.
        /// </summary>
        internal const string SuiteSuffix = "-InMemory";

        /// <summary>
        /// Create in-memory copies of every suite in <paramref name="suites" /> whose cases use the in-process host helpers.
        /// </summary>
        /// <param name="suites">Local-disk suites.</param>
        /// <returns>In-memory copies.</returns>
        internal static IReadOnlyList<TestSuiteDescriptor> Create(IReadOnlyList<TestSuiteDescriptor> suites)
        {
            ArgumentNullException.ThrowIfNull(suites);
            List<TestSuiteDescriptor> copies = new List<TestSuiteDescriptor>();

            for (int index = 0; index < suites.Count; index++)
            {
                TestSuiteDescriptor suite = suites[index];

                if (!IsParameterized(suite.SuiteId))
                {
                    continue;
                }

                copies.Add(Copy(suite));
            }

            return copies;
        }

        private static bool IsParameterized(string suiteId)
        {
            return suiteId.StartsWith("Server-", StringComparison.Ordinal) ||
                suiteId.StartsWith("Interop-Loopback", StringComparison.Ordinal);
        }

        private static TestSuiteDescriptor Copy(TestSuiteDescriptor suite)
        {
            string suiteId = suite.SuiteId + SuiteSuffix;
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>(suite.Cases.Count);

            for (int index = 0; index < suite.Cases.Count; index++)
            {
                TestCaseDescriptor original = suite.Cases[index];
                string? skipReason = original.SkipReason ?? ServerInMemoryBackendExclusions.GetReason(original.SuiteId, original.CaseId);
                cases.Add(new TestCaseDescriptor(
                    suiteId: suiteId,
                    caseId: original.CaseId,
                    displayName: original.DisplayName + " (in-memory file system)",
                    executeAsync: token => RunInMemoryAsync(original, token),
                    tags: original.Tags,
                    skipReason: skipReason));
            }

            return new TestSuiteDescriptor(
                suiteId: suiteId,
                displayName: suite.DisplayName + " (in-memory file system)",
                cases: cases,
                beforeSuiteAsync: suite.BeforeSuiteAsync,
                afterSuiteAsync: suite.AfterSuiteAsync);
        }

        private static async Task RunInMemoryAsync(TestCaseDescriptor original, CancellationToken token)
        {
            using (ServerTestBackend.Use(ServerTestBackendKind.InMemory))
            {
                await TestExecutor.ExecuteCaseAsync(original, null, token).ConfigureAwait(false);
            }
        }
    }
}
