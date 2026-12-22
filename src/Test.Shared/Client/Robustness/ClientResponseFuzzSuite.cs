namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Deterministic, seeded fuzzing of the responses the OpenCIFS client receives. Each iteration runs
    /// <see cref="ClientRobustnessWorkload" /> against a <see cref="HostileServer" /> and mutates one or two of its
    /// responses with <see cref="HostileResponseMutator" /> (truncation, bit flips, length, offset and count fields set
    /// to boundary values, header fields, signatures, transform headers, partial or duplicated frames, unsolicited
    /// messages, a silent or closing server). The client must never hang and never fail with anything but its
    /// documented exceptions ([MS-SMB2] 3.2.5.1.7: a malformed response fails the request; 3.2.5.1.2: an unmatched one
    /// is discarded; 3.2.5.1.3: a bad signature is discarded; 3.2.5.1.1.1: a bad transform disconnects).
    /// </summary>
    /// <remarks>
    /// The iteration count per dialect defaults to <see cref="DefaultIterations" />; set the environment variable
    /// <c>OPENCIFS_FUZZ_ITERATIONS</c> to a positive integer for a longer run (for example 5000), and
    /// <c>OPENCIFS_FUZZ_SEED</c> to replay a different seed range. A failure names the seed of each failing iteration;
    /// rerun one with <c>OPENCIFS_FUZZ_SEED=&lt;seed&gt; OPENCIFS_FUZZ_ITERATIONS=1</c>.
    /// </remarks>
    internal static class ClientResponseFuzzSuite
    {
        internal const string SuiteId = "Client-ResponseFuzz";
        internal const string IterationsVariable = "OPENCIFS_FUZZ_ITERATIONS";
        internal const string SeedVariable = "OPENCIFS_FUZZ_SEED";
        internal const int DefaultIterations = 60;

        /// <summary>
        /// Responses one workload run exchanges, roughly; the mutated response is picked below this index.
        /// </summary>
        private const int ResponseWindow = 48;

        private static readonly TimeSpan _ServerReceiveTimeout = TimeSpan.FromMilliseconds(400);

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            SmbDialect[] dialects = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

            foreach (SmbDialect dialect in dialects)
            {
                SmbDialect current = dialect;
                cases.Add(new TestCaseDescriptor(
                    suiteId: SuiteId,
                    caseId: "Fuzz" + ComplianceDialects.SuiteId(current).Replace("Compliance-", string.Empty, StringComparison.Ordinal).Replace("-", string.Empty, StringComparison.Ordinal),
                    displayName: "Seeded mutations of " + ComplianceDialects.Name(current) + " server responses never hang the client or surface an undocumented exception",
                    executeAsync: token => FuzzAsync(current, false, token)));
            }

            cases.Add(new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: "FuzzSmb311Encrypted",
                displayName: "Seeded mutations of encrypted SMB 3.1.1 responses (transform header, nonce, tag, OriginalMessageSize) never hang the client or surface an undocumented exception",
                executeAsync: token => FuzzAsync(SmbDialect.Smb311, true, token)));
            cases.Add(new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: "FuzzSmb30Encrypted",
                displayName: "Seeded mutations of encrypted SMB 3.0 responses never hang the client or surface an undocumented exception",
                executeAsync: token => FuzzAsync(SmbDialect.Smb30, true, token)));
            return new TestSuiteDescriptor(SuiteId, "Client response fuzzing", cases);
        }

        internal static int Iterations
        {
            get
            {
                string? value = Environment.GetEnvironmentVariable(IterationsVariable);
                return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed) && parsed > 0 ? parsed : DefaultIterations;
            }
        }

        internal static int FirstSeed(SmbDialect dialect, bool encrypted)
        {
            string? value = Environment.GetEnvironmentVariable(SeedVariable);

            if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }

            return ((int)dialect * 100000) + (encrypted ? 50000 : 0);
        }

        private static async Task FuzzAsync(SmbDialect dialect, bool encrypted, CancellationToken token)
        {
            int iterations = Iterations;
            int firstSeed = FirstSeed(dialect, encrypted);
            int parallelism = Math.Clamp(Environment.ProcessorCount, 2, 8);
            ConcurrentQueue<string> failures = new ConcurrentQueue<string>();
            int[] kindCounts = new int[HostileResponseMutator.MutationKinds];
            int next = -1;
            int completed = 0;
            Task[] workers = new Task[parallelism];

            for (int worker = 0; worker < parallelism; worker++)
            {
                workers[worker] = Task.Run(
                    async () =>
                    {
                        while (true)
                        {
                            int iteration = Interlocked.Increment(ref next);

                            if (iteration >= iterations || token.IsCancellationRequested || failures.Count >= 10)
                            {
                                return;
                            }

                            int seed = firstSeed + iteration;
                            string? failure = await RunIterationAsync(dialect, encrypted, seed, kindCounts, token).ConfigureAwait(false);

                            if (failure != null)
                            {
                                failures.Enqueue(failure);
                            }

                            Interlocked.Increment(ref completed);
                        }
                    },
                    token);
            }

            await Task.WhenAll(workers).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();

            if (!failures.IsEmpty)
            {
                StringBuilder builder = new StringBuilder();
                builder.Append(failures.Count).Append(" of ").Append(completed).Append(" iterations failed:");

                foreach (string failure in failures)
                {
                    builder.Append(Environment.NewLine).Append("  ").Append(failure);
                }

                throw new InvalidOperationException(builder.ToString());
            }

            TestAssertions.True(completed == iterations, "Every iteration ran (" + completed + " of " + iterations + ").");
        }

        private static async Task<string?> RunIterationAsync(SmbDialect dialect, bool encrypted, int seed, int[] kindCounts, CancellationToken token)
        {
            Random random = new Random(seed);
            int target = random.Next(ResponseWindow);
            int secondTarget = random.Next(4) == 0 ? random.Next(ResponseWindow) : -1;
            List<string> applied = new List<string>();
            object appliedLock = new object();

            Func<HostileServer, HostileServerResponse, CancellationToken, Task> hook = async (server, response, hookToken) =>
            {
                if (response.Index != target && response.Index != secondTarget)
                {
                    return;
                }

                int kind = random.Next(HostileResponseMutator.MutationKinds);
                Interlocked.Increment(ref kindCounts[kind]);
                string description = await HostileResponseMutator.ApplyAsync(server, response, kind, random, hookToken).ConfigureAwait(false);

                lock (appliedLock)
                {
                    applied.Add("#" + response.Index + " " + response.Command + ": " + description);
                }
            };

            await using HostileServer server = HostileServer.Start(
                dialect,
                hook,
                token,
                configured =>
                {
                    configured.ReceiveTimeout = _ServerReceiveTimeout;
                    configured.SessionFlags = encrypted ? (ushort)0x0004 : (ushort)0;
                });

            try
            {
                await ClientRobustnessWorkload.RunAsync(dialect, server.Port, encrypted, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                string mutations;

                lock (appliedLock)
                {
                    mutations = applied.Count == 0 ? "no mutation applied" : string.Join("; ", applied);
                }

                return "seed " + seed + " (" + ComplianceDialects.Name(dialect) + (encrypted ? ", encrypted" : string.Empty) + "; " + mutations + "): " + exception.Message;
            }

            if (server.ScriptException != null)
            {
                return "seed " + seed + ": the hostile server failed: " + server.ScriptException.GetType().Name + ": " + server.ScriptException.Message;
            }

            return null;
        }
    }
}
