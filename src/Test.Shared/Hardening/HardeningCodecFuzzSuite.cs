namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Seeded fuzzing of every parser the server runs on received bytes (<see cref="HardeningCodecTargets" />). A
    /// mutated input may only be rejected with <see cref="ProtocolEncodingException" /> or
    /// <see cref="ProtocolValidationException" />, which the server turns into the [MS-SMB2] 3.3.5.2.6 error or a
    /// disconnect. Any other exception, a parse that takes longer than a second, or an allocation that grows with a
    /// length field instead of with the input (more than 1 MiB plus 64 times the input) is a failure. Iterations per
    /// target: 2,000 by default, <see cref="HardeningFuzzSettings.IterationsVariable" /> for long runs.
    /// </summary>
    internal static class HardeningCodecFuzzSuite
    {
        internal const string SuiteId = "Hardening-CodecFuzz";

        private const int CiIterations = 2000;

        private static readonly TimeSpan _SlowParse = TimeSpan.FromSeconds(1);

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (HardeningCodecTarget target in HardeningCodecTargets.Create())
            {
                string name = target.Name;
                cases.Add(new TestCaseDescriptor(
                    suiteId: SuiteId,
                    caseId: name,
                    displayName: "Mutated " + name + " inputs are rejected only with protocol exceptions, quickly, and without attacker-sized allocations",
                    executeAsync: token => RunTargetAsync(name, token),
                    tags: new[] { "fuzz" }));
            }

            return new TestSuiteDescriptor(SuiteId, "Seeded parser fuzzing", cases);
        }

        private static Task RunTargetAsync(string name, CancellationToken token)
        {
            HardeningCodecTarget? target = null;

            foreach (HardeningCodecTarget candidate in HardeningCodecTargets.Create())
            {
                if (candidate.Name == name)
                {
                    target = candidate;
                }
            }

            if (target == null)
            {
                throw new InvalidOperationException("Unknown codec fuzz target " + name + ".");
            }

            int iterations = HardeningFuzzSettings.Iterations(CiIterations);
            List<HardeningFinding> findings = Run(target, iterations, token, out int rejected);

            if (findings.Count != 0)
            {
                StringBuilder builder = new StringBuilder();
                builder.Append(findings.Count.ToString(CultureInfo.InvariantCulture)).Append(" of ").Append(iterations.ToString(CultureInfo.InvariantCulture)).Append(" mutated inputs misbehaved; first ones:");

                for (int index = 0; index < Math.Min(5, findings.Count); index++)
                {
                    builder.AppendLine().Append(findings[index]);
                }

                throw new InvalidOperationException(builder.ToString());
            }

            TestAssertions.True(rejected <= iterations, "Counted rejections.");
            HardeningFuzzSettings.Report("codec " + name + ": " + iterations.ToString(CultureInfo.InvariantCulture) + " mutated inputs, " + rejected.ToString(CultureInfo.InvariantCulture) + " rejected, 0 findings");
            return Task.CompletedTask;
        }

        internal static List<HardeningFinding> Run(HardeningCodecTarget target, int iterations, CancellationToken token, out int rejected)
        {
            HardeningRandom random = new HardeningRandom(HardeningFuzzSettings.SeedFor(target.Name));
            List<HardeningFinding> findings = new List<HardeningFinding>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            rejected = 0;

            // The seed itself must parse.
            try
            {
                target.Parse(target.Seed);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                throw new InvalidOperationException("The unmutated " + target.Name + " seed does not parse: " + exception, exception);
            }

            for (int iteration = 0; iteration < iterations; iteration++)
            {
                token.ThrowIfCancellationRequested();
                byte[] input = HardeningMutator.Mutate(target.Seed, random, target.RegionStart);
                long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
                Stopwatch watch = Stopwatch.StartNew();
                string? failure = null;

                try
                {
                    target.Parse(input);
                }
                catch (ProtocolEncodingException)
                {
                    rejected++;
                }
                catch (ProtocolValidationException)
                {
                    rejected++;
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    failure = exception.GetType().Name + ": " + exception.Message + " at " + TopFrame(exception);
                }

                watch.Stop();
                long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;

                if (failure == null && allocated > (1024L * 1024L) + (64L * input.Length))
                {
                    failure = "allocated " + allocated.ToString(CultureInfo.InvariantCulture) + " bytes for a " + input.Length.ToString(CultureInfo.InvariantCulture) + "-byte input";
                }

                if (failure == null && watch.Elapsed > _SlowParse)
                {
                    failure = "parse took " + watch.Elapsed.TotalMilliseconds.ToString("F0", CultureInfo.InvariantCulture) + " ms";
                }

                if (failure != null && seen.Add(failure))
                {
                    findings.Add(new HardeningFinding(target.Name, iteration, "parser", failure, input));
                }
            }

            return findings;
        }

        private static string TopFrame(Exception exception)
        {
            string? trace = exception.StackTrace;

            if (string.IsNullOrEmpty(trace))
            {
                return "(no stack)";
            }

            string[] lines = trace.Split('\n');
            return lines.Length == 0 ? "(no stack)" : lines[0].Trim();
        }
    }
}
