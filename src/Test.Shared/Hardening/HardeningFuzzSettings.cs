namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Globalization;

    /// <summary>
    /// Iteration counts and seed for the seeded fuzz suites. The CI default is small so the full run stays fast;
    /// <c>OPENCIFS_FUZZ_ITERATIONS</c> sets the iterations of every fuzz target (for long runs, for example 20000),
    /// and <c>OPENCIFS_FUZZ_SEED</c> sets the base seed (decimal or 0x-prefixed hexadecimal; default 0x4F434946).
    /// Every target derives its own seed from the base seed and its name, so a failure is reproduced by rerunning
    /// with the same values. <c>OPENCIFS_FUZZ_REPORT</c> names a file that receives one summary line per target.
    /// </summary>
    internal static class HardeningFuzzSettings
    {
        internal const string IterationsVariable = "OPENCIFS_FUZZ_ITERATIONS";

        internal const string SeedVariable = "OPENCIFS_FUZZ_SEED";

        internal const uint DefaultSeed = 0x4F434946U;

        internal const string ReportVariable = "OPENCIFS_FUZZ_REPORT";

        private static readonly object _ReportSync = new object();

        /// <summary>
        /// Append one line to the file named by <c>OPENCIFS_FUZZ_REPORT</c>, when set: the per-target counts of a run.
        /// </summary>
        internal static void Report(string line)
        {
            string? path = Environment.GetEnvironmentVariable(ReportVariable);

            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            lock (_ReportSync)
            {
                System.IO.File.AppendAllText(path, line + Environment.NewLine);
            }
        }

        /// <summary>
        /// Iterations for one target: the environment value when set (1 to 10,000,000), otherwise the default.
        /// </summary>
        internal static int Iterations(int ciDefault)
        {
            string? text = Environment.GetEnvironmentVariable(IterationsVariable);

            if (!string.IsNullOrWhiteSpace(text) && int.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int value) && value > 0)
            {
                return Math.Min(value, 10_000_000);
            }

            return ciDefault;
        }

        /// <summary>
        /// Whether a long run was requested through <see cref="IterationsVariable" />.
        /// </summary>
        internal static bool IsLongRun
        {
            get
            {
                return !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(IterationsVariable));
            }
        }

        /// <summary>
        /// Seed of one target, derived from the base seed and the target name.
        /// </summary>
        internal static uint SeedFor(string target)
        {
            uint seed = DefaultSeed;
            string? text = Environment.GetEnvironmentVariable(SeedVariable);

            if (!string.IsNullOrWhiteSpace(text))
            {
                string trimmed = text.Trim();

                if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    uint.TryParse(trimmed.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out seed);
                }
                else
                {
                    uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out seed);
                }
            }

            // FNV-1a over the target name, mixed with the base seed.
            uint hash = 2166136261U ^ seed;

            for (int index = 0; index < target.Length; index++)
            {
                hash ^= target[index];
                hash *= 16777619U;
            }

            return hash == 0 ? 1U : hash;
        }
    }
}
