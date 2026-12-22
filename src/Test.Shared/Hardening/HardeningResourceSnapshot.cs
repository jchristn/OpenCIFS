namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Diagnostics;
    using System.Globalization;
    using System.Threading;

    /// <summary>
    /// Thread count and managed heap size after a full collection, to tell a leak from normal variation: growth of
    /// more than <see cref="ThreadSlack" /> threads, or of more than <see cref="HeapSlackBytes" /> bytes plus a quarter
    /// of the starting heap, over a run is reported. The proportional part absorbs work other suites of the same process
    /// still have in flight when a fuzz target starts.
    /// </summary>
    internal sealed class HardeningResourceSnapshot
    {
        internal const int ThreadSlack = 64;

        internal const long HeapSlackBytes = 128L * 1024L * 1024L;

        private HardeningResourceSnapshot(int threads, long heapBytes)
        {
            Threads = threads;
            HeapBytes = heapBytes;
        }

        internal int Threads { get; }

        internal long HeapBytes { get; }

        internal static HardeningResourceSnapshot Take()
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            using Process process = Process.GetCurrentProcess();
            return new HardeningResourceSnapshot(process.Threads.Count, GC.GetTotalMemory(true));
        }

        /// <summary>
        /// A description of growth beyond the slack since <paramref name="before" />, or null.
        /// </summary>
        internal string? DescribeGrowth(HardeningResourceSnapshot before)
        {
            string? result = null;

            if (Threads - before.Threads > ThreadSlack)
            {
                result = "threads grew from " + before.Threads.ToString(CultureInfo.InvariantCulture) + " to " + Threads.ToString(CultureInfo.InvariantCulture);
            }

            if (HeapBytes - before.HeapBytes > HeapSlackBytes + (before.HeapBytes / 4))
            {
                result = (result == null ? string.Empty : result + "; ") + "the managed heap grew from " + before.HeapBytes.ToString(CultureInfo.InvariantCulture) + " to " + HeapBytes.ToString(CultureInfo.InvariantCulture) + " bytes";
            }

            return result;
        }
    }
}
