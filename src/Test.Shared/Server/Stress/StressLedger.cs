namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Threading;

    /// <summary>
    /// Thread-safe record of what the stress workers did: operation counts by kind and the failures they saw.
    /// </summary>
    internal sealed class StressLedger
    {
        private const int MaximumRecordedFailures = 20;

        internal long FailureCount
        {
            get
            {
                return Interlocked.Read(ref _FailureCount);
            }
        }

        internal long TotalOperations
        {
            get
            {
                long total = 0;

                foreach (KeyValuePair<string, long> entry in _Counts)
                {
                    total += entry.Value;
                }

                return total;
            }
        }

        internal void Activity(string worker, string activity)
        {
            _Activities[worker] = activity;
        }

        internal string DescribeActivities()
        {
            return string.Join(Environment.NewLine, _Activities.OrderBy(entry => entry.Key, StringComparer.Ordinal).Select(entry => entry.Key + ": " + entry.Value));
        }

        internal void Count(string kind)
        {
            _Counts.AddOrUpdate(kind, 1, (key, value) => value + 1);
        }

        internal void Fail(string worker, Exception exception)
        {
            Fail(worker, exception.GetType().Name + ": " + exception.Message);
        }

        internal void Fail(string worker, string message)
        {
            if (Interlocked.Increment(ref _FailureCount) <= MaximumRecordedFailures)
            {
                _Failures.Enqueue(worker + ": " + message);
            }
        }

        internal string DescribeCounts()
        {
            return string.Join(", ", _Counts.OrderBy(entry => entry.Key, StringComparer.Ordinal).Select(entry => entry.Key + "=" + entry.Value.ToString(CultureInfo.InvariantCulture)));
        }

        internal string DescribeFailures()
        {
            return string.Join(Environment.NewLine, _Failures);
        }

        private readonly ConcurrentDictionary<string, long> _Counts = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, string> _Activities = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        private readonly ConcurrentQueue<string> _Failures = new ConcurrentQueue<string>();
        private long _FailureCount;
    }
}
