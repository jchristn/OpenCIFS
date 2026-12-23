namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// A process-local <see cref="IOpenCifsKerberosReplayCache" />. Expired entries are swept as entries are added.
    /// </summary>
    /// <remarks>Thread safe.</remarks>
    public sealed class OpenCifsKerberosInMemoryReplayCache : IOpenCifsKerberosReplayCache
    {
        /// <summary>
        /// Number of entries currently held, expired ones included until the next sweep.
        /// </summary>
        public int Count
        {
            get
            {
                lock (_Lock)
                {
                    return _Entries.Count;
                }
            }
        }

        /// <inheritdoc />
        public ValueTask<bool> TryAddAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(key);
            cancellationToken.ThrowIfCancellationRequested();
            DateTimeOffset now = DateTimeOffset.UtcNow;

            lock (_Lock)
            {
                if (now >= _NextSweep)
                {
                    List<string> expired = new List<string>();

                    foreach (KeyValuePair<string, DateTimeOffset> entry in _Entries)
                    {
                        if (entry.Value < now)
                        {
                            expired.Add(entry.Key);
                        }
                    }

                    for (int index = 0; index < expired.Count; index++)
                    {
                        _Entries.Remove(expired[index]);
                    }

                    _NextSweep = now + SweepInterval;
                }

                if (_Entries.TryGetValue(key, out DateTimeOffset existing) && existing >= now)
                {
                    return new ValueTask<bool>(false);
                }

                _Entries[key] = expiresAt;
                return new ValueTask<bool>(true);
            }
        }

        private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(30);

        private readonly object _Lock = new object();
        private readonly Dictionary<string, DateTimeOffset> _Entries = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        private DateTimeOffset _NextSweep = DateTimeOffset.MinValue;
    }
}
