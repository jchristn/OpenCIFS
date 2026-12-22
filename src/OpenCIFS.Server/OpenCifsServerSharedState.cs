namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;

    /// <summary>
    /// Shared server-wide state used by connection-scoped direct-TCP hosts.
    /// </summary>
    public sealed class OpenCifsServerSharedState
    {
        /// <summary>
        /// Initialize empty server-wide state and register it with the server telemetry gauges.
        /// </summary>
        public OpenCifsServerSharedState()
        {
            OpenCifsServerTelemetry.TrackSharedState(this);
        }

        internal object SyncRoot { get; } = new object();

        /// <summary>
        /// Gate that serializes request dispatch across every connection-scoped host sharing this state. Requests await
        /// it instead of holding a monitor so that file-system calls can be asynchronous.
        /// </summary>
        internal SemaphoreSlim DispatchGate { get; } = new SemaphoreSlim(1, 1);

        /// <summary>
        /// Detached durable opens awaiting reconnect. Callers must hold <see cref="SyncRoot" />.
        /// </summary>
        internal long TelemetryDetachedDurableOpenCount
        {
            get
            {
                return _DetachedDurableOpens.Count;
            }
        }

        internal IReadOnlyCollection<OpenCifsServerHost> Hosts
        {
            get
            {
                return _Hosts;
            }
        }

        internal OpenCifsServerDurableOpenRecord[] DetachedDurableOpensSnapshot
        {
            get
            {
                lock (SyncRoot)
                {
                    PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                    OpenCifsServerDurableOpenRecord[] snapshot = new OpenCifsServerDurableOpenRecord[_DetachedDurableOpens.Count];
                    _DetachedDurableOpens.Values.CopyTo(snapshot, 0);
                    return snapshot;
                }
            }
        }

        internal OpenCifsServerLeaseRecord[] LeaseRecordsSnapshot
        {
            get
            {
                lock (SyncRoot)
                {
                    OpenCifsServerLeaseRecord[] snapshot = new OpenCifsServerLeaseRecord[_LeaseRecords.Count];
                    _LeaseRecords.Values.CopyTo(snapshot, 0);
                    return snapshot;
                }
            }
        }

        internal ulong AllocateFileId()
        {
            lock (SyncRoot)
            {
                return _NextFileId++;
            }
        }

        internal void RegisterHost(OpenCifsServerHost host)
        {
            if (host == null)
            {
                throw new ArgumentNullException(nameof(host), "Host cannot be null.");
            }

            lock (SyncRoot)
            {
                _Hosts.Add(host);
            }
        }

        internal void UnregisterHost(OpenCifsServerHost host)
        {
            if (host == null)
            {
                throw new ArgumentNullException(nameof(host), "Host cannot be null.");
            }

            lock (SyncRoot)
            {
                _Hosts.Remove(host);
            }
        }

        internal void PutDetachedDurableOpen(OpenCifsServerDurableOpenRecord durableOpenRecord)
        {
            if (durableOpenRecord == null)
            {
                throw new ArgumentNullException(nameof(durableOpenRecord), "DurableOpenRecord cannot be null.");
            }

            lock (SyncRoot)
            {
                PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                if (_DetachedDurableOpens.ContainsKey(durableOpenRecord.PersistentFileId))
                {
                    throw new InvalidOperationException("A detached durable open with the same persistent file identifier is already registered.");
                }

                durableOpenRecord.DetachedAtUtc = DateTimeOffset.UtcNow;
                _DetachedDurableOpens[durableOpenRecord.PersistentFileId] = durableOpenRecord;
            }
        }

        internal bool TryTakeDetachedDurableOpen(ulong persistentFileId, out OpenCifsServerDurableOpenRecord? durableOpenRecord)
        {
            lock (SyncRoot)
            {
                PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                if (_DetachedDurableOpens.TryGetValue(persistentFileId, out durableOpenRecord))
                {
                    _DetachedDurableOpens.Remove(persistentFileId);
                    return true;
                }
            }

            durableOpenRecord = null;
            return false;
        }

        internal bool TryGetLeaseRecord(Guid clientGuid, byte[] leaseKey, out OpenCifsServerLeaseRecord? leaseRecord)
        {
            if (leaseKey == null)
            {
                throw new ArgumentNullException(nameof(leaseKey), "LeaseKey cannot be null.");
            }

            lock (SyncRoot)
            {
                return _LeaseRecords.TryGetValue(GetLeaseRecordKey(clientGuid, leaseKey), out leaseRecord);
            }
        }

        internal OpenCifsServerLeaseRecord GetOrAddLeaseRecord(Guid clientGuid, byte[] leaseKey, string fullPath)
        {
            if (leaseKey == null)
            {
                throw new ArgumentNullException(nameof(leaseKey), "LeaseKey cannot be null.");
            }

            if (string.IsNullOrWhiteSpace(fullPath))
            {
                throw new ArgumentNullException(nameof(fullPath), "FullPath cannot be null or whitespace.");
            }

            lock (SyncRoot)
            {
                string key = GetLeaseRecordKey(clientGuid, leaseKey);

                if (_LeaseRecords.TryGetValue(key, out OpenCifsServerLeaseRecord? existingLeaseRecord))
                {
                    return existingLeaseRecord;
                }

                OpenCifsServerLeaseRecord leaseRecord = new OpenCifsServerLeaseRecord
                {
                    ClientGuid = clientGuid,
                    LeaseKey = (byte[])leaseKey.Clone(),
                    FullPath = fullPath
                };
                _LeaseRecords[key] = leaseRecord;
                return leaseRecord;
            }
        }

        internal void RemoveLeaseRecordIfUnused(OpenCifsServerLeaseRecord leaseRecord)
        {
            if (leaseRecord == null)
            {
                throw new ArgumentNullException(nameof(leaseRecord), "LeaseRecord cannot be null.");
            }

            lock (SyncRoot)
            {
                if (leaseRecord.OpenCount != 0)
                {
                    return;
                }

                _LeaseRecords.Remove(GetLeaseRecordKey(leaseRecord.ClientGuid, leaseRecord.LeaseKey));
            }
        }

        /// <summary>
        /// Remove and return detached durable opens whose timeout elapsed. Their lease bookkeeping is already released;
        /// the caller closes their file-system handles (and deletes delete-pending files) outside the lock.
        /// </summary>
        /// <returns>Expired detached opens, possibly empty.</returns>
        internal void QueueHandleRelease(OpenCifsServerDurableOpenRecord record)
        {
            lock (SyncRoot)
            {
                _ExpiredDurableOpens.Add(record);
            }
        }

        internal List<OpenCifsServerDurableOpenRecord> TakeExpiredDetachedDurableOpens()
        {
            lock (SyncRoot)
            {
                PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                List<OpenCifsServerDurableOpenRecord> expired = new List<OpenCifsServerDurableOpenRecord>(_ExpiredDurableOpens);
                _ExpiredDurableOpens.Clear();
                return expired;
            }
        }

        /// <summary>
        /// Get the file system behind the implicit options share, creating it once per shared state so every connection
        /// uses the same instance.
        /// </summary>
        /// <param name="rootPath">Local root path from the options.</param>
        /// <returns>Local file system.</returns>
        internal IOpenCifsFileSystem GetOrCreateImplicitFileSystem(string rootPath)
        {
            lock (SyncRoot)
            {
                if (_ImplicitFileSystem == null || !string.Equals(_ImplicitFileSystemRoot, rootPath, StringComparison.Ordinal))
                {
                    _ImplicitFileSystem = new OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing: true);
                    _ImplicitFileSystemRoot = rootPath;
                }

                return _ImplicitFileSystem;
            }
        }

        private readonly List<OpenCifsServerDurableOpenRecord> _ExpiredDurableOpens = new List<OpenCifsServerDurableOpenRecord>();
        private IOpenCifsFileSystem? _ImplicitFileSystem;
        private string? _ImplicitFileSystemRoot;
        private readonly HashSet<OpenCifsServerHost> _Hosts = new HashSet<OpenCifsServerHost>();
        private readonly Dictionary<ulong, OpenCifsServerDurableOpenRecord> _DetachedDurableOpens = new Dictionary<ulong, OpenCifsServerDurableOpenRecord>();
        private readonly Dictionary<string, OpenCifsServerLeaseRecord> _LeaseRecords = new Dictionary<string, OpenCifsServerLeaseRecord>(StringComparer.Ordinal);
        private ulong _NextFileId = 1;

        private void PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset utcNow)
        {
            List<ulong>? expiredPersistentFileIds = null;

            foreach (KeyValuePair<ulong, OpenCifsServerDurableOpenRecord> entry in _DetachedDurableOpens)
            {
                if (!entry.Value.IsExpired(utcNow))
                {
                    continue;
                }

                expiredPersistentFileIds ??= new List<ulong>();
                expiredPersistentFileIds.Add(entry.Key);
            }

            if (expiredPersistentFileIds == null)
            {
                return;
            }

            for (int index = 0; index < expiredPersistentFileIds.Count; index++)
            {
                ulong persistentFileId = expiredPersistentFileIds[index];

                if (_DetachedDurableOpens.TryGetValue(persistentFileId, out OpenCifsServerDurableOpenRecord? durableOpenRecord))
                {
                    _DetachedDurableOpens.Remove(persistentFileId);
                    ReleaseDetachedDurableOpen_NoLock(durableOpenRecord);
                }
            }
        }

        private void ReleaseDetachedDurableOpen_NoLock(OpenCifsServerDurableOpenRecord durableOpenRecord)
        {
            if (durableOpenRecord.LeaseRecord != null && durableOpenRecord.LeaseRecord.OpenCount > 0)
            {
                durableOpenRecord.LeaseRecord.OpenCount--;

                if (durableOpenRecord.LeaseRecord.OpenCount == 0)
                {
                    _LeaseRecords.Remove(GetLeaseRecordKey(durableOpenRecord.LeaseRecord.ClientGuid, durableOpenRecord.LeaseRecord.LeaseKey));
                }
            }

            _ExpiredDurableOpens.Add(durableOpenRecord);
        }

        private static string GetLeaseRecordKey(Guid clientGuid, byte[] leaseKey)
        {
            return clientGuid.ToString("D", System.Globalization.CultureInfo.InvariantCulture) + ":" + Convert.ToHexString(leaseKey);
        }
    }
}
