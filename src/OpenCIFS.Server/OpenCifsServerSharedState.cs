namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Runtime.CompilerServices;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// State of one server instance, shared by the connection-scoped hosts of a direct-TCP server: the instance's
    /// registration in its <see cref="IOpenCifsSharedStateStore" />, its detached durable opens, and its lease table.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Share modes, byte-range locks, oplocks, and leases are kept in <see cref="Store" />, so they conflict with every
    /// other instance that uses the same store. Without a configured store
    /// (<see cref="OpenCifsServerOptions.SharedStateStore" />) the instance gets its own
    /// <see cref="OpenCifsInMemorySharedStateStore" />.
    /// </para>
    /// <para>Thread safety: every member is thread-safe.</para>
    /// </remarks>
    public sealed class OpenCifsServerSharedState
    {
        /// <summary>
        /// Initialize the state of a server instance with default options: its own in-memory store and a random
        /// instance identifier.
        /// </summary>
        public OpenCifsServerSharedState()
            : this(null)
        {
        }

        /// <summary>
        /// Initialize the state of a server instance.
        /// </summary>
        /// <param name="options">Options that select the shared-state store, the instance identifier, the instance lease, and the break timeout; <c>null</c> for the defaults.</param>
        public OpenCifsServerSharedState(OpenCifsServerOptions? options)
        {
            Store = options?.SharedStateStore ?? new OpenCifsInMemorySharedStateStore();
            _PrivateStore = options?.SharedStateStore == null;
            InstanceId = options?.InstanceId ?? ("ocifs-" + Guid.NewGuid().ToString("N"));
            InstanceLeaseDuration = options?.InstanceLeaseDuration ?? TimeSpan.FromSeconds(30);
            BreakAcknowledgmentTimeout = options?.BreakAcknowledgmentTimeout ?? TimeSpan.FromSeconds(35);
            _Options = options ?? new OpenCifsServerOptions();
            _BreakHandler = new BreakHandler(this);
            OpenCifsServerTelemetry.TrackSharedState(this);
        }

        /// <summary>
        /// Identifier of this instance in <see cref="Store" />. Never null or empty.
        /// </summary>
        public string InstanceId { get; }

        /// <summary>
        /// The global ServerGuid of this server instance ([MS-SMB2] 3.3.1.5), returned in every NEGOTIATE response and
        /// FSCTL_VALIDATE_NEGOTIATE_INFO response on every connection of the instance.
        /// </summary>
        public Guid ServerGuid { get; } = Guid.NewGuid();

        /// <summary>
        /// Store that holds share modes, locks, oplocks, and leases. Never null.
        /// </summary>
        public IOpenCifsSharedStateStore Store { get; }

        /// <summary>
        /// Instance lease duration (<see cref="OpenCifsServerOptions.InstanceLeaseDuration" />).
        /// </summary>
        public TimeSpan InstanceLeaseDuration { get; }

        /// <summary>
        /// Break acknowledgment timeout (<see cref="OpenCifsServerOptions.BreakAcknowledgmentTimeout" />).
        /// </summary>
        public TimeSpan BreakAcknowledgmentTimeout { get; }

        /// <summary>
        /// Token that is canceled when the store reports that this instance's lease expired while it was still running
        /// (the instance was fenced). Connections observe it and close, because their opens are no longer protected. Once
        /// the instance is registered again this returns a new token, for the connections accepted from then on.
        /// </summary>
        public CancellationToken FencedToken
        {
            get
            {
                return Volatile.Read(ref _Fenced).Token;
            }
        }

        /// <summary>
        /// Key of a file of a file system in <see cref="Store" />: the file system's
        /// <see cref="IOpenCifsSharedStateVolume.SharedStateVolumeId" /> when it implements that interface, otherwise an
        /// identifier unique to the file-system object, and the file's stable identifier.
        /// </summary>
        /// <param name="fileSystem">File system.</param>
        /// <param name="fileId">Stable file identifier.</param>
        /// <returns>File key.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        public static OpenCifsSharedFileKey GetFileKey(IOpenCifsFileSystem fileSystem, ulong fileId)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);
            return new OpenCifsSharedFileKey(GetVolumeId(fileSystem), fileId);
        }

        /// <summary>
        /// Key of a file of a file system in <see cref="Store" />, live or in a snapshot. A version of a file has a key
        /// of its own, so its share modes, locks, oplocks and leases never meet those of the live file or of another
        /// version, whatever file identifiers the file system reports: the snapshot's time is added to the volume
        /// identifier, which a store keeps as an opaque string.
        /// </summary>
        /// <param name="fileSystem">File system.</param>
        /// <param name="fileId">Stable file identifier.</param>
        /// <param name="snapshotTimestampUtc">Time of the snapshot in UTC, exactly as in
        /// <see cref="OpenCifsFileSystemCreateRequest.SnapshotTimestampUtc" />, or <c>null</c> for the live file.</param>
        /// <returns>File key.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        public static OpenCifsSharedFileKey GetFileKey(IOpenCifsFileSystem fileSystem, ulong fileId, DateTime? snapshotTimestampUtc)
        {
            if (!snapshotTimestampUtc.HasValue)
            {
                return GetFileKey(fileSystem, fileId);
            }

            string volumeId = GetVolumeId(fileSystem);
            string suffix = "@snapshot-" + snapshotTimestampUtc.Value.ToFileTimeUtc().ToString("X16", System.Globalization.CultureInfo.InvariantCulture);

            if (volumeId.Length + suffix.Length > OpenCifsSharedFileKey.MaximumVolumeIdLength)
            {
                volumeId = "sha256-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.Unicode.GetBytes(volumeId)));
            }

            return new OpenCifsSharedFileKey(volumeId + suffix, fileId);
        }

        /// <summary>
        /// Volume identifier of a file system in a shared-state store (see <see cref="GetFileKey(IOpenCifsFileSystem, ulong)" />).
        /// </summary>
        /// <param name="fileSystem">File system.</param>
        /// <returns>Volume identifier.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        /// <exception cref="OpenCifsServerConfigurationException">Thrown when the file system reports an invalid volume identifier.</exception>
        public static string GetVolumeId(IOpenCifsFileSystem fileSystem)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);

            if (fileSystem is IOpenCifsSharedStateVolume volume)
            {
                string volumeId = volume.SharedStateVolumeId;

                if (string.IsNullOrWhiteSpace(volumeId) || volumeId.Length > OpenCifsSharedFileKey.MaximumVolumeIdLength)
                {
                    throw new OpenCifsServerConfigurationException("IOpenCifsSharedStateVolume.SharedStateVolumeId must be 1 to 256 characters.");
                }

                return volumeId;
            }

            return _LocalVolumeIds.GetValue(fileSystem, _ => new LocalVolumeId("local-" + Guid.NewGuid().ToString("N"))).Value;
        }

        /// <summary>
        /// Orders CHANGE_NOTIFY registration against the completion of the notifications pending on a directory that
        /// became delete-pending, across the connections of this instance ([MS-FSA] 2.1.5.11, 2.1.5.15.3).
        /// </summary>
        internal object ChangeNotifySync { get; } = new object();

        /// <summary>
        /// Hosts (connections) of this instance in the order they were registered, oldest first.
        /// </summary>
        internal IReadOnlyList<OpenCifsServerHost> Hosts
        {
            get
            {
                // ToArray takes a consistent snapshot. Copying through ICollection<T> (new List<T>(dictionary)) reads
                // Count and then copies, so a connection that registers in between throws ArgumentException and one
                // that unregisters leaves default entries whose host is null.
                KeyValuePair<OpenCifsServerHost, long>[] entries = _Hosts.ToArray();
                Array.Sort(entries, (left, right) => left.Value.CompareTo(right.Value));
                List<OpenCifsServerHost> hosts = new List<OpenCifsServerHost>(entries.Length);

                for (int index = 0; index < entries.Length; index++)
                {
                    hosts.Add(entries[index].Key);
                }

                return hosts;
            }
        }

        internal long TelemetryDetachedDurableOpenCount
        {
            get
            {
                lock (_Sync)
                {
                    return _DetachedDurableOpens.Count;
                }
            }
        }

        internal OpenCifsServerDurableOpenRecord[] DetachedDurableOpensSnapshot
        {
            get
            {
                lock (_Sync)
                {
                    PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                    OpenCifsServerDurableOpenRecord[] snapshot = new OpenCifsServerDurableOpenRecord[_DetachedDurableOpens.Count];
                    _DetachedDurableOpens.Values.CopyTo(snapshot, 0);
                    return snapshot;
                }
            }
        }

        /// <summary>
        /// Opens of this instance by shared open identifier; the break handler routes store break requests through it.
        /// </summary>
        internal ConcurrentDictionary<string, Func<OpenCifsSharedBreakRequest, CancellationToken, Task<OpenCifsSharedBreakResult>>> LocalOpens { get; } =
            new ConcurrentDictionary<string, Func<OpenCifsSharedBreakRequest, CancellationToken, Task<OpenCifsSharedBreakResult>>>(StringComparer.Ordinal);

        /// <summary>
        /// Register with the store and keep the registration alive, renewing it every third of
        /// <see cref="InstanceLeaseDuration" /> and asking the store to expire instances that stopped renewing, until
        /// <paramref name="cancellationToken" /> is canceled; then unregister, which releases every open and lock the
        /// instance still owns. <see cref="OpenCifsDirectTcpServer.RunAsync" /> runs it for its own state; a host that
        /// drives <see cref="OpenCifsServerHost" /> objects itself and shares a store with other instances runs it too.
        /// With a private store (no <see cref="OpenCifsServerOptions.SharedStateStore" />) the registration never
        /// lapses and the loop only waits.
        /// </summary>
        /// <param name="cancellationToken">Token that ends the loop.</param>
        /// <returns>Task that completes after unregistering.</returns>
        public async Task RunInstanceLeaseAsync(CancellationToken cancellationToken)
        {
            TimeSpan interval = TimeSpan.FromTicks(Math.Max(TimeSpan.FromMilliseconds(10).Ticks, InstanceLeaseDuration.Ticks / 3));

            try
            {
                await EnsureRegisteredAsync(cancellationToken).ConfigureAwait(false);

                if (_PrivateStore)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
                }

                while (!cancellationToken.IsCancellationRequested)
                {
                    await Task.Delay(interval, cancellationToken).ConfigureAwait(false);
                    await RenewAsync(cancellationToken).ConfigureAwait(false);

                    try
                    {
                        await Store.ExpireInstancesAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
                    {
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            finally
            {
                await UnregisterAsync().ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Register with the store if needed, and renew the registration when a third of the lease has passed.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        internal Task EnsureRegisteredAsync(CancellationToken cancellationToken)
        {
            long now = Environment.TickCount64;

            if (Volatile.Read(ref _Registered) &&
                (_PrivateStore || now - Interlocked.Read(ref _LastRenewalTicks) < InstanceLeaseDuration.TotalMilliseconds / 3))
            {
                return Task.CompletedTask;
            }

            return RegisterOrRenewAsync(cancellationToken);
        }

        internal ulong AllocateFileId()
        {
            return (ulong)Interlocked.Increment(ref _NextFileId);
        }

        /// <summary>
        /// A SessionId unique across the connections of this instance, so a PreviousSessionId names one session of
        /// the GlobalSessionTable ([MS-SMB2] 3.3.1.5, 3.3.5.5.3).
        /// </summary>
        internal ulong AllocateSessionId()
        {
            return (ulong)Interlocked.Increment(ref _NextSessionId);
        }

        internal void RegisterHost(OpenCifsServerHost host)
        {
            ArgumentNullException.ThrowIfNull(host);
            _Hosts.TryAdd(host, Interlocked.Increment(ref _NextHostSequence));
        }

        internal void UnregisterHost(OpenCifsServerHost host)
        {
            ArgumentNullException.ThrowIfNull(host);
            _Hosts.TryRemove(host, out _);
        }

        internal void PutDetachedDurableOpen(OpenCifsServerDurableOpenRecord durableOpenRecord)
        {
            ArgumentNullException.ThrowIfNull(durableOpenRecord);

            lock (_Sync)
            {
                PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);

                if (_DetachedDurableOpens.ContainsKey(durableOpenRecord.PersistentFileId))
                {
                    throw new InvalidOperationException("A detached durable open with the same persistent file identifier is already registered.");
                }

                durableOpenRecord.DetachedAtUtc = DateTimeOffset.UtcNow;
                _DetachedDurableOpens[durableOpenRecord.PersistentFileId] = durableOpenRecord;
                ScheduleDurableScavenger_NoLock();
            }

            durableOpenRecord.Published.TrySetResult(true);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.2.2: arm the durable open scavenger timer for the earliest expiry among the detached durable
        /// opens, so an open nobody reconnects is closed when its timeout lapses even when no request arrives (before,
        /// expired opens were only released by the next CREATE or CLOSE on the instance, and kept their storage handle,
        /// share mode and byte-range locks until then).
        /// </summary>
        private void ScheduleDurableScavenger_NoLock()
        {
            DateTimeOffset? earliest = null;

            foreach (KeyValuePair<ulong, OpenCifsServerDurableOpenRecord> entry in _DetachedDurableOpens)
            {
                if (entry.Value.DurableTimeoutMs == 0)
                {
                    continue;
                }

                DateTimeOffset expiresAt = entry.Value.DetachedAtUtc.AddMilliseconds(entry.Value.DurableTimeoutMs);

                if (earliest == null || expiresAt < earliest.Value)
                {
                    earliest = expiresAt;
                }
            }

            if (earliest == null)
            {
                return;
            }

            if (_ScavengerDueUtc != null && _ScavengerDueUtc.Value <= earliest.Value)
            {
                return;
            }

            _ScavengerDueUtc = earliest.Value;
            TimeSpan due = earliest.Value - DateTimeOffset.UtcNow;

            if (due < TimeSpan.Zero)
            {
                due = TimeSpan.Zero;
            }

            _ScavengerTimer ??= new Timer(OnDurableScavengerTimer, null, Timeout.Infinite, Timeout.Infinite);
            _ScavengerTimer.Change(due + TimeSpan.FromMilliseconds(10), Timeout.InfiniteTimeSpan);
        }

        private void OnDurableScavengerTimer(object? state)
        {
            _ = ScavengeExpiredDurableOpensAsync();
        }

        private async Task ScavengeExpiredDurableOpensAsync()
        {
            bool hasExpired;

            lock (_Sync)
            {
                _ScavengerDueUtc = null;
                PruneExpiredDetachedDurableOpens_NoLock(DateTimeOffset.UtcNow);
                hasExpired = _ExpiredDurableOpens.Count != 0;
                ScheduleDurableScavenger_NoLock();
            }

            if (!hasExpired)
            {
                return;
            }

            // Closing an open needs a host (its storage, shared-state and change-notify paths); a connection-less host
            // of this instance does it, as the next CREATE of any connection would.
            OpenCifsServerHost host = new OpenCifsServerHost(_Options, this);

            try
            {
                await host.ReleaseExpiredDurableOpensAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                _Options.DiagnosticLogger?.Invoke("The durable open scavenger failed to close an expired open: " + exception.Message);
            }
            finally
            {
                host.UnregisterFromSharedState();
            }
        }

        internal bool TryTakeDetachedDurableOpen(ulong persistentFileId, out OpenCifsServerDurableOpenRecord? durableOpenRecord)
        {
            lock (_Sync)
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
            ArgumentNullException.ThrowIfNull(leaseKey);

            lock (_Sync)
            {
                return _LeaseRecords.TryGetValue(GetLeaseRecordKey(clientGuid, leaseKey), out leaseRecord);
            }
        }

        internal OpenCifsServerLeaseRecord GetOrAddLeaseRecord(Guid clientGuid, byte[] leaseKey, string fullPath)
        {
            ArgumentNullException.ThrowIfNull(leaseKey);

            if (string.IsNullOrWhiteSpace(fullPath))
            {
                throw new ArgumentNullException(nameof(fullPath), "FullPath cannot be null or whitespace.");
            }

            lock (_Sync)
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

        /// <summary>
        /// Count one more open of a lease, creating the lease record when it does not exist.
        /// </summary>
        internal OpenCifsServerLeaseRecord AttachLeaseOpen(Guid clientGuid, OpenCifsServerLeaseRequest leaseRequest, string fullPath)
        {
            ArgumentNullException.ThrowIfNull(leaseRequest);

            lock (_Sync)
            {
                bool created = !_LeaseRecords.ContainsKey(GetLeaseRecordKey(clientGuid, leaseRequest.LeaseKey));
                OpenCifsServerLeaseRecord leaseRecord = GetOrAddLeaseRecord(clientGuid, leaseRequest.LeaseKey, fullPath);

                if (created)
                {
                    // [MS-SMB2] 3.3.5.9.8, 3.3.5.9.11: a new lease takes its version, epoch, and parent lease key from
                    // the request that creates it; later requests with the same key do not change them.
                    lock (leaseRecord)
                    {
                        leaseRecord.Version = leaseRequest.IsVersion2 ? 2 : 1;
                        leaseRecord.Epoch = leaseRequest.IsVersion2 ? leaseRequest.Epoch : (ushort)0;
                        leaseRecord.ParentLeaseKey = leaseRequest.ParentLeaseKey == null ? null : (byte[])leaseRequest.ParentLeaseKey.Clone();
                    }
                }

                leaseRecord.OpenCount++;
                return leaseRecord;
            }
        }

        /// <summary>
        /// Count one open fewer of a lease, removing the lease record when no open uses it.
        /// </summary>
        internal void DetachLeaseOpen(OpenCifsServerLeaseRecord leaseRecord)
        {
            ArgumentNullException.ThrowIfNull(leaseRecord);

            lock (_Sync)
            {
                leaseRecord.OpenCount = Math.Max(0, leaseRecord.OpenCount - 1);

                if (leaseRecord.OpenCount == 0)
                {
                    string key = GetLeaseRecordKey(leaseRecord.ClientGuid, leaseRecord.LeaseKey);

                    if (_LeaseRecords.TryGetValue(key, out OpenCifsServerLeaseRecord? current) && ReferenceEquals(current, leaseRecord))
                    {
                        _LeaseRecords.Remove(key);
                    }
                }
            }
        }

        /// <summary>
        /// Remove and return detached durable opens whose timeout elapsed, and handles queued for release. The caller
        /// closes their file-system handles and removes them from the store.
        /// </summary>
        /// <returns>Records to release, possibly empty.</returns>
        internal List<OpenCifsServerDurableOpenRecord> TakeExpiredDetachedDurableOpens()
        {
            lock (_Sync)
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
            lock (_Sync)
            {
                if (_ImplicitFileSystem == null || !string.Equals(_ImplicitFileSystemRoot, rootPath, StringComparison.Ordinal))
                {
                    _ImplicitFileSystem = new OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing: true);
                    _ImplicitFileSystemRoot = rootPath;
                }

                return _ImplicitFileSystem;
            }
        }

        /// <summary>
        /// Read, change, and write back the state of a file until the compare-and-swap succeeds.
        /// </summary>
        /// <param name="key">File key.</param>
        /// <param name="mutate">Returns the replacement state, or <c>null</c> to leave the state as it is. May run several times.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The state written, or the state read when <paramref name="mutate" /> returned <c>null</c>.</returns>
        internal async Task<OpenCifsSharedFileState> UpdateFileStateAsync(OpenCifsSharedFileKey key, Func<OpenCifsSharedFileState, OpenCifsSharedFileState?> mutate, CancellationToken cancellationToken)
        {
            await EnsureRegisteredAsync(cancellationToken).ConfigureAwait(false);
            int attempt = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                OpenCifsSharedFileState current = await Store.GetFileStateAsync(key, cancellationToken).ConfigureAwait(false);
                OpenCifsSharedFileState? replacement = mutate(current);

                if (replacement == null)
                {
                    return current;
                }

                if (await Store.TryReplaceFileStateAsync(current, replacement, cancellationToken).ConfigureAwait(false))
                {
                    return replacement;
                }

                attempt++;

                if (attempt > 8)
                {
                    // Contended file: back off a little so the competing updates can finish.
                    await Task.Delay(Math.Min(attempt, 20), cancellationToken).ConfigureAwait(false);
                }
            }
        }

        /// <summary>
        /// Read the state of a file after making sure this instance is registered.
        /// </summary>
        internal async Task<OpenCifsSharedFileState> GetFileStateAsync(OpenCifsSharedFileKey key, CancellationToken cancellationToken)
        {
            await EnsureRegisteredAsync(cancellationToken).ConfigureAwait(false);
            return await Store.GetFileStateAsync(key, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Break the caching that opens of a file hold, on any instance sharing <see cref="Store" />, because something
        /// outside SMB is about to use the file (for example an NFS or S3 write). The call sends the break
        /// notifications, waits for the acknowledgments up to <see cref="BreakAcknowledgmentTimeout" />, and lowers
        /// the caching of opens whose clients did not answer in time ([MS-SMB2] 3.3.4.6, 3.3.4.7, 3.3.2.1, 3.3.2.5).
        /// When it returns, no open of the file holds the caching that <paramref name="reason" /> conflicts with.
        /// </summary>
        /// <param name="file">File key, as <see cref="GetFileKey(IOpenCifsFileSystem, ulong)" /> computes it from the share's file system and the file's stable identifier.</param>
        /// <param name="reason">What the external access does.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Number of opens whose caching was broken.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="file" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="reason" /> is not defined.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<int> BreakFileCachingAsync(OpenCifsSharedFileKey file, OpenCifsCachingBreakReason reason, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(file);
            Smb2LeaseState mask = GetBreakMask(reason);
            int broken = 0;

            for (int attempt = 0; attempt < MaximumBreakRounds; attempt++)
            {
                OpenCifsSharedFileState state = await GetFileStateAsync(file, cancellationToken).ConfigureAwait(false);
                int holders = 0;

                for (int index = 0; index < state.Opens.Count; index++)
                {
                    if ((state.Opens[index].EffectiveCaching & mask) != 0)
                    {
                        holders++;
                    }
                }

                if (holders == 0)
                {
                    return broken;
                }

                broken += holders;
                await BreakHoldersAsync(state, (OpenCifsSharedOpen?)null, holder => mask, cancellationToken).ConfigureAwait(false);
            }

            return broken;
        }

        /// <summary>
        /// Break the directory leases held on a directory, on any instance sharing <see cref="Store" />, because
        /// something outside SMB changed the directory's entries: it created, deleted, or renamed an entry, moved one
        /// into or out of the directory, or changed an entry's attributes, size, or times (for example an NFS
        /// <c>CREATE</c> or <c>REMOVE</c>, or an S3 <c>PutObject</c> of a new key). Read caching is broken, so read-handle
        /// leases break to none ([MS-FSA] 2.1.4.12 with PARENT_OBJECT: BreakCacheState is READ_CACHING|WRITE_CACHING).
        /// The breaks are sent and the call returns without waiting for acknowledgments, as [MS-FSA] 2.1.4.12 does not
        /// wait for a break that leaves handle caching alone; when it returns, no open of the directory holds read
        /// caching. Equivalent to <see cref="BreakFileCachingAsync" /> with
        /// <see cref="OpenCifsCachingBreakReason.DirectoryChange" />.
        /// </summary>
        /// <param name="directory">Directory key, as <see cref="GetFileKey(IOpenCifsFileSystem, ulong)" /> computes it from the share's file system and the directory's stable identifier.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Number of opens whose caching was broken.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="directory" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public Task<int> BreakDirectoryCachingAsync(OpenCifsSharedFileKey directory, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(directory);
            return BreakDirectoryCachingForParentKeyAsync(directory, null, cancellationToken);
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12 with PARENT_OBJECT: break the read caching of the opens of a directory because an entry of
        /// it changed through an open whose ParentOplockKey is <paramref name="parentLeaseKey" />. Opens whose lease key
        /// equals that key are left alone ([MS-FSA] 2.1.4.12.2); an empty key exempts nothing.
        /// </summary>
        internal async Task<int> BreakDirectoryCachingForParentKeyAsync(OpenCifsSharedFileKey directory, Guid? parentLeaseKey, CancellationToken cancellationToken)
        {
            Smb2LeaseState mask = GetBreakMask(OpenCifsCachingBreakReason.DirectoryChange);
            int broken = 0;

            for (int attempt = 0; attempt < MaximumBreakRounds; attempt++)
            {
                OpenCifsSharedFileState state = await GetFileStateAsync(directory, cancellationToken).ConfigureAwait(false);
                int holders = 0;

                for (int index = 0; index < state.Opens.Count; index++)
                {
                    OpenCifsSharedOpen holder = state.Opens[index];

                    if ((holder.EffectiveCaching & mask) != 0 && !IsExemptFromParentBreak(holder, parentLeaseKey))
                    {
                        holders++;
                    }
                }

                if (holders == 0)
                {
                    return broken;
                }

                broken += holders;
                await BreakHoldersAsync(state, holder => IsExemptFromParentBreak(holder, parentLeaseKey), holder => mask, cancellationToken).ConfigureAwait(false);
            }

            return broken;
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12.2 with PARENT_OBJECT: an operation whose open carries ParentOplockKey leaves the oplock of
        /// an open of the parent whose TargetOplockKey (the lease key, [MS-SMB2] 3.3.5.9 and &lt;146&gt;) equals it alone.
        /// An empty key on either side is equal to nothing.
        /// </summary>
        internal static bool IsExemptFromParentBreak(OpenCifsSharedOpen holder, Guid? parentLeaseKey)
        {
            return parentLeaseKey.HasValue &&
                parentLeaseKey.Value != Guid.Empty &&
                holder.LeaseKey.HasValue &&
                holder.LeaseKey.Value == parentLeaseKey.Value;
        }

        /// <summary>
        /// Caching an external access of kind <paramref name="reason" /> conflicts with ([MS-FSA] 2.1.4.12).
        /// </summary>
        /// <param name="reason">Reason.</param>
        /// <returns>Lease-state bits to break.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="reason" /> is not defined.</exception>
        public static Smb2LeaseState GetBreakMask(OpenCifsCachingBreakReason reason)
        {
            switch (reason)
            {
                case OpenCifsCachingBreakReason.Read:
                    return Smb2LeaseState.WriteCaching;
                case OpenCifsCachingBreakReason.Write:
                    return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
                case OpenCifsCachingBreakReason.NamespaceChange:
                    return Smb2LeaseState.HandleCaching;
                case OpenCifsCachingBreakReason.DirectoryChange:
                    return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
                case OpenCifsCachingBreakReason.All:
                    return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
                default:
                    throw new ArgumentOutOfRangeException(nameof(reason), "Unknown caching break reason.");
            }
        }

        /// <summary>
        /// Whether an operation of <paramref name="requester" /> leaves the caching of <paramref name="holder" /> alone
        /// ([MS-FSA] 2.1.4.12): opens that share the requester's lease (TargetOplockKey) are never broken, and the
        /// requester's own exclusive or batch oplock is not either; a level II oplock breaks to none whoever holds it,
        /// the requester included.
        /// </summary>
        internal static bool IsExemptFromBreak(OpenCifsSharedOpen holder, OpenCifsSharedOpen? requester)
        {
            if (requester == null)
            {
                return false;
            }

            if (string.Equals(holder.OpenId, requester.OpenId, StringComparison.Ordinal))
            {
                return holder.OplockLevel != Smb2OplockLevel.LevelII;
            }

            return holder.SharesLeaseWith(requester);
        }

        /// <summary>
        /// Send breaks to the opens of <paramref name="state" /> whose caching intersects the mask chosen for them,
        /// except those <see cref="IsExemptFromBreak" /> exempts, and wait for them.
        /// </summary>
        /// <returns><c>true</c> when at least one break was sent.</returns>
        internal Task<bool> BreakHoldersAsync(OpenCifsSharedFileState state, OpenCifsSharedOpen? requester, Func<OpenCifsSharedOpen, Smb2LeaseState> maskSelector, CancellationToken cancellationToken)
        {
            return BreakHoldersAsync(state, holder => IsExemptFromBreak(holder, requester), maskSelector, cancellationToken);
        }

        /// <summary>
        /// Send breaks to the opens of <paramref name="state" /> whose caching intersects the mask chosen for them,
        /// except those <paramref name="isExempt" /> exempts, and wait for them.
        /// </summary>
        /// <returns><c>true</c> when at least one break was sent.</returns>
        internal async Task<bool> BreakHoldersAsync(OpenCifsSharedFileState state, Func<OpenCifsSharedOpen, bool> isExempt, Func<OpenCifsSharedOpen, Smb2LeaseState> maskSelector, CancellationToken cancellationToken)
        {
            List<Task<OpenCifsSharedBreakResult>> breaks = new List<Task<OpenCifsSharedBreakResult>>();
            HashSet<string> leases = new HashSet<string>(StringComparer.Ordinal);

            for (int index = 0; index < state.Opens.Count; index++)
            {
                OpenCifsSharedOpen holder = state.Opens[index];

                if (isExempt(holder))
                {
                    continue;
                }

                Smb2LeaseState mask = maskSelector(holder) & (Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching);

                if ((holder.EffectiveCaching & mask) == 0)
                {
                    continue;
                }

                // One break per lease: the owner breaks the lease for all of its opens.
                if (holder.LeaseKey.HasValue &&
                    !leases.Add(holder.InstanceId + "|" + holder.ClientGuid.ToString("N") + "|" + holder.LeaseKey.Value.ToString("N")))
                {
                    continue;
                }

                breaks.Add(SendBreakAsync(new OpenCifsSharedBreakRequest(state.Key, holder.OpenId, holder.InstanceId, mask, InstanceId), cancellationToken));
            }

            if (breaks.Count == 0)
            {
                return false;
            }

            OpenCifsServerTelemetry.RecordSharedBreaks(breaks.Count);
            bool instanceUnavailable = false;

            using (CancellationTokenSource bound = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                // The owner enforces the acknowledgment timeout; this bound only protects against an owner that never
                // answers at all.
                bound.CancelAfter(BreakAcknowledgmentTimeout + BreakAnswerGrace);

                for (int index = 0; index < breaks.Count; index++)
                {
                    try
                    {
                        OpenCifsSharedBreakResult result = await breaks[index].WaitAsync(bound.Token).ConfigureAwait(false);

                        if (result.Outcome == OpenCifsSharedBreakOutcome.InstanceUnavailable)
                        {
                            instanceUnavailable = true;
                        }
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        instanceUnavailable = true;
                    }
                }
            }

            if (instanceUnavailable)
            {
                // The opens of an instance that stopped answering stay until its lease lapses and the store releases
                // them; wait for the state to change instead of spinning.
                TimeSpan wait = InstanceLeaseDuration < BreakAcknowledgmentTimeout ? InstanceLeaseDuration : BreakAcknowledgmentTimeout;
                await Store.WaitForFileStateChangeAsync(state.Key, state.Version, wait, cancellationToken).ConfigureAwait(false);
            }

            return true;
        }

        private async Task<OpenCifsSharedBreakResult> SendBreakAsync(OpenCifsSharedBreakRequest request, CancellationToken cancellationToken)
        {
            try
            {
                if (string.Equals(request.TargetInstanceId, InstanceId, StringComparison.Ordinal))
                {
                    return await _BreakHandler.HandleBreakAsync(request, cancellationToken).ConfigureAwait(false);
                }

                return await Store.SendBreakAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return new OpenCifsSharedBreakResult(request.TargetOpenId, OpenCifsSharedBreakOutcome.InstanceUnavailable, request.BreakCaching);
            }
        }

        private const int MaximumBreakRounds = 8;
        private static readonly TimeSpan BreakAnswerGrace = TimeSpan.FromSeconds(5);
        private readonly object _Sync = new object();
        private readonly SemaphoreSlim _RegistrationGate = new SemaphoreSlim(1, 1);
        private CancellationTokenSource _Fenced = new CancellationTokenSource();
        private readonly BreakHandler _BreakHandler;
        private readonly List<OpenCifsServerDurableOpenRecord> _ExpiredDurableOpens = new List<OpenCifsServerDurableOpenRecord>();
        private readonly OpenCifsServerOptions _Options;
        private Timer? _ScavengerTimer;
        private DateTimeOffset? _ScavengerDueUtc;
        private readonly ConcurrentDictionary<OpenCifsServerHost, long> _Hosts = new ConcurrentDictionary<OpenCifsServerHost, long>();

        private long _NextHostSequence;
        private readonly Dictionary<ulong, OpenCifsServerDurableOpenRecord> _DetachedDurableOpens = new Dictionary<ulong, OpenCifsServerDurableOpenRecord>();
        private readonly Dictionary<string, OpenCifsServerLeaseRecord> _LeaseRecords = new Dictionary<string, OpenCifsServerLeaseRecord>(StringComparer.Ordinal);
        private static readonly ConditionalWeakTable<IOpenCifsFileSystem, LocalVolumeId> _LocalVolumeIds = new ConditionalWeakTable<IOpenCifsFileSystem, LocalVolumeId>();
        private IOpenCifsFileSystem? _ImplicitFileSystem;
        private string? _ImplicitFileSystemRoot;
        private long _NextFileId;

        private long _NextSessionId;
        private long _LastRenewalTicks;
        private bool _Registered;
        private readonly bool _PrivateStore;
        private static readonly TimeSpan PrivateStoreLeaseDuration = TimeSpan.FromDays(36500);

        private async Task RegisterOrRenewAsync(CancellationToken cancellationToken)
        {
            await _RegistrationGate.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                if (!Volatile.Read(ref _Registered))
                {
                    await Store.RegisterInstanceAsync(InstanceId, EffectiveLeaseDuration, _BreakHandler, cancellationToken).ConfigureAwait(false);
                    Interlocked.Exchange(ref _LastRenewalTicks, Environment.TickCount64);
                    Volatile.Write(ref _Registered, true);
                    return;
                }

                if (_PrivateStore || Environment.TickCount64 - Interlocked.Read(ref _LastRenewalTicks) < InstanceLeaseDuration.TotalMilliseconds / 3)
                {
                    return;
                }

                await RenewCoreAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _RegistrationGate.Release();
            }
        }

        private async Task RenewAsync(CancellationToken cancellationToken)
        {
            await _RegistrationGate.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                if (!Volatile.Read(ref _Registered))
                {
                    await Store.RegisterInstanceAsync(InstanceId, EffectiveLeaseDuration, _BreakHandler, cancellationToken).ConfigureAwait(false);
                    Interlocked.Exchange(ref _LastRenewalTicks, Environment.TickCount64);
                    Volatile.Write(ref _Registered, true);
                    return;
                }

                await RenewCoreAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _RegistrationGate.Release();
            }
        }

        private async Task RenewCoreAsync(CancellationToken cancellationToken)
        {
            if (await Store.RenewInstanceAsync(InstanceId, cancellationToken).ConfigureAwait(false))
            {
                Interlocked.Exchange(ref _LastRenewalTicks, Environment.TickCount64);
                return;
            }

            // The store already released this instance's state: its opens no longer conflict with anyone, so every
            // connection must go. Register again so that new connections work.
            OpenCifsServerTelemetry.RecordInstanceFenced();
            _Fenced.Cancel();
            LocalOpens.Clear();
            await Store.RegisterInstanceAsync(InstanceId, EffectiveLeaseDuration, _BreakHandler, cancellationToken).ConfigureAwait(false);
            Interlocked.Exchange(ref _LastRenewalTicks, Environment.TickCount64);
            // Connections accepted until here are tied to the canceled token. When registering fails the next renewal is
            // refused too and comes back here.
            Volatile.Write(ref _Fenced, new CancellationTokenSource());
        }

        /// <summary>
        /// A private store has no other instance to protect, so its registration is not allowed to lapse while the
        /// instance is idle.
        /// </summary>
        private TimeSpan EffectiveLeaseDuration
        {
            get
            {
                return _PrivateStore ? PrivateStoreLeaseDuration : InstanceLeaseDuration;
            }
        }

        private async Task UnregisterAsync()
        {
            await _RegistrationGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {
                if (!Volatile.Read(ref _Registered))
                {
                    return;
                }

                Volatile.Write(ref _Registered, false);

                try
                {
                    await Store.UnregisterInstanceAsync(InstanceId, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                }
            }
            finally
            {
                _RegistrationGate.Release();
            }
        }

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

        private sealed class LocalVolumeId
        {
            public LocalVolumeId(string value)
            {
                Value = value;
            }

            public string Value { get; }
        }

        private sealed class BreakHandler : IOpenCifsSharedStateBreakHandler
        {
            public BreakHandler(OpenCifsServerSharedState owner)
            {
                _Owner = owner;
            }

            public async Task<OpenCifsSharedBreakResult> HandleBreakAsync(OpenCifsSharedBreakRequest request, CancellationToken cancellationToken)
            {
                ArgumentNullException.ThrowIfNull(request);

                if (_Owner.LocalOpens.TryGetValue(request.TargetOpenId, out Func<OpenCifsSharedBreakRequest, CancellationToken, Task<OpenCifsSharedBreakResult>>? handler))
                {
                    return await handler(request, cancellationToken).ConfigureAwait(false);
                }

                // The store lists an open this instance no longer has (it closed meanwhile, or the instance restarted
                // under the same identifier): drop it so it stops conflicting.
                await _Owner.UpdateFileStateAsync(
                    request.File,
                    state => state.FindOpen(request.TargetOpenId) == null ? null : state.WithoutOpen(request.TargetOpenId),
                    cancellationToken).ConfigureAwait(false);
                return new OpenCifsSharedBreakResult(request.TargetOpenId, OpenCifsSharedBreakOutcome.OpenClosed, Smb2LeaseState.None);
            }

            private readonly OpenCifsServerSharedState _Owner;
        }
    }
}
