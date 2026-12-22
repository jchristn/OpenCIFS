namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// In-process <see cref="IOpenCifsSharedStateStore" />. It is the default: every server instance that is not given
    /// a store creates its own, which keeps share modes, locks, oplocks, and leases inside that instance. Give one
    /// instance of this class to several server instances in the same process to make them conflict with each other.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Instance leases are checked on every call: the state of an instance whose lease lapsed is released before the
    /// call is answered, and waiters on the affected files are woken.
    /// </para>
    /// <para>Thread safety: every member is thread-safe. State is held under one internal lock that is never held
    /// while a break handler runs.</para>
    /// </remarks>
    public sealed class OpenCifsInMemorySharedStateStore : IOpenCifsSharedStateStore
    {
        /// <summary>
        /// Initialize an empty store.
        /// </summary>
        /// <param name="timeProvider">Clock for instance leases; <c>null</c> for <see cref="TimeProvider.System" />.</param>
        public OpenCifsInMemorySharedStateStore(TimeProvider? timeProvider = null)
        {
            _TimeProvider = timeProvider ?? TimeProvider.System;
        }

        /// <summary>
        /// Number of files that currently have state (opens, locks, or delete-pending). For diagnostics.
        /// </summary>
        public int FileCount
        {
            get
            {
                lock (_Sync)
                {
                    return _Files.Count;
                }
            }
        }

        /// <inheritdoc />
        public Task RegisterInstanceAsync(string instanceId, TimeSpan leaseDuration, IOpenCifsSharedStateBreakHandler breakHandler, CancellationToken cancellationToken)
        {
            OpenCifsSharedOpen.ValidateIdentifier(instanceId, nameof(instanceId));
            ArgumentNullException.ThrowIfNull(breakHandler);

            if (leaseDuration <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(leaseDuration), "LeaseDuration must be positive.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();

            lock (_Sync)
            {
                DateTimeOffset now = _TimeProvider.GetUtcNow();
                ExpireInstances_NoLock(now, null, wake);
                _Instances[instanceId] = new InstanceEntry(breakHandler, leaseDuration, now + leaseDuration);
            }

            Wake(wake);
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<bool> RenewInstanceAsync(string instanceId, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(instanceId);
            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();
            bool renewed;

            lock (_Sync)
            {
                DateTimeOffset now = _TimeProvider.GetUtcNow();
                ExpireInstances_NoLock(now, null, wake);

                if (_Instances.TryGetValue(instanceId, out InstanceEntry? entry) && !entry.IsExpired)
                {
                    entry.ExpiresAt = now + entry.LeaseDuration;
                    renewed = true;
                }
                else
                {
                    renewed = false;
                }
            }

            Wake(wake);
            return Task.FromResult(renewed);
        }

        /// <inheritdoc />
        public Task UnregisterInstanceAsync(string instanceId, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(instanceId);
            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();

            lock (_Sync)
            {
                _Instances.Remove(instanceId);
                ReleaseInstance_NoLock(instanceId, wake);
            }

            Wake(wake);
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public Task<IReadOnlyList<string>> ExpireInstancesAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();
            List<string> expired = new List<string>();

            lock (_Sync)
            {
                ExpireInstances_NoLock(_TimeProvider.GetUtcNow(), expired, wake);
            }

            Wake(wake);
            return Task.FromResult<IReadOnlyList<string>>(expired);
        }

        /// <inheritdoc />
        public Task<OpenCifsSharedFileState> GetFileStateAsync(OpenCifsSharedFileKey file, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(file);
            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();
            OpenCifsSharedFileState state;

            lock (_Sync)
            {
                ExpireInstances_NoLock(_TimeProvider.GetUtcNow(), null, wake);
                state = _Files.TryGetValue(file, out OpenCifsSharedFileState? existing)
                    ? existing
                    : OpenCifsSharedFileState.CreateEmpty(file, 0);
            }

            Wake(wake);
            return Task.FromResult(state);
        }

        /// <inheritdoc />
        public Task<bool> TryReplaceFileStateAsync(OpenCifsSharedFileState expected, OpenCifsSharedFileState replacement, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(expected);
            ArgumentNullException.ThrowIfNull(replacement);

            if (!expected.Key.Equals(replacement.Key))
            {
                throw new ArgumentException("The expected and replacement states must describe the same file.", nameof(replacement));
            }

            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();
            bool replaced = false;

            lock (_Sync)
            {
                ExpireInstances_NoLock(_TimeProvider.GetUtcNow(), null, wake);
                long currentVersion = _Files.TryGetValue(expected.Key, out OpenCifsSharedFileState? current) ? current.Version : 0;

                if (currentVersion == expected.Version)
                {
                    // Opens of an instance that is not live cannot be added: a fenced instance must re-register first.
                    for (int index = 0; index < replacement.Opens.Count; index++)
                    {
                        string ownerId = replacement.Opens[index].InstanceId;

                        if (!_Instances.TryGetValue(ownerId, out InstanceEntry? owner) || owner.IsExpired)
                        {
                            if (expected.FindOpen(replacement.Opens[index].OpenId) == null)
                            {
                                Wake(wake);
                                throw new InvalidOperationException("Instance '" + ownerId + "' is not registered with the shared-state store or its lease expired.");
                            }
                        }
                    }

                    StoreState_NoLock(replacement, wake);
                    replaced = true;
                }
            }

            Wake(wake);
            return Task.FromResult(replaced);
        }

        /// <inheritdoc />
        public async Task WaitForFileStateChangeAsync(OpenCifsSharedFileKey file, long version, TimeSpan maximumWait, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(file);

            if (maximumWait <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(maximumWait), "MaximumWait must be positive.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            Task waitTask;

            lock (_Sync)
            {
                long currentVersion = _Files.TryGetValue(file, out OpenCifsSharedFileState? current) ? current.Version : 0;

                if (currentVersion != version)
                {
                    return;
                }

                if (!_Waiters.TryGetValue(file, out TaskCompletionSource<bool>? waiter))
                {
                    waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _Waiters[file] = waiter;
                }

                waitTask = waiter.Task;
            }

            using (CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeout.CancelAfter(maximumWait);

                try
                {
                    await waitTask.WaitAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    // The maximum wait passed; the caller reads the state again.
                }
            }

            // An expired instance's state is released on the next call; make sure a waiter for its lock sees that.
            await ExpireInstancesAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc />
        public async Task<OpenCifsSharedBreakResult> SendBreakAsync(OpenCifsSharedBreakRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();
            List<TaskCompletionSource<bool>> wake = new List<TaskCompletionSource<bool>>();
            IOpenCifsSharedStateBreakHandler? handler = null;

            lock (_Sync)
            {
                ExpireInstances_NoLock(_TimeProvider.GetUtcNow(), null, wake);

                if (_Instances.TryGetValue(request.TargetInstanceId, out InstanceEntry? entry) && !entry.IsExpired)
                {
                    handler = entry.Handler;
                }
            }

            Wake(wake);

            if (handler == null)
            {
                return new OpenCifsSharedBreakResult(request.TargetOpenId, OpenCifsSharedBreakOutcome.InstanceUnavailable, Smb2LeaseState.None);
            }

            return await handler.HandleBreakAsync(request, cancellationToken).ConfigureAwait(false);
        }

        private readonly object _Sync = new object();
        private readonly Dictionary<OpenCifsSharedFileKey, OpenCifsSharedFileState> _Files = new Dictionary<OpenCifsSharedFileKey, OpenCifsSharedFileState>();
        private readonly Dictionary<OpenCifsSharedFileKey, TaskCompletionSource<bool>> _Waiters = new Dictionary<OpenCifsSharedFileKey, TaskCompletionSource<bool>>();
        private readonly Dictionary<string, InstanceEntry> _Instances = new Dictionary<string, InstanceEntry>(StringComparer.Ordinal);
        private readonly TimeProvider _TimeProvider;
        private long _NextVersion = 1;

        private void StoreState_NoLock(OpenCifsSharedFileState state, List<TaskCompletionSource<bool>> wake)
        {
            if (state.IsEmpty)
            {
                _Files.Remove(state.Key);
            }
            else
            {
                _Files[state.Key] = state.WithVersion(_NextVersion++);
            }

            if (_Waiters.TryGetValue(state.Key, out TaskCompletionSource<bool>? waiter))
            {
                _Waiters.Remove(state.Key);
                wake.Add(waiter);
            }
        }

        private void ExpireInstances_NoLock(DateTimeOffset now, List<string>? expiredIds, List<TaskCompletionSource<bool>> wake)
        {
            List<string>? newlyExpired = null;

            foreach (KeyValuePair<string, InstanceEntry> pair in _Instances)
            {
                if (!pair.Value.IsExpired && pair.Value.ExpiresAt <= now)
                {
                    newlyExpired ??= new List<string>();
                    newlyExpired.Add(pair.Key);
                }
            }

            if (newlyExpired == null)
            {
                return;
            }

            for (int index = 0; index < newlyExpired.Count; index++)
            {
                _Instances[newlyExpired[index]].IsExpired = true;
                ReleaseInstance_NoLock(newlyExpired[index], wake);
                expiredIds?.Add(newlyExpired[index]);
            }
        }

        private void ReleaseInstance_NoLock(string instanceId, List<TaskCompletionSource<bool>> wake)
        {
            List<OpenCifsSharedFileState> affected = new List<OpenCifsSharedFileState>();

            foreach (OpenCifsSharedFileState state in _Files.Values)
            {
                for (int index = 0; index < state.Opens.Count; index++)
                {
                    if (string.Equals(state.Opens[index].InstanceId, instanceId, StringComparison.Ordinal))
                    {
                        affected.Add(state);
                        break;
                    }
                }
            }

            for (int index = 0; index < affected.Count; index++)
            {
                StoreState_NoLock(affected[index].WithoutInstance(instanceId), wake);
            }
        }

        private static void Wake(List<TaskCompletionSource<bool>> wake)
        {
            for (int index = 0; index < wake.Count; index++)
            {
                wake[index].TrySetResult(true);
            }
        }

        private sealed class InstanceEntry
        {
            public InstanceEntry(IOpenCifsSharedStateBreakHandler handler, TimeSpan leaseDuration, DateTimeOffset expiresAt)
            {
                Handler = handler;
                LeaseDuration = leaseDuration;
                ExpiresAt = expiresAt;
            }

            public IOpenCifsSharedStateBreakHandler Handler { get; }

            public TimeSpan LeaseDuration { get; }

            public DateTimeOffset ExpiresAt { get; set; }

            public bool IsExpired { get; set; }
        }
    }
}
