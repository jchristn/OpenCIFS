namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// Everything an <see cref="IOpenCifsSharedStateStore" /> keeps about one file: its opens (share modes, oplocks and
    /// leases), its byte-range locks, and whether it is delete-pending, plus a version that changes on every update.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Instances are immutable and safe to share between threads. The server reads a state, decides what to do with the
    /// [MS-FSA] rules, and writes the result back with
    /// <see cref="IOpenCifsSharedStateStore.TryReplaceFileStateAsync" />, which succeeds only when the version is still
    /// the one it read (optimistic concurrency). The <c>With</c> methods keep <see cref="Version" />; the store assigns
    /// the next version when it stores a replacement.
    /// </para>
    /// <para>
    /// A file nobody has open has an empty state: no opens, no locks, not delete-pending, version 0 or the last version
    /// the store assigned.
    /// </para>
    /// </remarks>
    public sealed class OpenCifsSharedFileState
    {
        /// <summary>
        /// Initialize a file state.
        /// </summary>
        /// <param name="key">File the state describes.</param>
        /// <param name="version">Version, assigned by the store; 0 for a file the store has never seen.</param>
        /// <param name="opens">Opens of the file. Copied.</param>
        /// <param name="locks">Byte-range locks held on the file. Copied.</param>
        /// <param name="isDeletePending">Whether the file is delete-pending ([MS-FSA] 2.1.5.4, 2.1.5.15.3).</param>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="version" /> is negative.</exception>
        public OpenCifsSharedFileState(
            OpenCifsSharedFileKey key,
            long version,
            IReadOnlyList<OpenCifsSharedOpen> opens,
            IReadOnlyList<OpenCifsSharedByteRangeLock> locks,
            bool isDeletePending)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(opens);
            ArgumentNullException.ThrowIfNull(locks);

            if (version < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(version), "Version cannot be negative.");
            }

            Key = key;
            Version = version;
            Opens = Copy(opens);
            Locks = Copy(locks);
            IsDeletePending = isDeletePending;
        }

        private OpenCifsSharedFileState(OpenCifsSharedFileKey key, long version, OpenCifsSharedOpen[] opens, OpenCifsSharedByteRangeLock[] locks, bool isDeletePending, bool trusted)
        {
            Key = key;
            Version = version;
            Opens = opens;
            Locks = locks;
            IsDeletePending = isDeletePending;
        }

        /// <summary>
        /// File the state describes.
        /// </summary>
        public OpenCifsSharedFileKey Key { get; }

        /// <summary>
        /// Version assigned by the store. Never negative.
        /// </summary>
        public long Version { get; }

        /// <summary>
        /// Opens of the file. Never null.
        /// </summary>
        public IReadOnlyList<OpenCifsSharedOpen> Opens { get; }

        /// <summary>
        /// Byte-range locks held on the file. Never null.
        /// </summary>
        public IReadOnlyList<OpenCifsSharedByteRangeLock> Locks { get; }

        /// <summary>
        /// Whether the file is delete-pending.
        /// </summary>
        public bool IsDeletePending { get; }

        /// <summary>
        /// Whether the state holds nothing: no opens, no locks, not delete-pending. A store may discard empty states.
        /// </summary>
        public bool IsEmpty
        {
            get
            {
                return Opens.Count == 0 && Locks.Count == 0 && !IsDeletePending;
            }
        }

        /// <summary>
        /// Create the empty state of a file.
        /// </summary>
        /// <param name="key">File.</param>
        /// <param name="version">Version to report.</param>
        /// <returns>Empty state.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="key" /> is null.</exception>
        public static OpenCifsSharedFileState CreateEmpty(OpenCifsSharedFileKey key, long version)
        {
            ArgumentNullException.ThrowIfNull(key);
            return new OpenCifsSharedFileState(key, Math.Max(0, version), Array.Empty<OpenCifsSharedOpen>(), Array.Empty<OpenCifsSharedByteRangeLock>(), false, trusted: true);
        }

        /// <summary>
        /// Find an open by identifier.
        /// </summary>
        /// <param name="openId">Open identifier.</param>
        /// <returns>The open, or <c>null</c>.</returns>
        public OpenCifsSharedOpen? FindOpen(string openId)
        {
            for (int index = 0; index < Opens.Count; index++)
            {
                if (string.Equals(Opens[index].OpenId, openId, StringComparison.Ordinal))
                {
                    return Opens[index];
                }
            }

            return null;
        }

        /// <summary>
        /// Return a copy that contains <paramref name="open" />, replacing an open with the same identifier.
        /// </summary>
        /// <param name="open">Open to add or replace.</param>
        /// <returns>Modified copy with the same version.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="open" /> is null.</exception>
        public OpenCifsSharedFileState WithOpen(OpenCifsSharedOpen open)
        {
            ArgumentNullException.ThrowIfNull(open);
            List<OpenCifsSharedOpen> opens = new List<OpenCifsSharedOpen>(Opens.Count + 1);
            bool replaced = false;

            for (int index = 0; index < Opens.Count; index++)
            {
                if (string.Equals(Opens[index].OpenId, open.OpenId, StringComparison.Ordinal))
                {
                    opens.Add(open);
                    replaced = true;
                }
                else
                {
                    opens.Add(Opens[index]);
                }
            }

            if (!replaced)
            {
                opens.Add(open);
            }

            return new OpenCifsSharedFileState(Key, Version, opens.ToArray(), (OpenCifsSharedByteRangeLock[])Locks, IsDeletePending, trusted: true);
        }

        /// <summary>
        /// Return a copy without the open <paramref name="openId" /> and without the locks it held.
        /// </summary>
        /// <param name="openId">Open identifier.</param>
        /// <returns>Modified copy with the same version.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="openId" /> is null.</exception>
        public OpenCifsSharedFileState WithoutOpen(string openId)
        {
            ArgumentNullException.ThrowIfNull(openId);
            List<OpenCifsSharedOpen> opens = new List<OpenCifsSharedOpen>(Opens.Count);

            for (int index = 0; index < Opens.Count; index++)
            {
                if (!string.Equals(Opens[index].OpenId, openId, StringComparison.Ordinal))
                {
                    opens.Add(Opens[index]);
                }
            }

            List<OpenCifsSharedByteRangeLock> locks = new List<OpenCifsSharedByteRangeLock>(Locks.Count);

            for (int index = 0; index < Locks.Count; index++)
            {
                if (!string.Equals(Locks[index].OwnerOpenId, openId, StringComparison.Ordinal))
                {
                    locks.Add(Locks[index]);
                }
            }

            return new OpenCifsSharedFileState(Key, Version, opens.ToArray(), locks.ToArray(), IsDeletePending, trusted: true);
        }

        /// <summary>
        /// Return a copy without every open and lock owned by <paramref name="instanceId" />.
        /// </summary>
        /// <param name="instanceId">Instance identifier.</param>
        /// <returns>Modified copy with the same version.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="instanceId" /> is null.</exception>
        public OpenCifsSharedFileState WithoutInstance(string instanceId)
        {
            ArgumentNullException.ThrowIfNull(instanceId);
            HashSet<string> removedOpenIds = new HashSet<string>(StringComparer.Ordinal);
            List<OpenCifsSharedOpen> opens = new List<OpenCifsSharedOpen>(Opens.Count);

            for (int index = 0; index < Opens.Count; index++)
            {
                if (string.Equals(Opens[index].InstanceId, instanceId, StringComparison.Ordinal))
                {
                    removedOpenIds.Add(Opens[index].OpenId);
                }
                else
                {
                    opens.Add(Opens[index]);
                }
            }

            List<OpenCifsSharedByteRangeLock> locks = new List<OpenCifsSharedByteRangeLock>(Locks.Count);

            for (int index = 0; index < Locks.Count; index++)
            {
                if (!removedOpenIds.Contains(Locks[index].OwnerOpenId))
                {
                    locks.Add(Locks[index]);
                }
            }

            // A delete-pending file whose last open belonged to the failed instance is no longer delete-pending: the
            // delete on last close ([MS-FSA] 2.1.5.4) cannot run, and the file must not stay unopenable forever.
            bool deletePending = IsDeletePending && opens.Count != 0;
            return new OpenCifsSharedFileState(Key, Version, opens.ToArray(), locks.ToArray(), deletePending, trusted: true);
        }

        /// <summary>
        /// Return a copy with a different lock list.
        /// </summary>
        /// <param name="locks">Locks. Copied.</param>
        /// <returns>Modified copy with the same version.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="locks" /> is null.</exception>
        public OpenCifsSharedFileState WithLocks(IReadOnlyList<OpenCifsSharedByteRangeLock> locks)
        {
            ArgumentNullException.ThrowIfNull(locks);
            return new OpenCifsSharedFileState(Key, Version, (OpenCifsSharedOpen[])Opens, Copy(locks), IsDeletePending, trusted: true);
        }

        /// <summary>
        /// Return a copy with a different delete-pending flag.
        /// </summary>
        /// <param name="isDeletePending">Delete-pending flag.</param>
        /// <returns>Modified copy with the same version.</returns>
        public OpenCifsSharedFileState WithDeletePending(bool isDeletePending)
        {
            return new OpenCifsSharedFileState(Key, Version, (OpenCifsSharedOpen[])Opens, (OpenCifsSharedByteRangeLock[])Locks, isDeletePending, trusted: true);
        }

        /// <summary>
        /// Return a copy with a different version. Stores use this to stamp a replacement.
        /// </summary>
        /// <param name="version">New version. Not negative.</param>
        /// <returns>Modified copy.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="version" /> is negative.</exception>
        public OpenCifsSharedFileState WithVersion(long version)
        {
            if (version < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(version), "Version cannot be negative.");
            }

            return new OpenCifsSharedFileState(Key, version, (OpenCifsSharedOpen[])Opens, (OpenCifsSharedByteRangeLock[])Locks, IsDeletePending, trusted: true);
        }

        private static T[] Copy<T>(IReadOnlyList<T> source)
        {
            T[] copy = new T[source.Count];

            for (int index = 0; index < source.Count; index++)
            {
                if (source[index] == null)
                {
                    throw new ArgumentException("The list cannot contain null entries.", nameof(source));
                }

                copy[index] = source[index];
            }

            return copy;
        }
    }
}
