namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        private const uint ReadControlAccess = 0x00020000U;
        private const uint SynchronizeAccess = 0x00100000U;

        private const Smb2LeaseState AllCaching = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;

        private static readonly TimeSpan _LockWaitSlice = TimeSpan.FromSeconds(30);

        private volatile bool _TransportDisconnected;

        /// <summary>
        /// Identifier of an open in the shared-state store: the instance identifier and the persistent file ID.
        /// </summary>
        /// <summary>
        /// The open a request names, when its requests run one at a time through the open's gate: file and directory
        /// opens do, named-pipe opens (whose reads can wait for a write on the same open) do not.
        /// </summary>
        private ServerOpenRecord? FindGatedOpen(ulong sessionId, uint treeId, ulong persistentFileId, ulong volatileFileId)
        {
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) ||
                !TryGetOpen(sessionRecord, treeId, persistentFileId, volatileFileId, out ServerOpenRecord? openRecord) ||
                openRecord == null ||
                openRecord.IsNamedPipeEndpoint)
            {
                return null;
            }

            return openRecord;
        }

        private static async Task EnterOpenGateAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            OpenCifsServerTelemetry.LockWaiting.Add(1);

            try
            {
                await openRecord.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                OpenCifsServerTelemetry.LockWaiting.Add(-1);
            }
        }

        private string CreateSharedOpenId(ulong persistentFileId)
        {
            return _SharedState.InstanceId + ":" + persistentFileId.ToString("X16", System.Globalization.CultureInfo.InvariantCulture);
        }

        private OpenCifsSharedOpen BuildSharedOpen(ServerOpenRecord openRecord, bool isDetached)
        {
            Smb2OplockLevel oplockLevel;
            Smb2LeaseState leaseState = Smb2LeaseState.None;
            Guid? leaseKey = null;
            OpenCifsServerLeaseRecord? leaseRecord = openRecord.LeaseRecord;

            lock (openRecord.CachingSync)
            {
                oplockLevel = openRecord.GrantedOplockLevel;
            }

            if (leaseRecord != null)
            {
                lock (leaseRecord)
                {
                    leaseState = leaseRecord.LeaseState;
                }

                leaseKey = leaseRecord.LeaseKeyGuid;
                oplockLevel = Smb2OplockLevel.Lease;
            }

            return new OpenCifsSharedOpen(
                openRecord.SharedOpenId,
                _SharedState.InstanceId,
                openRecord.GrantedAccess,
                openRecord.ShareAccess,
                openRecord.IsDirectory,
                oplockLevel,
                leaseRecord?.ClientGuid ?? _NegotiatedClientGuid,
                leaseKey,
                leaseState,
                isBreaking: false,
                isDetached);
        }

        private void RegisterLocalOpen(ServerOpenRecord openRecord)
        {
            _SharedState.LocalOpens[openRecord.SharedOpenId] = (request, cancellationToken) => HandleLocalOpenBreakAsync(openRecord, request, cancellationToken);
        }

        private void RegisterDetachedOpen(OpenCifsServerDurableOpenRecord durableOpenRecord)
        {
            _SharedState.LocalOpens[durableOpenRecord.SharedOpenId] = (request, cancellationToken) => HandleDetachedOpenBreakAsync(durableOpenRecord, request, cancellationToken);
        }

        private void UnregisterLocalOpen(string openId)
        {
            if (openId.Length != 0)
            {
                _SharedState.LocalOpens.TryRemove(openId, out _);
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.1.2.2: whether an open asking for <paramref name="desiredAccess" /> and sharing
        /// <paramref name="shareAccess" /> conflicts with an open recorded for the file.
        /// </summary>
        private static bool HasSharingConflict(OpenCifsSharedFileState state, string selfOpenId, uint desiredAccess, uint shareAccess)
        {
            bool requestRead = CanReadData(desiredAccess) || (desiredAccess & (FileExecute | GenericExecute)) != 0;
            bool requestWrite = CanWriteData(desiredAccess);
            bool requestDelete = CanDelete(desiredAccess);

            // Only FILE_READ_DATA, FILE_EXECUTE, FILE_WRITE_DATA, FILE_APPEND_DATA and DELETE take part; an open holding
            // only attribute or control access never conflicts.
            if (!requestRead && !requestWrite && !requestDelete)
            {
                return false;
            }

            for (int index = 0; index < state.Opens.Count; index++)
            {
                OpenCifsSharedOpen existing = state.Opens[index];

                if (string.Equals(existing.OpenId, selfOpenId, StringComparison.Ordinal))
                {
                    continue;
                }

                if (IsShareAccessConflict(requestRead, requestWrite, requestDelete, shareAccess, existing.ShareAccess, existing.HasReadAccess, existing.HasWriteAccess, existing.HasDeleteAccess))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12, case OPEN: the caching an open of the file takes away from <paramref name="holder" />.
        /// </summary>
        private static Smb2LeaseState GetOpenBreakMask(uint desiredAccess, Smb2CreateDisposition disposition, OpenCifsSharedOpen holder)
        {
            bool leaseOrNone = holder.OplockLevel == Smb2OplockLevel.Lease;
            uint attributeAccess = FileReadAttributes | FileWriteAttributes | SynchronizeAccess;

            // [MS-FSA] 2.1.5.1.2: overwriting or superseding adds FILE_WRITE_DATA (or DELETE) to the access the open
            // requests, so it is never an attribute-only open.
            if (disposition == Smb2CreateDisposition.Supersede ||
                disposition == Smb2CreateDisposition.Overwrite ||
                disposition == Smb2CreateDisposition.OverwriteIf)
            {
                return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
            }

            if (leaseOrNone && (desiredAccess & ~(attributeAccess | ReadControlAccess)) == 0)
            {
                return Smb2LeaseState.None;
            }

            if (!leaseOrNone && (desiredAccess & ~attributeAccess) == 0)
            {
                return Smb2LeaseState.None;
            }

            if (disposition == Smb2CreateDisposition.Supersede ||
                disposition == Smb2CreateDisposition.Overwrite ||
                disposition == Smb2CreateDisposition.OverwriteIf)
            {
                return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
            }

            return Smb2LeaseState.WriteCaching;
        }

        /// <summary>
        /// Oplock level that remains after a break that takes <paramref name="mask" /> away ([MS-FSA] 2.1.4.12): read
        /// caching lost leaves nothing; a batch oplock losing handle caching leaves nothing; write caching lost leaves
        /// level II.
        /// </summary>
        private static Smb2OplockLevel ComputeOplockAfterBreak(Smb2OplockLevel current, Smb2LeaseState mask)
        {
            switch (current)
            {
                case Smb2OplockLevel.LevelII:
                    return (mask & Smb2LeaseState.ReadCaching) != 0 ? Smb2OplockLevel.None : current;
                case Smb2OplockLevel.Exclusive:
                    if ((mask & Smb2LeaseState.ReadCaching) != 0)
                    {
                        return Smb2OplockLevel.None;
                    }

                    return (mask & Smb2LeaseState.WriteCaching) != 0 ? Smb2OplockLevel.LevelII : current;
                case Smb2OplockLevel.Batch:
                    if ((mask & (Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching)) != 0)
                    {
                        return Smb2OplockLevel.None;
                    }

                    return (mask & Smb2LeaseState.WriteCaching) != 0 ? Smb2OplockLevel.LevelII : current;
                default:
                    return current;
            }
        }

        /// <summary>
        /// Lease state that remains after a break that takes <paramref name="mask" /> away. [MS-SMB2] 3.3.4.7 allows
        /// only NONE, R, RW, and RH as new states, so a state without read caching becomes NONE.
        /// </summary>
        private static Smb2LeaseState ComputeLeaseAfterBreak(Smb2LeaseState current, Smb2LeaseState mask)
        {
            Smb2LeaseState remaining = NormalizeLeaseState(current) & ~mask;
            return (remaining & Smb2LeaseState.ReadCaching) == 0 ? Smb2LeaseState.None : remaining;
        }

        private static Smb2LeaseState GetOplockCaching(Smb2OplockLevel level)
        {
            switch (level)
            {
                case Smb2OplockLevel.Batch:
                    return AllCaching;
                case Smb2OplockLevel.Exclusive:
                    return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
                case Smb2OplockLevel.LevelII:
                    return Smb2LeaseState.ReadCaching;
                default:
                    return Smb2LeaseState.None;
            }
        }

        /// <summary>
        /// Reserve an open in the shared-state store: break batch oplocks, check sharing (breaking handle caching on a
        /// violation and checking again), break the caching the open conflicts with, decide the oplock or lease grant,
        /// and record the open ([MS-FSA] 2.1.5.1.2, 2.1.4.12; [MS-SMB2] 3.3.5.9 "Oplock Acquisition").
        /// </summary>
        private async Task<NtStatus> ReserveSharedOpenAsync(
            ServerOpenRecord openRecord,
            OpenCifsSharedFileKey key,
            Smb2CreateDisposition disposition,
            Smb2OplockLevel requestedOplockLevel,
            Smb2LeaseState requestedLeaseState,
            bool allowBreaks,
            CancellationToken cancellationToken)
        {
            bool handleBreakDone = false;
            OpenCifsSharedOpen requester = BuildSharedOpen(openRecord, isDetached: false);

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(key, cancellationToken).ConfigureAwait(false);

                if (state.IsDeletePending)
                {
                    return NtStatus.DeletePending;
                }

                if (allowBreaks &&
                    await BreakHoldersAsync(
                        state,
                        requester,
                        holder => holder.OplockLevel == Smb2OplockLevel.Batch ? GetOpenBreakMask(openRecord.GrantedAccess, disposition, holder) : Smb2LeaseState.None,
                        cancellationToken).ConfigureAwait(false))
                {
                    continue;
                }

                if (HasSharingConflict(state, openRecord.SharedOpenId, openRecord.GrantedAccess, openRecord.ShareAccess))
                {
                    // [MS-FSA] 2.1.5.1.2: on a sharing violation, opens holding handle caching are broken (OPEN_BREAK_H)
                    // and the check runs once more.
                    if (allowBreaks && !handleBreakDone)
                    {
                        handleBreakDone = true;

                        if (await BreakHoldersAsync(state, requester, holder => Smb2LeaseState.HandleCaching, cancellationToken).ConfigureAwait(false))
                        {
                            continue;
                        }
                    }

                    return NtStatus.SharingViolation;
                }

                if (allowBreaks &&
                    await BreakHoldersAsync(
                        state,
                        requester,
                        holder => GetOpenBreakMask(openRecord.GrantedAccess, disposition, holder),
                        cancellationToken).ConfigureAwait(false))
                {
                    continue;
                }

                DecideCreateGrant(openRecord, state, requester, requestedOplockLevel, requestedLeaseState);
                OpenCifsSharedOpen entry = BuildSharedOpen(openRecord, isDetached: false);

                OpenCifsSharedFileState replacement = WithLeaseSiblings(state.WithOpen(entry), entry);

                if (await _SharedState.Store.TryReplaceFileStateAsync(state, replacement, cancellationToken).ConfigureAwait(false))
                {
                    openRecord.FileKey = key;
                    return NtStatus.Success;
                }
            }
        }

        /// <summary>
        /// Give every other open of the same lease the lease state of <paramref name="entry" />, since a lease is one
        /// caching state shared by all of its opens ([MS-SMB2] 3.3.1.4).
        /// </summary>
        private static OpenCifsSharedFileState WithLeaseSiblings(OpenCifsSharedFileState state, OpenCifsSharedOpen entry)
        {
            if (entry.OplockLevel != Smb2OplockLevel.Lease)
            {
                return state;
            }

            OpenCifsSharedFileState result = state;

            for (int index = 0; index < state.Opens.Count; index++)
            {
                OpenCifsSharedOpen sibling = state.Opens[index];

                if (!string.Equals(sibling.OpenId, entry.OpenId, StringComparison.Ordinal) &&
                    sibling.SharesLeaseWith(entry) &&
                    sibling.LeaseState != entry.LeaseState)
                {
                    result = result.WithOpen(sibling.WithCaching(Smb2OplockLevel.Lease, entry.LeaseState, isBreaking: false));
                }
            }

            return result;
        }

        /// <summary>
        /// Grant rules of [MS-FSA] 2.1.5.18 and [MS-SMB2] 3.3.5.9, applied after the conflicting caching was broken.
        /// <list type="bullet">
        /// <item>An exclusive or batch oplock, or a lease with write caching, needs the file to have no other open;
        /// opens sharing the lease, and attribute-only opens (which [MS-FSA] 2.1.4.12 never breaks) that hold no
        /// caching, do not count.</item>
        /// <item>A shared grant (level II, or a lease without write caching) is refused while another open holds write
        /// caching, or handle caching through an oplock, or while the file has byte-range locks; a level II oplock is
        /// also refused while another open holds handle caching, and a lease with handle caching while another open
        /// holds a level II oplock.</item>
        /// <item>An oplock that is not granted falls back to level II, and a new lease drops write caching and then
        /// handle caching until it can be granted ([MS-SMB2] 3.3.5.9 "Oplock Acquisition").</item>
        /// <item>A lease that already has opens is promoted only to a superset of its state and only when that whole
        /// state can be granted; otherwise it keeps its state ([MS-SMB2] 3.3.5.9.8).</item>
        /// </list>
        /// </summary>
        private void DecideCreateGrant(ServerOpenRecord openRecord, OpenCifsSharedFileState state, OpenCifsSharedOpen requester, Smb2OplockLevel requestedOplockLevel, Smb2LeaseState requestedLeaseState)
        {
            bool requesterIsLease = openRecord.LeaseRecord != null;
            bool hasOtherOpens = false;
            bool otherBlocksShared = false;
            bool otherHoldsLevelTwo = false;
            bool otherHoldsHandle = false;

            for (int index = 0; index < state.Opens.Count; index++)
            {
                OpenCifsSharedOpen other = state.Opens[index];

                if (string.Equals(other.OpenId, openRecord.SharedOpenId, StringComparison.Ordinal) || other.SharesLeaseWith(requester))
                {
                    continue;
                }

                Smb2LeaseState otherCaching = other.EffectiveCaching;

                if ((otherCaching & Smb2LeaseState.WriteCaching) != 0 ||
                    (other.OplockLevel != Smb2OplockLevel.Lease && (otherCaching & Smb2LeaseState.HandleCaching) != 0))
                {
                    otherBlocksShared = true;
                }

                if (other.OplockLevel == Smb2OplockLevel.LevelII)
                {
                    otherHoldsLevelTwo = true;
                }

                if ((otherCaching & Smb2LeaseState.HandleCaching) != 0)
                {
                    otherHoldsHandle = true;
                }

                // An attribute-only open does not prevent an exclusive grant unless it holds caching itself.
                if (!IsAttributeOnlyOpen(other.DesiredAccess, requesterIsLease) || otherCaching != Smb2LeaseState.None)
                {
                    hasOtherOpens = true;
                }
            }

            bool hasLocks = state.Locks.Count != 0;
            OpenCifsServerLeaseRecord? leaseRecord = openRecord.LeaseRecord;

            if (leaseRecord != null)
            {
                lock (leaseRecord)
                {
                    if (!leaseRecord.IsBreaking)
                    {
                        Smb2LeaseState existing = leaseRecord.OpenCount > 1 ? NormalizeLeaseState(leaseRecord.LeaseState) : Smb2LeaseState.None;
                        Smb2LeaseState wanted = NormalizeLeaseState(requestedLeaseState);

                        if (openRecord.IsDirectory)
                        {
                            // [MS-FSA] 2.1.5.17: a directory takes only READ_CACHING or READ_CACHING|HANDLE_CACHING;
                            // [MS-SMB2] 3.3.5.9.11 clears SMB2_LEASE_WRITE_CACHING for a directory, and the "Oplock
                            // Acquisition" retry of 3.3.5.9 drops it for any other request.
                            wanted &= ~Smb2LeaseState.WriteCaching;
                        }
                        Smb2LeaseState granted;

                        if ((wanted & existing) != existing || wanted == existing)
                        {
                            granted = existing;
                        }
                        else if (existing != Smb2LeaseState.None)
                        {
                            granted = CanGrantLease(wanted, hasOtherOpens, otherBlocksShared, otherHoldsLevelTwo, hasLocks) ? wanted : existing;
                        }
                        else
                        {
                            granted = wanted;

                            if (!CanGrantLease(granted, hasOtherOpens, otherBlocksShared, otherHoldsLevelTwo, hasLocks))
                            {
                                granted &= ~Smb2LeaseState.WriteCaching;
                            }

                            if (!CanGrantLease(granted, hasOtherOpens, otherBlocksShared, otherHoldsLevelTwo, hasLocks))
                            {
                                granted &= ~Smb2LeaseState.HandleCaching;
                            }

                            if (!CanGrantLease(granted, hasOtherOpens, otherBlocksShared, otherHoldsLevelTwo, hasLocks))
                            {
                                granted = Smb2LeaseState.None;
                            }
                        }

                        // [MS-SMB2] 3.3.5.9.11: a V2 request that changes the lease state increments Lease.Epoch. The
                        // epoch of a version 2 lease counts every state change (2.2.14.2.11), so a V1 request that
                        // promotes it increments it too.
                        if ((openRecord.LeaseRequestIsVersion2 || leaseRecord.Version == 2) && granted != leaseRecord.LeaseState)
                        {
                            leaseRecord.Epoch = unchecked((ushort)(leaseRecord.Epoch + 1));
                        }

                        leaseRecord.LeaseState = granted;
                        leaseRecord.PendingBreakLeaseState = granted;
                    }
                }

                lock (openRecord.CachingSync)
                {
                    openRecord.GrantedOplockLevel = Smb2OplockLevel.Lease;
                    openRecord.PendingOplockBreakLevel = Smb2OplockLevel.Lease;
                }

                return;
            }

            Smb2OplockLevel grantedOplockLevel = Smb2OplockLevel.None;

            if (!openRecord.IsDirectory)
            {
                if ((requestedOplockLevel == Smb2OplockLevel.Batch || requestedOplockLevel == Smb2OplockLevel.Exclusive) && !hasOtherOpens)
                {
                    grantedOplockLevel = requestedOplockLevel;
                }
                else if ((requestedOplockLevel == Smb2OplockLevel.Batch ||
                          requestedOplockLevel == Smb2OplockLevel.Exclusive ||
                          requestedOplockLevel == Smb2OplockLevel.LevelII) &&
                         !otherBlocksShared &&
                         !otherHoldsHandle &&
                         !hasLocks)
                {
                    grantedOplockLevel = Smb2OplockLevel.LevelII;
                }
            }

            lock (openRecord.CachingSync)
            {
                openRecord.GrantedOplockLevel = grantedOplockLevel;
                openRecord.PendingOplockBreakLevel = grantedOplockLevel;
            }
        }

        private static bool CanGrantLease(Smb2LeaseState state, bool hasOtherOpens, bool otherBlocksShared, bool otherHoldsLevelTwo, bool hasLocks)
        {
            // [MS-FSA] 2.1.5.18: R, RW, RH and RWH are the only states a file lease can hold.
            if ((state & Smb2LeaseState.ReadCaching) == 0)
            {
                return false;
            }

            if ((state & Smb2LeaseState.WriteCaching) != 0)
            {
                return !hasOtherOpens;
            }

            if (otherBlocksShared || hasLocks)
            {
                return false;
            }

            return (state & Smb2LeaseState.HandleCaching) == 0 || !otherHoldsLevelTwo;
        }

        /// <summary>
        /// Whether an open's access leaves caching alone ([MS-FSA] 2.1.4.12, case OPEN): attribute and synchronize
        /// access only, and for leases also READ_CONTROL.
        /// </summary>
        private static bool IsAttributeOnlyOpen(uint desiredAccess, bool forLease)
        {
            uint allowed = FileReadAttributes | FileWriteAttributes | SynchronizeAccess | (forLease ? ReadControlAccess : 0U);
            return (desiredAccess & ~allowed) == 0;
        }

        /// <summary>
        /// Break the caching of every open recorded for the file except <paramref name="requester" /> and the opens
        /// sharing its lease, taking away what <paramref name="maskSelector" /> returns for each, and wait for the
        /// breaks to finish.
        /// </summary>
        /// <returns><c>true</c> when at least one break was sent, so the caller must read the state again.</returns>
        private async Task<bool> BreakHoldersAsync(OpenCifsSharedFileState state, OpenCifsSharedOpen? requester, Func<OpenCifsSharedOpen, Smb2LeaseState> maskSelector, CancellationToken cancellationToken)
        {
            bool needsBreak = false;

            for (int index = 0; index < state.Opens.Count && !needsBreak; index++)
            {
                OpenCifsSharedOpen holder = state.Opens[index];

                if (OpenCifsServerSharedState.IsExemptFromBreak(holder, requester))
                {
                    continue;
                }

                needsBreak = (holder.EffectiveCaching & maskSelector(holder)) != 0;
            }

            if (!needsBreak)
            {
                return false;
            }

            // Waiting for an acknowledgment can take the whole break timeout: answer STATUS_PENDING first
            // ([MS-SMB2] 3.3.4.2).
            GoAsync();
            return await _SharedState.BreakHoldersAsync(state, requester, maskSelector, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Break the caching other opens hold that an operation on <paramref name="openRecord" /> conflicts with
        /// ([MS-FSA] 2.1.4.12), then return the state read after the breaks.
        /// </summary>
        private async Task<OpenCifsSharedFileState?> BreakForOperationAsync(ServerOpenRecord openRecord, Smb2LeaseState mask, CancellationToken cancellationToken)
        {
            if (openRecord.FileKey == null)
            {
                return null;
            }

            OpenCifsSharedOpen requester = BuildSharedOpen(openRecord, isDetached: false);

            for (int attempt = 0; ; attempt++)
            {
                OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(openRecord.FileKey, cancellationToken).ConfigureAwait(false);

                if (mask == Smb2LeaseState.None || attempt >= 8)
                {
                    return state;
                }

                if (!await BreakHoldersAsync(state, requester, holder => mask, cancellationToken).ConfigureAwait(false))
                {
                    return state;
                }
            }
        }

        /// <summary>
        /// Owner side of a break of a live open of this host ([MS-SMB2] 3.3.4.6, 3.3.4.7).
        /// </summary>
        private async Task<OpenCifsSharedBreakResult> HandleLocalOpenBreakAsync(ServerOpenRecord openRecord, OpenCifsSharedBreakRequest request, CancellationToken cancellationToken)
        {
            if (openRecord.IsClosed)
            {
                // The open is being closed or detached (its connection was lost) and the break reached it before its
                // handler was switched: let the close or detach finish, then break what it left. A notification to
                // the lost connection would wait for an acknowledgment that cannot come.
                if (await openRecord.Gate.WaitAsync(_SharedState.BreakAcknowledgmentTimeout, cancellationToken).ConfigureAwait(false))
                {
                    openRecord.Gate.Release();
                }

                OpenCifsServerDurableOpenRecord? detached = openRecord.DetachedRecord;

                if (detached != null)
                {
                    return await HandleDetachedOpenBreakAsync(detached, request, cancellationToken).ConfigureAwait(false);
                }

                return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.OpenClosed, Smb2LeaseState.None);
            }

            OpenCifsServerLeaseRecord? leaseRecord = openRecord.LeaseRecord;

            if (leaseRecord != null)
            {
                return await HandleLeaseBreakAsync(openRecord, leaseRecord, request.BreakCaching, cancellationToken).ConfigureAwait(false);
            }

            return await HandleOplockBreakAsync(openRecord, request.BreakCaching, cancellationToken).ConfigureAwait(false);
        }

        private async Task<OpenCifsSharedBreakResult> HandleOplockBreakAsync(ServerOpenRecord openRecord, Smb2LeaseState mask, CancellationToken cancellationToken)
        {
            while (true)
            {
                TaskCompletionSource<bool>? inProgress = null;
                TaskCompletionSource<bool>? started = null;
                Smb2OplockLevel current;
                Smb2OplockLevel newLevel;
                bool lowered = false;
                bool notifyWithoutAcknowledgment = false;

                lock (openRecord.CachingSync)
                {
                    if (openRecord.IsClosed)
                    {
                        return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.OpenClosed, Smb2LeaseState.None);
                    }

                    current = openRecord.GrantedOplockLevel;
                    newLevel = ComputeOplockAfterBreak(current, mask);

                    if (openRecord.IsOplockBreakInProgress)
                    {
                        inProgress = openRecord.OplockBreakCompletion;
                    }
                    else if (newLevel == current)
                    {
                        return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, GetOplockCaching(current));
                    }
                    else if (!openRecord.IsFinalized)
                    {
                        // The CREATE response has not been sent: it reports the lower level instead of a break.
                        openRecord.GrantedOplockLevel = newLevel;
                        openRecord.PendingOplockBreakLevel = newLevel;
                        lowered = true;
                    }
                    else if (current == Smb2OplockLevel.LevelII)
                    {
                        // [MS-FSA] 2.1.5.18.3: a level II break needs no acknowledgment.
                        openRecord.GrantedOplockLevel = newLevel;
                        openRecord.PendingOplockBreakLevel = newLevel;
                        notifyWithoutAcknowledgment = true;
                    }
                    else
                    {
                        started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        openRecord.IsOplockBreakInProgress = true;
                        openRecord.PendingOplockBreakLevel = newLevel;
                        openRecord.OplockBreakCompletion = started;
                    }
                }

                if (inProgress != null)
                {
                    await inProgress.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (lowered)
                {
                    await UpdateSharedOpenAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, GetOplockCaching(newLevel));
                }

                QueueOplockBreakNotification(openRecord, newLevel);

                if (notifyWithoutAcknowledgment || started == null)
                {
                    await UpdateSharedOpenAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.Notified, GetOplockCaching(newLevel));
                }

                bool acknowledged = await WaitForBreakAsync(started, cancellationToken).ConfigureAwait(false);
                Smb2OplockLevel remaining;

                lock (openRecord.CachingSync)
                {
                    if (!acknowledged && openRecord.IsOplockBreakInProgress && ReferenceEquals(openRecord.OplockBreakCompletion, started))
                    {
                        // [MS-SMB2] 3.3.2.1: the acknowledgment timer expired, so the oplock is gone.
                        openRecord.GrantedOplockLevel = Smb2OplockLevel.None;
                        openRecord.PendingOplockBreakLevel = Smb2OplockLevel.None;
                        openRecord.IsOplockBreakInProgress = false;
                        openRecord.OplockBreakCompletion = null;
                    }

                    remaining = openRecord.GrantedOplockLevel;
                }

                started.TrySetResult(acknowledged);
                await UpdateSharedOpenAsync(openRecord, cancellationToken).ConfigureAwait(false);

                if (!acknowledged && openRecord.IsClosed)
                {
                    // The connection was lost during the break and the open is being detached: as for a break that
                    // reaches a detached open (HandleDetachedOpenBreakAsync), the oplock goes with the open.
                    await ReleaseDetachedAfterLostBreakAsync(openRecord, cancellationToken).ConfigureAwait(false);
                    remaining = Smb2OplockLevel.None;
                }

                return new OpenCifsSharedBreakResult(
                    openRecord.SharedOpenId,
                    acknowledged ? OpenCifsSharedBreakOutcome.Acknowledged : OpenCifsSharedBreakOutcome.TimedOut,
                    GetOplockCaching(remaining));
            }
        }

        private async Task<OpenCifsSharedBreakResult> HandleLeaseBreakAsync(ServerOpenRecord openRecord, OpenCifsServerLeaseRecord leaseRecord, Smb2LeaseState mask, CancellationToken cancellationToken)
        {
            while (true)
            {
                TaskCompletionSource<bool>? inProgress = null;
                TaskCompletionSource<bool>? started = null;
                Smb2LeaseState current;
                Smb2LeaseState newState;
                Smb2LeaseState? pendingWithoutWait = null;
                bool mustWait;
                bool lowered = false;

                lock (leaseRecord)
                {
                    if (leaseRecord.OpenCount == 0)
                    {
                        return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.OpenClosed, Smb2LeaseState.None);
                    }

                    current = leaseRecord.LeaseState;
                    newState = ComputeLeaseAfterBreak(current, mask);
                    mustWait = MustWaitForLeaseBreak(current, mask);

                    if (leaseRecord.IsBreaking)
                    {
                        if (!mustWait)
                        {
                            // [MS-FSA] 2.1.4.12, cases (READ_CACHING|HANDLE_CACHING|BREAK_TO_*): an operation that does
                            // not take handle caching away does not wait for a read-handle lease that is breaking.
                            pendingWithoutWait = ComputeLeaseAfterBreak(leaseRecord.PendingBreakLeaseState, mask);
                        }
                        else
                        {
                            inProgress = leaseRecord.BreakCompletion;
                        }
                    }
                    else if (newState == current)
                    {
                        return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, current);
                    }
                    else if (!leaseRecord.IsGranted)
                    {
                        leaseRecord.LeaseState = newState;
                        leaseRecord.PendingBreakLeaseState = newState;
                        lowered = true;
                    }
                    else if (current == Smb2LeaseState.ReadCaching)
                    {
                        // [MS-SMB2] 3.3.4.7: breaking a read-only lease needs no acknowledgment.
                        leaseRecord.LeaseState = newState;
                        leaseRecord.PendingBreakLeaseState = newState;
                    }
                    else
                    {
                        started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        leaseRecord.IsBreaking = true;
                        leaseRecord.PendingBreakLeaseState = newState;
                        leaseRecord.BreakCompletion = started;
                    }
                }

                if (pendingWithoutWait.HasValue)
                {
                    await UpdateSharedLeaseAsync(openRecord, leaseRecord, pendingWithoutWait.Value, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.Notified, pendingWithoutWait.Value);
                }

                if (inProgress != null)
                {
                    if (inProgress.Task.IsCompleted)
                    {
                        // Completed but not yet cleared by its waiter; give it a moment.
                        await Task.Yield();
                    }

                    await inProgress.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (lowered)
                {
                    UpdateLeaseStateForTrackedOpens(leaseRecord);
                    await UpdateSharedLeaseAsync(openRecord, leaseRecord, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, newState);
                }

                ushort newEpoch = 0;

                lock (leaseRecord)
                {
                    // [MS-SMB2] 3.3.4.7: for a version 2 lease NewEpoch is Lease.Epoch + 1 and becomes Lease.Epoch;
                    // otherwise it is zero.
                    if (leaseRecord.Version == 2)
                    {
                        leaseRecord.Epoch = unchecked((ushort)(leaseRecord.Epoch + 1));
                        newEpoch = leaseRecord.Epoch;
                    }
                }

                ServerOpenRecord liveOpen = FindLiveLeaseOpen(leaseRecord) ?? openRecord;
                OpenCifsServerHost notifyHost = liveOpen.OwnerHost;
                ulong notifySessionId = liveOpen.SessionId;
                SelectLeaseBreakConnection(leaseRecord.ClientGuid, ref notifyHost, ref notifySessionId);
                notifyHost.QueueLeaseBreakNotification(notifySessionId, leaseRecord, current, newState, newEpoch, acknowledgmentRequired: started != null);

                if (started != null && openRecord.IsClosed && FindLiveLeaseOpen(leaseRecord) == null)
                {
                    // The open's connection was lost between the check in HandleLocalOpenBreakAsync and the start of
                    // this break, and its close or detach looked for a break to end before this one began. No
                    // connection is left to acknowledge it ([MS-SMB2] 3.3.4.7), so end it now rather than at the
                    // acknowledgment timeout. The detach sets IsClosed before it looks at Lease.Breaking under the
                    // lease lock, and this break set Lease.Breaking under that lock before reading IsClosed, so one of
                    // the two always sees the other.
                    started.TrySetResult(false);
                }

                if (started == null)
                {
                    UpdateLeaseStateForTrackedOpens(leaseRecord);
                    await UpdateSharedLeaseAsync(openRecord, leaseRecord, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.Notified, newState);
                }

                if (!mustWait)
                {
                    // [MS-FSA] 2.1.4.12, case (READ_CACHING|HANDLE_CACHING): the break of a read-handle lease that
                    // keeps handle caching needs an acknowledgment, but the operation that caused it does not wait
                    // for it (NeedToWait stays FALSE). The acknowledgment, or its timer, completes the break later.
                    _ = ObserveBackgroundAsync(CompleteLeaseBreakAsync(openRecord, leaseRecord, started, CancellationToken.None));
                    await UpdateSharedLeaseAsync(openRecord, leaseRecord, newState, cancellationToken).ConfigureAwait(false);
                    return new OpenCifsSharedBreakResult(openRecord.SharedOpenId, OpenCifsSharedBreakOutcome.Notified, newState);
                }

                return await CompleteLeaseBreakAsync(openRecord, leaseRecord, started, cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// After a break that ended unacknowledged because the open's connection was lost: wait for the close or detach
        /// that holds the open's gate, then release the detached durable open it left, if any.
        /// </summary>
        private async Task ReleaseDetachedAfterLostBreakAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (await openRecord.Gate.WaitAsync(_SharedState.BreakAcknowledgmentTimeout, cancellationToken).ConfigureAwait(false))
            {
                openRecord.Gate.Release();
            }

            OpenCifsServerDurableOpenRecord? detached = openRecord.DetachedRecord;

            if (detached != null &&
                _SharedState.TryTakeDetachedDurableOpen(detached.PersistentFileId, out OpenCifsServerDurableOpenRecord? taken) &&
                taken != null)
            {
                if (ReferenceEquals(taken, detached))
                {
                    await ReleaseDetachedDurableOpenAsync(taken, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    _SharedState.PutDetachedDurableOpen(taken);
                }
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.12: whether the operation that breaks a lease waits for the acknowledgment. A lease with write
        /// caching is exclusive and every break of it waits; a read-handle (or read) lease is shared and the operation
        /// waits only when it takes handle caching away.
        /// </summary>
        private static bool MustWaitForLeaseBreak(Smb2LeaseState current, Smb2LeaseState mask)
        {
            return (current & Smb2LeaseState.WriteCaching) != 0 || (mask & Smb2LeaseState.HandleCaching) != 0;
        }

        private async Task<OpenCifsSharedBreakResult> CompleteLeaseBreakAsync(ServerOpenRecord openRecord, OpenCifsServerLeaseRecord leaseRecord, TaskCompletionSource<bool> started, CancellationToken cancellationToken)
        {
            bool acknowledged = await WaitForBreakAsync(started, cancellationToken).ConfigureAwait(false);
            Smb2LeaseState remaining;

            lock (leaseRecord)
            {
                if (!acknowledged && leaseRecord.IsBreaking && ReferenceEquals(leaseRecord.BreakCompletion, started))
                {
                    // [MS-SMB2] 3.3.6.5: the lease break acknowledgment timer expired; the lease is gone.
                    leaseRecord.LeaseState = Smb2LeaseState.None;
                    leaseRecord.PendingBreakLeaseState = Smb2LeaseState.None;
                    leaseRecord.IsBreaking = false;
                    leaseRecord.BreakCompletion = null;
                }

                remaining = leaseRecord.LeaseState;
            }

            started.TrySetResult(acknowledged);
            UpdateLeaseStateForTrackedOpens(leaseRecord);
            await UpdateSharedLeaseAsync(openRecord, leaseRecord, cancellationToken).ConfigureAwait(false);

            if (!acknowledged && openRecord.IsClosed)
            {
                // The open's connection was lost during the break, and the close or detach that ended the wait still
                // holds the open's gate: wait for it, so the caller's next look at the file sees the open gone
                // ([MS-SMB2] 3.3.4.7 closes it) rather than a sharing conflict with an open that is going away.
                // A detach that ran before the break ended keeps the open; without handle caching it cannot be
                // reconnected, and with no connection left 3.3.4.7 closes it.
                if ((remaining & Smb2LeaseState.HandleCaching) == 0)
                {
                    await ReleaseDetachedAfterLostBreakAsync(openRecord, cancellationToken).ConfigureAwait(false);
                }
                else if (await openRecord.Gate.WaitAsync(_SharedState.BreakAcknowledgmentTimeout, cancellationToken).ConfigureAwait(false))
                {
                    openRecord.Gate.Release();
                }
            }

            return new OpenCifsSharedBreakResult(
                openRecord.SharedOpenId,
                acknowledged ? OpenCifsSharedBreakOutcome.Acknowledged : OpenCifsSharedBreakOutcome.TimedOut,
                remaining);
        }

        /// <summary>
        /// Break of a detached durable open, which has no connection to carry a notification: an oplock is released
        /// with the open ([MS-SMB2] 3.3.4.6), a lease keeps the open only while handle caching remains (3.3.4.7).
        /// </summary>
        private async Task<OpenCifsSharedBreakResult> HandleDetachedOpenBreakAsync(OpenCifsServerDurableOpenRecord durableOpenRecord, OpenCifsSharedBreakRequest request, CancellationToken cancellationToken)
        {
            OpenCifsServerLeaseRecord? leaseRecord = durableOpenRecord.LeaseRecord;
            Smb2LeaseState remaining = Smb2LeaseState.None;
            bool release = true;

            if (leaseRecord != null)
            {
                // [MS-SMB2] 3.3.4.7: when no open of the lease has a connection and no connection of the lease's
                // ClientGuid is left to carry a notification, the break cannot be sent, and the server sets
                // Lease.Held to FALSE and completes the break with NONE, even when the new state keeps handle caching.
                // A leased open without handle caching cannot be reconnected (3.3.5.9.7, 3.3.5.9.12), so it is
                // released.
                bool notificationCannotBeSent = FindLiveLeaseOpen(leaseRecord) == null && !HasConnectionForClientGuid(leaseRecord.ClientGuid);

                lock (leaseRecord)
                {
                    remaining = ComputeLeaseAfterBreak(leaseRecord.LeaseState, request.BreakCaching);

                    if (remaining == leaseRecord.LeaseState)
                    {
                        return new OpenCifsSharedBreakResult(durableOpenRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, remaining);
                    }

                    if (notificationCannotBeSent)
                    {
                        remaining = Smb2LeaseState.None;
                    }

                    release = (remaining & Smb2LeaseState.HandleCaching) == 0;

                    if (!release)
                    {
                        leaseRecord.LeaseState = remaining;
                        leaseRecord.PendingBreakLeaseState = remaining;
                    }
                }
            }
            else if (ComputeOplockAfterBreak(durableOpenRecord.GrantedOplockLevel, request.BreakCaching) == durableOpenRecord.GrantedOplockLevel)
            {
                return new OpenCifsSharedBreakResult(durableOpenRecord.SharedOpenId, OpenCifsSharedBreakOutcome.NotNeeded, GetOplockCaching(durableOpenRecord.GrantedOplockLevel));
            }

            if (!release)
            {
                await _SharedState.UpdateFileStateAsync(
                    request.File,
                    state =>
                    {
                        OpenCifsSharedOpen? entry = state.FindOpen(durableOpenRecord.SharedOpenId);
                        return entry == null ? null : state.WithOpen(entry.WithCaching(entry.OplockLevel, remaining, isBreaking: false));
                    },
                    cancellationToken).ConfigureAwait(false);
                return new OpenCifsSharedBreakResult(durableOpenRecord.SharedOpenId, OpenCifsSharedBreakOutcome.Notified, remaining);
            }

            // The handler switches to this one before the detach finishes: wait until the record can be taken, so a
            // break racing the connection loss closes the open ([MS-SMB2] 3.3.4.7) instead of finding nothing.
            try
            {
                await durableOpenRecord.Published.Task.WaitAsync(_SharedState.BreakAcknowledgmentTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }

            if (_SharedState.TryTakeDetachedDurableOpen(durableOpenRecord.PersistentFileId, out OpenCifsServerDurableOpenRecord? taken) && taken != null)
            {
                await ReleaseDetachedDurableOpenAsync(taken, cancellationToken).ConfigureAwait(false);
            }

            return new OpenCifsSharedBreakResult(durableOpenRecord.SharedOpenId, OpenCifsSharedBreakOutcome.OpenClosed, Smb2LeaseState.None);
        }

        private async Task<bool> WaitForBreakAsync(TaskCompletionSource<bool> completion, CancellationToken cancellationToken)
        {
            try
            {
                return await completion.Task.WaitAsync(_SharedState.BreakAcknowledgmentTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return false;
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.3.4.7: a lease break goes out on the first available connection whose ClientGuid is the lease's,
        /// which is the oldest connection of this instance that still has an authenticated session. Keeps the given
        /// connection when no such connection is found.
        /// </summary>
        private void SelectLeaseBreakConnection(Guid clientGuid, ref OpenCifsServerHost host, ref ulong sessionId)
        {
            IReadOnlyList<OpenCifsServerHost> hosts = _SharedState.Hosts;

            for (int index = 0; index < hosts.Count; index++)
            {
                OpenCifsServerHost candidate = hosts[index];

                if (candidate._NegotiatedClientGuid != clientGuid)
                {
                    continue;
                }

                if (ReferenceEquals(candidate, host))
                {
                    return;
                }

                foreach (KeyValuePair<ulong, ServerSessionRecord> entry in candidate._Sessions)
                {
                    if (entry.Value.State.IsAuthenticated)
                    {
                        host = candidate;
                        sessionId = entry.Key;
                        return;
                    }
                }
            }
        }

        /// <summary>
        /// Whether a connection of this instance whose ClientGuid is <paramref name="clientGuid" /> is still available
        /// to carry a lease break notification ([MS-SMB2] 3.3.4.7): it has an authenticated session and its transport
        /// has not been lost. A connection whose transport closed counts as gone even while its sessions are still
        /// being released.
        /// </summary>
        private bool HasConnectionForClientGuid(Guid clientGuid)
        {
            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                if (host._TransportDisconnected || host._NegotiatedClientGuid != clientGuid)
                {
                    continue;
                }

                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    if (sessionRecord.State.IsAuthenticated)
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private ServerOpenRecord? FindLiveLeaseOpen(OpenCifsServerLeaseRecord leaseRecord)
        {
            // The lease record lives in the instance state, so any connection of the instance may hold its opens.
            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord candidate in sessionRecord.Opens.Values)
                    {
                        if (ReferenceEquals(candidate.LeaseRecord, leaseRecord) && candidate.IsFinalized && !candidate.IsClosed)
                        {
                            return candidate;
                        }
                    }
                }
            }

            return null;
        }

        /// <summary>
        /// Write the caching state of <paramref name="openRecord" /> into its store entry.
        /// </summary>
        private async Task UpdateSharedOpenAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (openRecord.FileKey == null)
            {
                return;
            }

            OpenCifsSharedOpen updated = BuildSharedOpen(openRecord, isDetached: false);
            await _SharedState.UpdateFileStateAsync(
                openRecord.FileKey,
                state =>
                {
                    OpenCifsSharedOpen? entry = state.FindOpen(openRecord.SharedOpenId);

                    if (entry == null || (entry.OplockLevel == updated.OplockLevel && entry.LeaseState == updated.LeaseState))
                    {
                        return null;
                    }

                    return state.WithOpen(entry.WithCaching(updated.OplockLevel, updated.LeaseState, isBreaking: false));
                },
                CancellationToken.None).ConfigureAwait(false);
        }

        /// <summary>
        /// Write the state of a lease into the store entries of every open of this instance that uses it.
        /// </summary>
        private Task UpdateSharedLeaseAsync(ServerOpenRecord openRecord, OpenCifsServerLeaseRecord leaseRecord, CancellationToken cancellationToken)
        {
            Smb2LeaseState leaseState;

            lock (leaseRecord)
            {
                leaseState = leaseRecord.LeaseState;
            }

            return UpdateSharedLeaseAsync(openRecord, leaseRecord, leaseState, cancellationToken);
        }

        private async Task UpdateSharedLeaseAsync(ServerOpenRecord openRecord, OpenCifsServerLeaseRecord leaseRecord, Smb2LeaseState leaseState, CancellationToken cancellationToken)
        {
            if (openRecord.FileKey == null)
            {
                return;
            }

            Guid leaseKey = leaseRecord.LeaseKeyGuid;
            string instanceId = _SharedState.InstanceId;
            await _SharedState.UpdateFileStateAsync(
                openRecord.FileKey,
                state =>
                {
                    OpenCifsSharedFileState? updated = null;

                    for (int index = 0; index < state.Opens.Count; index++)
                    {
                        OpenCifsSharedOpen entry = state.Opens[index];

                        if (entry.LeaseKey == leaseKey &&
                            entry.ClientGuid == leaseRecord.ClientGuid &&
                            string.Equals(entry.InstanceId, instanceId, StringComparison.Ordinal) &&
                            entry.LeaseState != leaseState)
                        {
                            updated = (updated ?? state).WithOpen(entry.WithCaching(Smb2OplockLevel.Lease, leaseState, isBreaking: false));
                        }
                    }

                    return updated;
                },
                CancellationToken.None).ConfigureAwait(false);
        }

        /// <summary>
        /// Remove the store entry of a closing open, recording delete-on-close first.
        /// </summary>
        /// <returns><c>true</c> when this was the last open of a delete-pending file, which the caller now deletes.</returns>
        private async Task<bool> RemoveSharedOpenAsync(string openId, OpenCifsSharedFileKey? key, bool deleteOnClose)
        {
            UnregisterLocalOpen(openId);

            if (key == null)
            {
                return false;
            }

            bool deleteNow = false;
            await _SharedState.UpdateFileStateAsync(
                key,
                state =>
                {
                    OpenCifsSharedFileState updated = state.WithoutOpen(openId);

                    if (deleteOnClose)
                    {
                        updated = updated.WithDeletePending(true);
                    }

                    deleteNow = updated.Opens.Count == 0 && updated.IsDeletePending;
                    return updated;
                },
                CancellationToken.None).ConfigureAwait(false);
            return deleteNow;
        }

        private async Task ClearSharedDeletePendingAsync(OpenCifsSharedFileKey key)
        {
            await _SharedState.UpdateFileStateAsync(
                key,
                state => state.Opens.Count == 0 && state.IsDeletePending ? state.WithDeletePending(false) : null,
                CancellationToken.None).ConfigureAwait(false);
        }

        private async Task<bool> IsSharedDeletePendingAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            if (openRecord.FileKey == null)
            {
                return openRecord.State.IsDeletePending;
            }

            OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(openRecord.FileKey, cancellationToken).ConfigureAwait(false);
            return state.IsDeletePending;
        }

        private async Task SetSharedDeletePendingAsync(ServerOpenRecord openRecord, bool deletePending, CancellationToken cancellationToken)
        {
            SetDeletePendingForFile(openRecord, deletePending);

            if (openRecord.FileKey == null)
            {
                return;
            }

            await _SharedState.UpdateFileStateAsync(
                openRecord.FileKey,
                state => state.IsDeletePending == deletePending ? null : state.WithDeletePending(deletePending),
                cancellationToken).ConfigureAwait(false);
        }

        private async Task<bool> HasSharedOpensAsync(IOpenCifsFileSystem fileSystem, ulong fileId, string? excludedOpenId, CancellationToken cancellationToken)
        {
            OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, fileId), cancellationToken).ConfigureAwait(false);

            for (int index = 0; index < state.Opens.Count; index++)
            {
                if (excludedOpenId == null || !string.Equals(state.Opens[index].OpenId, excludedOpenId, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Sharing and delete-pending check for an open the server makes on the client's behalf without recording it,
        /// such as the destination directory of a rename ([MS-FSA] 2.1.5.15.12).
        /// </summary>
        private async Task<NtStatus> CheckSharedOpenAsync(IOpenCifsFileSystem fileSystem, ulong fileId, string fullPath, uint desiredAccess, uint shareAccess, CancellationToken cancellationToken)
        {
            if (HasDeletePendingAncestor(fileSystem, fullPath))
            {
                return NtStatus.DeletePending;
            }

            OpenCifsSharedFileKey key = OpenCifsServerSharedState.GetFileKey(fileSystem, fileId);

            for (int attempt = 0; ; attempt++)
            {
                OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(key, cancellationToken).ConfigureAwait(false);

                if (state.IsDeletePending)
                {
                    return NtStatus.DeletePending;
                }

                if (!HasSharingConflict(state, string.Empty, desiredAccess, shareAccess))
                {
                    return NtStatus.Success;
                }

                // [MS-FSA] 2.1.5.1.2: on a sharing violation the open breaks the handle caching of the file's opens
                // (OPEN_BREAK_H, 2.1.4.12), waits for the breaks, and checks once more; a directory lease holder that
                // closes its handle on the break lets the open succeed.
                if (attempt == 0 && await BreakHoldersAsync(state, null, holder => Smb2LeaseState.HandleCaching, cancellationToken).ConfigureAwait(false))
                {
                    continue;
                }

                return NtStatus.SharingViolation;
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.10 for an I/O request: whether the range conflicts with a byte-range lock of another open, or
        /// a lock of this open that does not allow the access.
        /// </summary>
        private static bool HasIoLockConflict(OpenCifsSharedFileState? state, ServerOpenRecord openRecord, ulong offset, ulong length, bool isWrite)
        {
            if (state == null)
            {
                return false;
            }

            return OpenCifsSharedByteRangeLock.Conflicts(state.Locks, offset, length, isExclusive: isWrite, lockIntent: false, openRecord.SharedOpenId);
        }

        private static bool IsInvalidLockRange(ulong offset, ulong length)
        {
            // [MS-FSA] 2.1.5.8, 2.1.5.9: the range contains bytes beyond the largest 64-bit offset.
            return length != 0 && unchecked(offset + length - 1) < offset;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.14.1: process the lock array as unlocks ([MS-FSA] 2.1.5.9).
        /// </summary>
        private async Task<NtStatus> ApplyUnlocksAsync(ServerOpenRecord openRecord, IReadOnlyList<Smb2LockElement> elements, CancellationToken cancellationToken)
        {
            for (int index = 0; index < elements.Count; index++)
            {
                Smb2LockElement element = elements[index];

                if (element.Flags != Smb2LockFlags.Unlock)
                {
                    return NtStatus.InvalidParameter;
                }

                if (IsInvalidLockRange(element.Offset, element.Length))
                {
                    return NtStatus.InvalidLockRange;
                }

                bool found = false;
                await _SharedState.UpdateFileStateAsync(
                    openRecord.FileKey!,
                    state =>
                    {
                        int removeIndex = -1;

                        for (int lockIndex = 0; lockIndex < state.Locks.Count; lockIndex++)
                        {
                            OpenCifsSharedByteRangeLock candidate = state.Locks[lockIndex];

                            if (candidate.Offset == element.Offset &&
                                candidate.Length == element.Length &&
                                string.Equals(candidate.OwnerOpenId, openRecord.SharedOpenId, StringComparison.Ordinal))
                            {
                                removeIndex = lockIndex;

                                if (candidate.IsExclusive)
                                {
                                    break;
                                }
                            }
                        }

                        found = removeIndex >= 0;

                        if (!found)
                        {
                            return null;
                        }

                        List<OpenCifsSharedByteRangeLock> locks = new List<OpenCifsSharedByteRangeLock>(state.Locks);
                        locks.RemoveAt(removeIndex);
                        return state.WithLocks(locks);
                    },
                    cancellationToken).ConfigureAwait(false);

                if (!found)
                {
                    return NtStatus.RangeNotLocked;
                }
            }

            return NtStatus.Success;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.14.2: process the lock array as lock requests ([MS-FSA] 2.1.5.8). A lock without
        /// SMB2_LOCKFLAG_FAIL_IMMEDIATELY waits, cancelably, until no lock conflicts with it.
        /// </summary>
        private async Task<long> CountLocksHeldAsync(ServerOpenRecord openRecord, CancellationToken cancellationToken)
        {
            OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(openRecord.FileKey!, cancellationToken).ConfigureAwait(false);
            long held = 0;

            for (int index = 0; index < state.Locks.Count; index++)
            {
                if (string.Equals(state.Locks[index].OwnerOpenId, openRecord.SharedOpenId, StringComparison.Ordinal))
                {
                    held++;
                }
            }

            return held;
        }

        private async Task<NtStatus> ApplyLocksAsync(ServerOpenRecord openRecord, IReadOnlyList<Smb2LockElement> elements, CancellationToken cancellationToken)
        {
            List<OpenCifsSharedByteRangeLock> acquired = new List<OpenCifsSharedByteRangeLock>();

            for (int index = 0; index < elements.Count; index++)
            {
                Smb2LockElement element = elements[index];
                Smb2LockFlags mode = element.Flags & ~Smb2LockFlags.FailImmediately;

                if (mode != Smb2LockFlags.SharedLock && mode != Smb2LockFlags.ExclusiveLock)
                {
                    return NtStatus.InvalidParameter;
                }

                if (IsInvalidLockRange(element.Offset, element.Length))
                {
                    return NtStatus.InvalidLockRange;
                }

                bool exclusive = mode == Smb2LockFlags.ExclusiveLock;
                bool failImmediately = (element.Flags & Smb2LockFlags.FailImmediately) != 0;

                // [MS-FSA] 2.1.5.8: a lock breaks other opens' caching as LOCK_CONTROL does ([MS-FSA] 2.1.4.12).
                await BreakForOperationAsync(openRecord, Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching, cancellationToken).ConfigureAwait(false);
                OpenCifsSharedByteRangeLock newLock = new OpenCifsSharedByteRangeLock(openRecord.SharedOpenId, element.Offset, element.Length, exclusive);

                while (true)
                {
                    OpenCifsSharedFileState state = await _SharedState.GetFileStateAsync(openRecord.FileKey!, cancellationToken).ConfigureAwait(false);

                    if (!OpenCifsSharedByteRangeLock.Conflicts(state.Locks, element.Offset, element.Length, exclusive, lockIntent: true, openRecord.SharedOpenId))
                    {
                        List<OpenCifsSharedByteRangeLock> locks = new List<OpenCifsSharedByteRangeLock>(state.Locks)
                        {
                            newLock
                        };

                        if (await _SharedState.Store.TryReplaceFileStateAsync(state, state.WithLocks(locks), cancellationToken).ConfigureAwait(false))
                        {
                            acquired.Add(newLock);
                            break;
                        }

                        continue;
                    }

                    if (failImmediately)
                    {
                        await RemoveLocksAsync(openRecord, acquired).ConfigureAwait(false);
                        return NtStatus.LockNotGranted;
                    }

                    NtStatus waitStatus = await WaitForLockChangeAsync(openRecord, state, cancellationToken).ConfigureAwait(false);

                    if (waitStatus != NtStatus.Success)
                    {
                        return waitStatus;
                    }
                }
            }

            return NtStatus.Success;
        }

        private async Task<NtStatus> WaitForLockChangeAsync(ServerOpenRecord openRecord, OpenCifsSharedFileState state, CancellationToken cancellationToken)
        {
            // The wait can be long: answer STATUS_PENDING ([MS-SMB2] 3.3.4.2) and let SMB2 CANCEL end it (3.3.5.16).
            // Past OpenCifsServerOptions.MaximumAsyncOperationsPerConnection the lock fails with
            // STATUS_INSUFFICIENT_RESOURCES instead, as 3.3.4.2 allows.
            if (!TryGoAsync())
            {
                return NtStatus.InsufficientResources;
            }

            CancellationTokenSource waitSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, GetCurrentRequestCancellation());

            lock (openRecord.CachingSync)
            {
                if (openRecord.IsClosed)
                {
                    waitSource.Dispose();
                    return NtStatus.FileClosed;
                }

                openRecord.PendingLockWaits.Add(waitSource);
            }

            try
            {
                await _SharedState.Store.WaitForFileStateChangeAsync(openRecord.FileKey!, state.Version, _LockWaitSlice, waitSource.Token).ConfigureAwait(false);
                return NtStatus.Success;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Closing the open (CLOSE, TREE_DISCONNECT, LOGOFF) ends its waits. [MS-FSA] 2.1.5.5 does not name the
                // status of a lock still waiting then; Windows completes it with STATUS_RANGE_NOT_LOCKED, which
                // smbtorture smb2.lock.cancel checks. Otherwise SMB2 CANCEL ended the wait, and the canceled lock
                // completes with STATUS_CANCELLED ([MS-FSA] 2.1.5.20).
                return openRecord.IsClosed ? NtStatus.RangeNotLocked : NtStatus.Cancelled;
            }
            finally
            {
                lock (openRecord.CachingSync)
                {
                    openRecord.PendingLockWaits.Remove(waitSource);
                }

                waitSource.Dispose();
            }
        }

        private async Task RemoveLocksAsync(ServerOpenRecord openRecord, List<OpenCifsSharedByteRangeLock> locksToRemove)
        {
            if (locksToRemove.Count == 0)
            {
                return;
            }

            await _SharedState.UpdateFileStateAsync(
                openRecord.FileKey!,
                state =>
                {
                    List<OpenCifsSharedByteRangeLock> locks = new List<OpenCifsSharedByteRangeLock>(state.Locks);

                    for (int index = 0; index < locksToRemove.Count; index++)
                    {
                        locks.Remove(locksToRemove[index]);
                    }

                    return state.WithLocks(locks);
                },
                CancellationToken.None).ConfigureAwait(false);
        }

        /// <summary>
        /// Close the handle of a detached durable open and remove it from the store.
        /// </summary>
        private async Task ReleaseDetachedDurableOpenAsync(OpenCifsServerDurableOpenRecord durableOpenRecord, CancellationToken cancellationToken)
        {
            if (durableOpenRecord.LeaseRecord != null)
            {
                _SharedState.DetachLeaseOpen(durableOpenRecord.LeaseRecord);
            }

            // [MS-SMB2] 3.3.4.6, 3.3.7.1: a detached durable open released by a break is closed, so a delete-on-close
            // open deletes the file as any close of it does ([MS-FSA] 2.1.5.5).
            bool deleteNow = await RemoveSharedOpenAsync(durableOpenRecord.SharedOpenId, durableOpenRecord.FileKey, durableOpenRecord.DeleteOnClose).ConfigureAwait(false);
            IOpenCifsFileHandle? handle = durableOpenRecord.Handle;
            durableOpenRecord.Handle = null;

            if (handle == null || durableOpenRecord.CallerContext == null)
            {
                return;
            }

            bool deleted = await ReleaseFileHandleAsync(
                durableOpenRecord.FileSystem,
                durableOpenRecord.CallerContext,
                handle,
                durableOpenRecord.FileKey,
                durableOpenRecord.FullPath,
                durableOpenRecord.IsDirectory,
                deleteNow,
                cancellationToken).ConfigureAwait(false);

            if (deleted || durableOpenRecord.WroteData)
            {
                // [MS-FSA] 2.1.5.5: the close changed the file's entry in its parent directory.
                await BreakParentOfDetachedOpenAsync(durableOpenRecord, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
