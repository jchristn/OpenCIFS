namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;
    using static OpenCIFS.Server.Tests.Shared.ServerTestSupport;

    /// <summary>
    /// Oplock and lease grant rules ([MS-FSA] 2.1.5.18, [MS-SMB2] 3.3.5.9, 3.3.5.9.8), breaks a delete-on-close open
    /// causes, and request edge cases that smbtorture's smb2.lock, smb2.oplock and smb2.lease suites exercise: LOCK with
    /// LockCount 0, lock sequence replay, zero-byte reads in a locked range, CLOSE flags, and ECHO without a session.
    /// </summary>
    internal static class ServerCachingGrantSuite
    {
        internal const string SuiteId = "Server-CachingGrants";

        private const uint GenericRead = 0x80000000U;

        private const uint GenericReadWrite = 0xC0000000U;

        private const uint DeleteAccess = 0x00010000U;

        private const uint ReadAttributesAccess = 0x00000080U;

        private const uint ShareAll = 0x00000007U;

        private static readonly TimeSpan _BreakTimeout = TimeSpan.FromSeconds(10);

        private static readonly TimeSpan _WaitLimit = TimeSpan.FromSeconds(30);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server oplock and lease grants and smbtorture edge cases",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "BatchRequestFallsBackToLevelTwo",
                        displayName: "A batch oplock request on a file another open has open is granted level II ([MS-SMB2] 3.3.5.9 Oplock Acquisition)",
                        executeAsync: BatchRequestFallsBackToLevelTwoAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "AttributeOnlyOpenDoesNotPreventBatch",
                        displayName: "An attribute-only open without caching does not prevent a batch oplock grant ([MS-FSA] 2.1.4.12)",
                        executeAsync: AttributeOnlyOpenDoesNotPreventBatchAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "NewLeaseDropsWriteWhenFileIsOpen",
                        displayName: "A read-write-handle lease request on a file another open has open is granted read-handle ([MS-SMB2] 3.3.5.9)",
                        executeAsync: NewLeaseDropsWriteWhenFileIsOpenAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "LeaseNotPromotedToNonSuperset",
                        displayName: "A request with a lease key already in use that is not a superset of the lease state keeps the lease state ([MS-SMB2] 3.3.5.9.8)",
                        executeAsync: LeaseNotPromotedToNonSupersetAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "LeasePromotionReachesEveryOpenOfTheLease",
                        displayName: "A lease promoted through a second open stays promoted for the first open after the second closes, so a later break starts from the promoted state",
                        executeAsync: LeasePromotionReachesEveryOpenOfTheLeaseAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "DeleteOnCloseBreaksHandleCaching",
                        displayName: "Closing a delete-on-close open breaks another lease's handle caching ([MS-FSA] 2.1.4.12)",
                        executeAsync: DeleteOnCloseBreaksHandleCachingAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "LockWithZeroCountIsInvalidParameter",
                        displayName: "A LOCK request with LockCount 0 parses as a request and fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.14)",
                        executeAsync: LockWithZeroCountIsInvalidParameterAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "LockSequenceReplaySucceeds",
                        displayName: "A LOCK replayed on a durable open with the same lock sequence succeeds without being processed again ([MS-SMB2] 3.3.5.14)",
                        executeAsync: LockSequenceReplaySucceedsAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ZeroByteReadAndWriteIgnoreLocks",
                        displayName: "A zero-byte READ and WRITE inside another open's exclusive lock succeed ([MS-FSA] 2.1.5.3, 2.1.5.4)",
                        executeAsync: ZeroByteReadAndWriteIgnoreLocksAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "CloseResponseCarriesOnlyPostQueryFlag",
                        displayName: "A CLOSE with Flags bits other than SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB is answered with only that bit ([MS-SMB2] 3.3.5.10)",
                        executeAsync: CloseResponseCarriesOnlyPostQueryFlagAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "EchoWithoutSessionSucceeds",
                        displayName: "An unsigned ECHO with SessionId 0 succeeds before and after the connection has a session ([MS-SMB2] 3.3.5.17, <406>)",
                        executeAsync: EchoWithoutSessionSucceedsAsync)
                });
        }

        private static async Task BatchRequestFallsBackToLevelTwoAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (share, other) =>
            {
                OpenCifsClientConnection connection = share.AdvancedConnection;
                OpenCifsClientOpenHandle first = await connection.OpenAsync(share.AdvancedTreeHandle, "grant.txt", GenericRead, shareAccess: ShareAll, cancellationToken: token).ConfigureAwait(false);
                OpenCifsClientOpenHandle second = await connection.OpenAsync(
                    share.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);
                TestAssertions.Equal(Smb2OplockLevel.LevelII, second.OplockLevel, "A batch oplock that cannot be granted falls back to level II.");
                await connection.CloseAsync(second, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(first, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task AttributeOnlyOpenDoesNotPreventBatchAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (share, other) =>
            {
                OpenCifsClientConnection connection = share.AdvancedConnection;
                OpenCifsClientOpenHandle attributes = await connection.OpenAsync(share.AdvancedTreeHandle, "grant.txt", ReadAttributesAccess, shareAccess: ShareAll, cancellationToken: token).ConfigureAwait(false);
                OpenCifsClientOpenHandle batch = await connection.OpenAsync(
                    share.AdvancedTreeHandle,
                    "grant.txt",
                    GenericReadWrite,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);
                TestAssertions.Equal(Smb2OplockLevel.Batch, batch.OplockLevel, "An attribute-only open does not count as another open for an exclusive grant.");
                await connection.CloseAsync(batch, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(attributes, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task NewLeaseDropsWriteWhenFileIsOpenAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (share, other) =>
            {
                OpenCifsClientConnection connection = share.AdvancedConnection;
                OpenCifsClientOpenHandle plain = await connection.OpenAsync(share.AdvancedTreeHandle, "grant.txt", GenericReadWrite, shareAccess: ShareAll, cancellationToken: token).ConfigureAwait(false);
                OpenCifsClientOpenHandle leased = await connection.OpenAsync(
                    share.AdvancedTreeHandle,
                    "grant.txt",
                    GenericReadWrite,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: FullLease,
                    leaseKey: LeaseKey(1)).ConfigureAwait(false);
                TestAssertions.Equal(Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching, leased.LeaseState, "Write caching is dropped while another open exists, read and handle caching are kept.");
                await connection.CloseAsync(leased, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(plain, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task LeaseNotPromotedToNonSupersetAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (share, other) =>
            {
                OpenCifsClientConnection connection = share.AdvancedConnection;
                Smb2LeaseState readHandle = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching;
                OpenCifsClientOpenHandle first = await connection.OpenAsync(
                    share.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: readHandle,
                    leaseKey: LeaseKey(2)).ConfigureAwait(false);
                TestAssertions.Equal(readHandle, first.LeaseState, "The first open gets the read-handle lease it asked for.");

                OpenCifsClientOpenHandle second = await connection.OpenAsync(
                    share.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching,
                    leaseKey: LeaseKey(2)).ConfigureAwait(false);
                TestAssertions.Equal(readHandle, second.LeaseState, "Read-write is not a superset of read-handle, so the lease keeps read-handle.");
                await connection.CloseAsync(second, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(first, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task LeasePromotionReachesEveryOpenOfTheLeaseAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (owner, other) =>
            {
                OpenCifsClientConnection connection = owner.AdvancedConnection;
                OpenCifsClientOpenHandle first = await connection.OpenAsync(
                    owner.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: Smb2LeaseState.ReadCaching,
                    leaseKey: LeaseKey(3)).ConfigureAwait(false);
                OpenCifsClientOpenHandle promoting = await connection.OpenAsync(
                    owner.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: FullLease,
                    leaseKey: LeaseKey(3)).ConfigureAwait(false);
                TestAssertions.Equal(FullLease, promoting.LeaseState, "The lease is promoted to read-write-handle: no open of another lease has the file open.");
                await connection.CloseAsync(promoting, cancellationToken: token).ConfigureAwait(false);

                Task<OpenCifsClientOpenHandle> contending = other.AdvancedConnection.OpenAsync(
                    other.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: Smb2LeaseState.ReadCaching,
                    leaseKey: LeaseKey(4));
                OpenCifsClientLeaseBreakNotification notification = await connection.WaitForLeaseBreakAsync(token).WaitAsync(_WaitLimit, token).ConfigureAwait(false);
                TestAssertions.Equal(FullLease, notification.PreviousLeaseState, "The break starts from the promoted state, which the remaining open shares.");
                TestAssertions.Equal(Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching, notification.NewLeaseState, "Another lease's open breaks write caching only.");
                OpenCifsClientOpenHandle contended = await contending.WaitAsync(_WaitLimit, token).ConfigureAwait(false);
                TestAssertions.Equal(Smb2LeaseState.ReadCaching, contended.LeaseState, "The contending lease gets the read caching it asked for.");
                await other.AdvancedConnection.CloseAsync(contended, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(first, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task DeleteOnCloseBreaksHandleCachingAsync(CancellationToken token)
        {
            await RunWithServerAsync(async (owner, other) =>
            {
                OpenCifsClientConnection connection = owner.AdvancedConnection;
                Smb2LeaseState readHandle = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching;
                OpenCifsClientOpenHandle holder = await connection.OpenAsync(
                    owner.AdvancedTreeHandle,
                    "grant.txt",
                    GenericRead,
                    shareAccess: ShareAll,
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: readHandle,
                    leaseKey: LeaseKey(5)).ConfigureAwait(false);
                TestAssertions.Equal(readHandle, holder.LeaseState, "The holder gets a read-handle lease.");

                OpenCifsClientOpenHandle deleter = await other.AdvancedConnection.OpenAsync(
                    other.AdvancedTreeHandle,
                    "grant.txt",
                    DeleteAccess,
                    shareAccess: ShareAll,
                    createOptions: Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose,
                    cancellationToken: token).ConfigureAwait(false);
                Task closing = other.AdvancedConnection.CloseAsync(deleter, cancellationToken: token);
                OpenCifsClientLeaseBreakNotification notification = await connection.WaitForLeaseBreakAsync(token).WaitAsync(_WaitLimit, token).ConfigureAwait(false);
                TestAssertions.Equal(readHandle, notification.PreviousLeaseState, "The break starts from read-handle.");
                TestAssertions.Equal(Smb2LeaseState.ReadCaching, notification.NewLeaseState, "The file becoming delete-pending breaks handle caching only.");
                await closing.WaitAsync(_WaitLimit, token).ConfigureAwait(false);
                await connection.CloseAsync(holder, cancellationToken: token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task LockWithZeroCountIsInvalidParameterAsync(CancellationToken token)
        {
            byte[] body = new byte[24];
            body[0] = 48;
            Smb2LockRequest parsed = Smb2LockRequest.ReadFrom(body);
            TestAssertions.Equal(0, parsed.Locks.Length, "A 24-byte LOCK body with LockCount 0 parses ([MS-SMB2] 2.2.26).");

            await RunWithHostAsync(async (host, context) =>
            {
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await host.HandleCreateAsync(
                    context.SessionId,
                    context.TreeId,
                    CreateFileCreateRequest("grant.txt", Smb2CreateDisposition.Open),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The file opens.");
                OpenCifsServerOperationResult<Smb2LockResponse> lockResult = await host.HandleLockAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2LockRequest
                    {
                        PersistentFileId = create.Response.PersistentFileId,
                        VolatileFileId = create.Response.VolatileFileId,
                        Locks = Array.Empty<Smb2LockElement>()
                    },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.InvalidParameter, lockResult.Status, "LockCount 0 fails with STATUS_INVALID_PARAMETER.");
            }, token).ConfigureAwait(false);
        }

        private static async Task LockSequenceReplaySucceedsAsync(CancellationToken token)
        {
            await RunWithHostAsync(async (host, context) =>
            {
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await host.HandleCreateAsync(
                    context.SessionId,
                    context.TreeId,
                    CreateDurableCreateRequest("grant.txt"),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The durable open succeeds.");

                Smb2LockRequest request = new Smb2LockRequest
                {
                    PersistentFileId = create.Response.PersistentFileId,
                    VolatileFileId = create.Response.VolatileFileId,
                    LockSequence = (1U << 4) | 3U,
                    Locks = new[]
                    {
                        new Smb2LockElement
                        {
                            Offset = 0,
                            Length = 10,
                            Flags = Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately
                        }
                    }
                };

                OpenCifsServerOperationResult<Smb2LockResponse> first = await host.HandleLockAsync(context.SessionId, context.TreeId, request, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, first.Status, "The first lock is granted.");

                OpenCifsServerOperationResult<Smb2LockResponse> replay = await host.HandleLockAsync(context.SessionId, context.TreeId, request, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, replay.Status, "The replay with the same lock sequence succeeds instead of conflicting with the granted lock.");

                request.LockSequence = (1U << 4) | 4U;
                OpenCifsServerOperationResult<Smb2LockResponse> fresh = await host.HandleLockAsync(context.SessionId, context.TreeId, request, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LockNotGranted, fresh.Status, "A different sequence number is processed and conflicts with the granted lock.");
            }, token, SmbDialect.Smb21).ConfigureAwait(false);
        }

        private static async Task ZeroByteReadAndWriteIgnoreLocksAsync(CancellationToken token)
        {
            await RunWithHostAsync(async (host, context) =>
            {
                OpenCifsServerOperationResult<Smb2CreateResponse> holder = await host.HandleCreateAsync(context.SessionId, context.TreeId, CreateFileCreateRequest("grant.txt", Smb2CreateDisposition.Open), token).ConfigureAwait(false);
                OpenCifsServerOperationResult<Smb2CreateResponse> other = await host.HandleCreateAsync(context.SessionId, context.TreeId, CreateFileCreateRequest("grant.txt", Smb2CreateDisposition.Open), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, other.Status, "Both opens succeed.");
                OpenCifsServerOperationResult<Smb2LockResponse> lockResult = await host.HandleLockAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2LockRequest
                    {
                        PersistentFileId = holder.Response.PersistentFileId,
                        VolatileFileId = holder.Response.VolatileFileId,
                        Locks = new[] { new Smb2LockElement { Offset = 0, Length = 10, Flags = Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately } }
                    },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, lockResult.Status, "The holder locks bytes 0 to 9.");

                OpenCifsServerOperationResult<Smb2ReadResponse> read = await host.HandleReadAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2ReadRequest { PersistentFileId = other.Response.PersistentFileId, VolatileFileId = other.Response.VolatileFileId, Offset = 2, Length = 0 },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, read.Status, "A zero-byte read inside the locked range succeeds.");
                TestAssertions.Equal(0, read.Response.DataBuffer.Length, "It returns no data.");

                OpenCifsServerOperationResult<Smb2WriteResponse> write = await host.HandleWriteAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2WriteRequest { PersistentFileId = other.Response.PersistentFileId, VolatileFileId = other.Response.VolatileFileId, Offset = 2, DataBuffer = Array.Empty<byte>() },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, write.Status, "A zero-byte write inside the locked range succeeds.");

                OpenCifsServerOperationResult<Smb2ReadResponse> lockedRead = await host.HandleReadAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2ReadRequest { PersistentFileId = other.Response.PersistentFileId, VolatileFileId = other.Response.VolatileFileId, Offset = 2, Length = 1 },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.FileLockConflict, lockedRead.Status, "A one-byte read there still conflicts with the lock.");
            }, token).ConfigureAwait(false);
        }

        private static async Task CloseResponseCarriesOnlyPostQueryFlagAsync(CancellationToken token)
        {
            await RunWithHostAsync(async (host, context) =>
            {
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await host.HandleCreateAsync(
                    context.SessionId,
                    context.TreeId,
                    CreateFileCreateRequest("grant.txt", Smb2CreateDisposition.Open),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The file opens.");
                OpenCifsServerOperationResult<Smb2CloseResponse> close = await host.HandleCloseAsync(
                    context.SessionId,
                    context.TreeId,
                    new Smb2CloseRequest
                    {
                        Flags = Smb2CloseFlags.PostQueryAttributes | (Smb2CloseFlags)0x0002,
                        PersistentFileId = create.Response.PersistentFileId,
                        VolatileFileId = create.Response.VolatileFileId
                    },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, close.Status, "The CLOSE succeeds.");
                TestAssertions.Equal(Smb2CloseFlags.PostQueryAttributes, close.Response.Flags, "Only SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB is echoed.");
            }, token).ConfigureAwait(false);
        }

        private static Task EchoWithoutSessionSucceedsAsync(CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();

            try
            {
                OpenCifsServerHost host = CreateServerHost(sharePath);
                OpenCifsServerOperationResult<Smb2EchoResponse> before = host.HandleEcho(0, new Smb2EchoRequest());
                // [MS-SMB2] 3.3.5.17: an empty Connection.SessionTable is a SHOULD disconnect (<406>); this server answers.
                TestAssertions.Equal(NtStatus.Success, before.Status, "Before the connection has a session, an ECHO with SessionId 0 is answered.");
                AuthenticateSession(host);
                OpenCifsServerOperationResult<Smb2EchoResponse> after = host.HandleEcho(0, new Smb2EchoRequest());
                TestAssertions.Equal(NtStatus.Success, after.Status, "Once the connection has a session, an ECHO with SessionId 0 succeeds.");
                return Task.CompletedTask;
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static Smb2LeaseState FullLease
        {
            get
            {
                return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
            }
        }

        private static byte[] LeaseKey(byte value)
        {
            byte[] key = new byte[16];
            key[0] = value;
            key[15] = 0x5A;
            return key;
        }

        private static async Task RunWithServerAsync(Func<OpenCifsShareSession, OpenCifsShareSession, Task> body, CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            File.WriteAllText(Path.Combine(sharePath, "grant.txt"), "seed-data-for-caching-grants");
            List<ConnectedShare> sessions = new List<ConnectedShare>();

            try
            {
                IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 1, _BreakTimeout, "127.0.0.1", null, token).ConfigureAwait(false);
                sessions.Add(await cluster.ConnectAsync(0, token).ConfigureAwait(false));
                sessions.Add(await cluster.ConnectAsync(0, token).ConfigureAwait(false));
                await body(sessions[0].Share, sessions[1].Share).ConfigureAwait(false);
            }
            finally
            {
                await ServerConcurrencySuite.DisposeAllAsync(sessions).ConfigureAwait(false);
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static async Task RunWithHostAsync(Func<OpenCifsServerHost, AuthenticatedTreeContext, Task> body, CancellationToken token, SmbDialect? dialect = null)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            File.WriteAllText(Path.Combine(sharePath, "grant.txt"), "seed-data-for-caching-grants");

            try
            {
                token.ThrowIfCancellationRequested();
                OpenCifsServerHost host = CreateServerHost(sharePath);

                if (dialect.HasValue)
                {
                    NegotiateDialect(host, new[] { dialect.Value }, dialect.Value);
                }

                AuthenticatedTreeContext context = AuthenticateAndConnectTree(host);
                await body(host, context).ConfigureAwait(false);
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }
    }
}
