namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;
    using static OpenCIFS.Server.Tests.Shared.ServerTestSupport;

    /// <summary>
    /// Several server instances that serve one file system through one shared-state store conflict with each other as
    /// opens of one server do: share modes ([MS-FSA] 2.1.5.1.2.2), byte-range locks ([MS-FSA] 2.1.5.8), and oplock and
    /// lease breaks ([MS-SMB2] 3.3.4.6, 3.3.4.7). Also covers the external break entry point and the release of a
    /// failed instance's state.
    /// </summary>
    internal static class ServerSharedStateSuite
    {
        internal const string SuiteId = "Server-SharedState";

        private const uint GenericRead = 0x80000000U;

        private const uint GenericWrite = 0x40000000U;

        private const uint ShareRead = 0x00000001U;

        private const uint ShareAll = 0x00000007U;

        private static readonly TimeSpan _DefaultBreakTimeout = TimeSpan.FromSeconds(10);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server shared state across instances",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ShareModeConflictsAcrossInstances",
                        displayName: "A FILE_SHARE_READ-only open on one instance makes a write open on another instance fail with STATUS_SHARING_VIOLATION, and closing it lifts the conflict",
                        executeAsync: ShareModeConflictsAcrossInstancesAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ByteRangeLocksConflictAcrossInstances",
                        displayName: "A byte-range lock on one instance fails a lock on another with STATUS_LOCK_NOT_GRANTED and its reads and writes with STATUS_FILE_LOCK_CONFLICT, and a waiting lock there completes on unlock",
                        executeAsync: ByteRangeLocksConflictAcrossInstancesAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "LeaseIsBrokenBeforeConflictingOpenOnAnotherInstance",
                        displayName: "A conflicting open on another instance waits until the lease holder acknowledges the lease break, then succeeds",
                        executeAsync: LeaseIsBrokenBeforeConflictingOpenOnAnotherInstanceAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "OplockIsBrokenBeforeConflictingOpenOnAnotherInstance",
                        displayName: "A conflicting open on another instance waits until the exclusive oplock holder acknowledges the break to level II, then succeeds",
                        executeAsync: OplockIsBrokenBeforeConflictingOpenOnAnotherInstanceAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ExternalBreakWaitsForAcknowledgment",
                        displayName: "BreakFileCachingAsync on one instance breaks a lease held through another instance and returns after the acknowledgment",
                        executeAsync: ExternalBreakWaitsForAcknowledgmentAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ExternalBreakDowngradesAfterTimeout",
                        displayName: "BreakFileCachingAsync returns after the break acknowledgment timeout when the holder does not answer, and the lease is gone",
                        executeAsync: ExternalBreakDowngradesAfterTimeoutAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "FailedInstanceStateExpires",
                        displayName: "The opens and locks of an instance that stops renewing its lease are released when the store expires it, and the instance learns it was fenced",
                        executeAsync: FailedInstanceStateExpiresAsync)
                });
        }

        private static async Task ShareModeConflictsAcrossInstancesAsync(CancellationToken token)
        {
            await RunWithClusterAsync(2, _DefaultBreakTimeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                OpenCifsClientConnection second = sessions[1].Share.AdvancedConnection;
                OpenCifsClientOpenHandle reader = await first.OpenAsync(sessions[0].Share.AdvancedTreeHandle, "shared.txt", GenericRead, shareAccess: ShareRead, cancellationToken: token).ConfigureAwait(false);

                NtStatus writeStatus = await OpenStatusAsync(second, sessions[1].Share.AdvancedTreeHandle, "shared.txt", GenericWrite, ShareAll, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.SharingViolation, writeStatus, "A write open on the second instance conflicts with the FILE_SHARE_READ-only open on the first.");

                NtStatus readStatus = await OpenStatusAsync(second, sessions[1].Share.AdvancedTreeHandle, "shared.txt", GenericRead, ShareAll, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, readStatus, "A read open that shares read and write access is compatible with the first open.");

                await first.CloseAsync(reader, cancellationToken: token).ConfigureAwait(false);
                writeStatus = await OpenStatusAsync(second, sessions[1].Share.AdvancedTreeHandle, "shared.txt", GenericWrite, ShareAll, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, writeStatus, "After the first instance closes its open, the write open succeeds.");
            }, token).ConfigureAwait(false);
        }

        private static async Task ByteRangeLocksConflictAcrossInstancesAsync(CancellationToken token)
        {
            await RunWithClusterAsync(2, _DefaultBreakTimeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                OpenCifsClientConnection second = sessions[1].Share.AdvancedConnection;
                OpenCifsClientOpenHandle holder = await first.OpenAsync(sessions[0].Share.AdvancedTreeHandle, "shared.txt", cancellationToken: token).ConfigureAwait(false);
                OpenCifsClientOpenHandle other = await second.OpenAsync(sessions[1].Share.AdvancedTreeHandle, "shared.txt", cancellationToken: token).ConfigureAwait(false);
                await first.LockAsync(holder, new[] { LockElement(0, 10, Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately) }, token).ConfigureAwait(false);

                NtStatus lockStatus = await StatusOfAsync(() => second.LockAsync(other, new[] { LockElement(5, 10, Smb2LockFlags.SharedLock | Smb2LockFlags.FailImmediately) }, token)).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LockNotGranted, lockStatus, "An overlapping lock on the second instance is not granted ([MS-FSA] 2.1.5.8).");

                NtStatus writeStatus = await StatusOfAsync(() => second.WriteAsync(other, Encoding.ASCII.GetBytes("xy"), 2, token)).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.FileLockConflict, writeStatus, "A write into the locked range on the second instance fails ([MS-FSA] 2.1.5.4).");

                NtStatus readStatus = await StatusOfAsync(() => second.ReadAsync(other, 4, 0, cancellationToken: token)).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.FileLockConflict, readStatus, "A read of a range under an exclusive lock on the second instance fails ([MS-FSA] 2.1.5.3).");

                NtStatus outsideStatus = await StatusOfAsync(() => second.WriteAsync(other, Encoding.ASCII.GetBytes("zz"), 20, token)).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, outsideStatus, "A write outside the locked range succeeds.");

                Task waiting = second.LockAsync(other, new[] { LockElement(0, 4, Smb2LockFlags.ExclusiveLock) }, token);
                await Task.Delay(300, token).ConfigureAwait(false);
                TestAssertions.False(waiting.IsCompleted, "A lock without FAIL_IMMEDIATELY on the second instance waits for the first instance's lock.");
                await first.LockAsync(holder, new[] { LockElement(0, 10, Smb2LockFlags.Unlock) }, token).ConfigureAwait(false);
                await waiting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);

                NtStatus firstLockStatus = await StatusOfAsync(() => first.LockAsync(holder, new[] { LockElement(0, 1, Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately) }, token)).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.LockNotGranted, firstLockStatus, "The waiting lock was granted on the second instance, so the first instance now conflicts with it.");
            }, token).ConfigureAwait(false);
        }

        private static async Task LeaseIsBrokenBeforeConflictingOpenOnAnotherInstanceAsync(CancellationToken token)
        {
            await RunWithClusterAsync(2, _DefaultBreakTimeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                OpenCifsClientConnection second = sessions[1].Share.AdvancedConnection;
                Smb2LeaseState full = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
                OpenCifsClientOpenHandle holder = await first.OpenAsync(
                    sessions[0].Share.AdvancedTreeHandle,
                    "shared.txt",
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: full).ConfigureAwait(false);
                TestAssertions.Equal(full, holder.LeaseState, "The first instance grants a read-write-handle lease.");

                Task<OpenCifsClientOpenHandle> conflicting = second.OpenAsync(sessions[1].Share.AdvancedTreeHandle, "shared.txt", GenericWrite, shareAccess: ShareAll, cancellationToken: token);
                await Task.Delay(300, token).ConfigureAwait(false);
                TestAssertions.False(conflicting.IsCompleted, "The conflicting open waits while the lease break is unacknowledged.");

                OpenCifsClientLeaseBreakNotification notification = await first.WaitForLeaseBreakAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(full, notification.PreviousLeaseState, "The break starts from the granted lease.");
                TestAssertions.Equal(Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching, notification.NewLeaseState, "A write open breaks write caching only ([MS-FSA] 2.1.4.12).");
                TestAssertions.True(notification.WasAcknowledged, "A break of a write-caching lease needs an acknowledgment.");

                OpenCifsClientOpenHandle opened = await conflicting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(Smb2OplockLevel.None, opened.OplockLevel, "The conflicting open succeeds after the acknowledgment.");
            }, token).ConfigureAwait(false);
        }

        private static async Task OplockIsBrokenBeforeConflictingOpenOnAnotherInstanceAsync(CancellationToken token)
        {
            await RunWithClusterAsync(2, _DefaultBreakTimeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                OpenCifsClientConnection second = sessions[1].Share.AdvancedConnection;
                OpenCifsClientOpenHandle holder = await first.OpenAsync(
                    sessions[0].Share.AdvancedTreeHandle,
                    "shared.txt",
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Exclusive).ConfigureAwait(false);
                TestAssertions.Equal(Smb2OplockLevel.Exclusive, holder.OplockLevel, "The first instance grants an exclusive oplock.");

                Task<OpenCifsClientOpenHandle> conflicting = second.OpenAsync(sessions[1].Share.AdvancedTreeHandle, "shared.txt", GenericRead, shareAccess: ShareAll, cancellationToken: token);
                await Task.Delay(300, token).ConfigureAwait(false);
                TestAssertions.False(conflicting.IsCompleted, "The conflicting open waits while the oplock break is unacknowledged.");

                OpenCifsClientOplockBreakNotification notification = await first.WaitForOplockBreakAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(Smb2OplockLevel.LevelII, notification.NewOplockLevel, "An exclusive oplock breaks to level II for another open ([MS-FSA] 2.1.5.18.2).");
                TestAssertions.True(notification.WasAcknowledged, "An exclusive oplock break needs an acknowledgment.");

                await conflicting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task ExternalBreakWaitsForAcknowledgmentAsync(CancellationToken token)
        {
            await RunWithClusterAsync(2, _DefaultBreakTimeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                Smb2LeaseState full = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
                await first.OpenAsync(
                    sessions[0].Share.AdvancedTreeHandle,
                    "shared.txt",
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: full).ConfigureAwait(false);
                ulong fileId = await LookupFileIdAsync(cluster.FileSystem, "shared.txt", token).ConfigureAwait(false);

                // The second instance breaks the lease the first instance granted, as a host would before an outside write.
                Task<int> breaking = cluster.Servers[1].BreakFileCachingAsync(cluster.FileSystem, fileId, OpenCifsCachingBreakReason.Read, token);
                OpenCifsClientLeaseBreakNotification notification = await first.WaitForLeaseBreakAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching, notification.NewLeaseState, "A break for an outside read takes write caching away.");
                int broken = await breaking.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(1, broken, "One open's caching was broken.");

                int again = await cluster.Servers[0].BreakFileCachingAsync(cluster.FileSystem, fileId, OpenCifsCachingBreakReason.Read, token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(0, again, "Nothing is left to break for a read once write caching is gone.");
            }, token).ConfigureAwait(false);
        }

        private static async Task ExternalBreakDowngradesAfterTimeoutAsync(CancellationToken token)
        {
            TimeSpan timeout = TimeSpan.FromMilliseconds(500);

            await RunWithClusterAsync(2, timeout, "shared.txt", async (cluster, sessions) =>
            {
                OpenCifsClientConnection first = sessions[0].Share.AdvancedConnection;
                Smb2LeaseState full = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
                await first.OpenAsync(
                    sessions[0].Share.AdvancedTreeHandle,
                    "shared.txt",
                    cancellationToken: token,
                    requestedOplockLevel: Smb2OplockLevel.Lease,
                    requestedLeaseState: full).ConfigureAwait(false);
                ulong fileId = await LookupFileIdAsync(cluster.FileSystem, "shared.txt", token).ConfigureAwait(false);

                // The client never reads the notification, so it never acknowledges.
                Stopwatch watch = Stopwatch.StartNew();
                int broken = await cluster.Servers[1].BreakFileCachingAsync(cluster.FileSystem, fileId, OpenCifsCachingBreakReason.Write, token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                watch.Stop();
                TestAssertions.Equal(1, broken, "One open's caching was broken.");
                TestAssertions.True(watch.Elapsed >= timeout - TimeSpan.FromMilliseconds(50), "The break waited for the acknowledgment timeout (" + watch.Elapsed.TotalMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) + " ms).");

                int again = await cluster.Servers[1].BreakFileCachingAsync(cluster.FileSystem, fileId, OpenCifsCachingBreakReason.All, token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(0, again, "After the timeout the lease is gone, so nothing is left to break.");
            }, token).ConfigureAwait(false);
        }

        private static async Task FailedInstanceStateExpiresAsync(CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            File.WriteAllText(Path.Combine(sharePath, "shared.txt"), "seed-data");

            try
            {
                IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
                OpenCifsInMemorySharedStateStore store = new OpenCifsInMemorySharedStateStore();
                OpenCifsServerSharedState failing = new OpenCifsServerSharedState(new OpenCifsServerOptions
                {
                    SharedStateStore = store,
                    InstanceId = "failing",
                    InstanceLeaseDuration = TimeSpan.FromMilliseconds(200)
                });
                OpenCifsServerSharedState surviving = new OpenCifsServerSharedState(new OpenCifsServerOptions
                {
                    SharedStateStore = store,
                    InstanceId = "surviving"
                });
                OpenCifsServerHost failingHost = CreateClusterHost(failing, fileSystem);
                OpenCifsServerHost survivingHost = CreateClusterHost(surviving, fileSystem);
                AuthenticatedTreeContext failingTree = AuthenticateAndConnectTree(failingHost);
                AuthenticatedTreeContext survivingTree = AuthenticateAndConnectTree(survivingHost);

                OpenCifsServerOperationResult<Smb2CreateResponse> exclusive = await failingHost.HandleCreateAsync(
                    failingTree.SessionId,
                    failingTree.TreeId,
                    CreateFileCreateRequest("shared.txt", Smb2CreateDisposition.Open, desiredAccess: GenericRead | GenericWrite, shareAccess: 0),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, exclusive.Status, "The failing instance opens the file without sharing.");
                OpenCifsServerOperationResult<Smb2LockResponse> locked = await failingHost.HandleLockAsync(
                    failingTree.SessionId,
                    failingTree.TreeId,
                    new Smb2LockRequest
                    {
                        PersistentFileId = exclusive.Response.PersistentFileId,
                        VolatileFileId = exclusive.Response.VolatileFileId,
                        Locks = new[] { LockElement(0, 4, Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately) }
                    },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, locked.Status, "The failing instance locks a range.");

                OpenCifsServerOperationResult<Smb2CreateResponse> blocked = await survivingHost.HandleCreateAsync(
                    survivingTree.SessionId,
                    survivingTree.TreeId,
                    CreateFileCreateRequest("shared.txt", Smb2CreateDisposition.Open, desiredAccess: GenericRead, shareAccess: ShareAll),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.SharingViolation, blocked.Status, "While the failing instance's lease holds, its open conflicts.");

                // The failing instance stops renewing; once its lease lapses the store expires it.
                await Task.Delay(TimeSpan.FromMilliseconds(500), token).ConfigureAwait(false);
                IReadOnlyList<string> expired = await surviving.Store.ExpireInstancesAsync(token).ConfigureAwait(false);
                TestAssertions.True(expired.Contains("failing"), "The store expires the instance that stopped renewing.");

                OpenCifsServerOperationResult<Smb2CreateResponse> opened = await survivingHost.HandleCreateAsync(
                    survivingTree.SessionId,
                    survivingTree.TreeId,
                    CreateFileCreateRequest("shared.txt", Smb2CreateDisposition.Open, desiredAccess: GenericRead | GenericWrite, shareAccess: ShareAll),
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, opened.Status, "The expired instance's open no longer conflicts.");
                OpenCifsServerOperationResult<Smb2LockResponse> relocked = await survivingHost.HandleLockAsync(
                    survivingTree.SessionId,
                    survivingTree.TreeId,
                    new Smb2LockRequest
                    {
                        PersistentFileId = opened.Response.PersistentFileId,
                        VolatileFileId = opened.Response.VolatileFileId,
                        Locks = new[] { LockElement(0, 4, Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately) }
                    },
                    token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, relocked.Status, "The expired instance's lock was released.");

                // The failed instance finds out on its next use of the store.
                CancellationToken fenced = failing.FencedToken;
                TestAssertions.False(fenced.IsCancellationRequested, "The failing instance has not used the store since it expired.");
                await failingHost.HandleReadAsync(
                    failingTree.SessionId,
                    failingTree.TreeId,
                    new Smb2ReadRequest
                    {
                        PersistentFileId = exclusive.Response.PersistentFileId,
                        VolatileFileId = exclusive.Response.VolatileFileId,
                        Length = 4,
                        Offset = 0
                    },
                    token).ConfigureAwait(false);
                TestAssertions.True(fenced.IsCancellationRequested, "The instance learns that it was fenced when its renewal is refused.");
                TestAssertions.False(failing.FencedToken.IsCancellationRequested, "Registered again, the instance serves new connections.");
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static OpenCifsServerHost CreateClusterHost(OpenCifsServerSharedState sharedState, IOpenCifsFileSystem fileSystem)
        {
            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions
            {
                ServerName = TestEnvironmentDefaults.DefaultServerName
            }, sharedState);
            host.RegisterShare(new OpenCifsServerShare(TestEnvironmentDefaults.DefaultShareName, fileSystem));
            host.RegisterAccount(new OpenCifsServerAccount
            {
                UserName = TestEnvironmentDefaults.DefaultUserName,
                UserDomain = TestEnvironmentDefaults.DefaultUserDomain,
                Password = TestEnvironmentDefaults.DefaultPassword
            });
            return host;
        }

        private static async Task RunWithClusterAsync(
            int instanceCount,
            TimeSpan breakTimeout,
            string seedFile,
            Func<LoopbackServerCluster, List<ConnectedShare>, Task> body,
            CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            File.WriteAllText(Path.Combine(sharePath, seedFile), "seed-data-for-shared-state");
            List<ConnectedShare> sessions = new List<ConnectedShare>();

            try
            {
                IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, instanceCount, breakTimeout, "127.0.0.1", null, token).ConfigureAwait(false);

                for (int index = 0; index < instanceCount; index++)
                {
                    sessions.Add(await cluster.ConnectAsync(index, token).ConfigureAwait(false));
                }

                await body(cluster, sessions).ConfigureAwait(false);
            }
            finally
            {
                await ServerConcurrencySuite.DisposeAllAsync(sessions).ConfigureAwait(false);
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static async Task<NtStatus> OpenStatusAsync(OpenCifsClientConnection connection, OpenCifsClientTreeHandle tree, string path, uint desiredAccess, uint shareAccess, CancellationToken token)
        {
            try
            {
                OpenCifsClientOpenHandle handle = await connection.OpenAsync(tree, path, desiredAccess, shareAccess: shareAccess, cancellationToken: token).ConfigureAwait(false);
                await connection.CloseAsync(handle, cancellationToken: token).ConfigureAwait(false);
                return NtStatus.Success;
            }
            catch (OpenCifsStatusException exception)
            {
                return exception.Status;
            }
        }

        private static async Task<NtStatus> StatusOfAsync(Func<Task> operation)
        {
            try
            {
                await operation().ConfigureAwait(false);
                return NtStatus.Success;
            }
            catch (OpenCifsStatusException exception)
            {
                return exception.Status;
            }
        }

        private static Smb2LockElement LockElement(ulong offset, ulong length, Smb2LockFlags flags)
        {
            return new Smb2LockElement
            {
                Offset = offset,
                Length = length,
                Flags = flags
            };
        }

        private static async Task<ulong> LookupFileIdAsync(IOpenCifsFileSystem fileSystem, string path, CancellationToken token)
        {
            OpenCifsServerCallerContext context = new OpenCifsServerCallerContext(0, 0, TestEnvironmentDefaults.DefaultShareName, string.Empty, string.Empty, false, false, null, null, false, false);
            OpenCifsFileInformation? information = await fileSystem.LookupAsync(context, path, token).ConfigureAwait(false);
            TestAssertions.True(information != null, "The file exists in the share.");
            return information!.FileId;
        }
    }
}
