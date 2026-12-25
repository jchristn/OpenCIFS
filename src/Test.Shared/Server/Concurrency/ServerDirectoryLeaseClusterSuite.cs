namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Directory leases across server instances that share one shared-state store: a change made through one instance
    /// breaks a directory lease granted by another, the parent lease key exemption ([MS-FSA] 2.1.4.12.2) holds across
    /// instances, and a host breaks a directory lease for a change made outside SMB with
    /// <see cref="OpenCifsDirectTcpServer.BreakDirectoryCachingAsync" />. Also covers
    /// <see cref="OpenCifsServerOptions.EnableDirectoryLeasing" /> turned off.
    /// </summary>
    internal static class ServerDirectoryLeaseClusterSuite
    {
        internal const string SuiteId = "Server-DirectoryLeaseCluster";

        private const string DirectoryName = "leased";
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint ParentLeaseKeySet = 0x04;
        private static readonly TimeSpan _BreakTimeout = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan _NoBreakWindow = TimeSpan.FromMilliseconds(500);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server directory leases across instances",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "CreateThroughOtherInstanceBreaksDirectoryLease",
                        displayName: "Creating a file through one instance breaks a directory lease granted by another instance to none, without waiting for the acknowledgment",
                        executeAsync: CreateThroughOtherInstanceBreaksDirectoryLeaseAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ParentLeaseKeyExemptionAcrossInstances",
                        displayName: "A create through another instance whose lease carries the directory's lease key as ParentLeaseKey does not break the directory lease; another parent key does ([MS-FSA] 2.1.4.12.2)",
                        executeAsync: ParentLeaseKeyExemptionAcrossInstancesAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ExternalDirectoryBreak",
                        displayName: "BreakDirectoryCachingAsync on one instance breaks a directory lease held through another instance and returns without waiting for the acknowledgment",
                        executeAsync: ExternalDirectoryBreakAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "DirectoryLeasingDisabled",
                        displayName: "With EnableDirectoryLeasing false the server does not advertise SMB2_GLOBAL_CAP_DIRECTORY_LEASING and grants no lease on a directory ([MS-SMB2] 3.3.5.4)",
                        executeAsync: DirectoryLeasingDisabledAsync)
                });
        }

        private static async Task CreateThroughOtherInstanceBreaksDirectoryLeaseAsync(CancellationToken token)
        {
            await RunWithClusterAsync(async (cluster, holder, other) =>
            {
                Guid key = Guid.NewGuid();
                ComplianceCreateResponse directory = await OpenDirectoryWithLeaseAsync(holder, key, token).ConfigureAwait(false);
                Stopwatch watch = Stopwatch.StartNew();
                ComplianceCreateResponse child = await CreateChildAsync(other, DirectoryName + "\\new.txt", null, token).ConfigureAwait(false);
                watch.Stop();
                TestAssertions.True(watch.Elapsed < _BreakTimeout, "The create does not wait for the break acknowledgment.");
                await ExpectBreakAsync(holder, key, token).ConfigureAwait(false);
                await AcknowledgeAsync(holder, key, token).ConfigureAwait(false);
                await CloseAsync(other, child, token).ConfigureAwait(false);
                await CloseAsync(holder, directory, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task ParentLeaseKeyExemptionAcrossInstancesAsync(CancellationToken token)
        {
            await RunWithClusterAsync(async (cluster, holder, other) =>
            {
                Guid key = Guid.NewGuid();
                ComplianceCreateResponse directory = await OpenDirectoryWithLeaseAsync(holder, key, token).ConfigureAwait(false);
                ComplianceCreateResponse own = await CreateChildAsync(other, DirectoryName + "\\own.txt", key, token).ConfigureAwait(false);
                await ExpectNoBreakAsync(holder, "The create carries the directory's lease key as ParentLeaseKey", token).ConfigureAwait(false);
                ComplianceCreateResponse foreign = await CreateChildAsync(other, DirectoryName + "\\foreign.txt", Guid.NewGuid(), token).ConfigureAwait(false);
                await ExpectBreakAsync(holder, key, token).ConfigureAwait(false);
                await AcknowledgeAsync(holder, key, token).ConfigureAwait(false);
                await CloseAsync(other, foreign, token).ConfigureAwait(false);
                await CloseAsync(other, own, token).ConfigureAwait(false);
                await CloseAsync(holder, directory, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task ExternalDirectoryBreakAsync(CancellationToken token)
        {
            await RunWithClusterAsync(async (cluster, holder, other) =>
            {
                Guid key = Guid.NewGuid();
                ComplianceCreateResponse directory = await OpenDirectoryWithLeaseAsync(holder, key, token).ConfigureAwait(false);
                OpenCifsServerCallerContext context = new OpenCifsServerCallerContext(0, 0, TestEnvironmentDefaults.DefaultShareName, string.Empty, string.Empty, false, false, null, null, false, false);
                OpenCifsFileInformation? information = await cluster.FileSystem.LookupAsync(context, DirectoryName, token).ConfigureAwait(false);
                TestAssertions.True(information != null, "The directory exists in the share.");

                // The second instance breaks the lease the first instance granted, as a host would after a change made
                // outside SMB. A break of read caching with handle caching does not wait ([MS-FSA] 2.1.4.12).
                Stopwatch watch = Stopwatch.StartNew();
                int broken = await cluster.Servers[1].BreakDirectoryCachingAsync(cluster.FileSystem, information!.FileId, token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                watch.Stop();
                TestAssertions.Equal(1, broken, "One directory lease was broken.");
                TestAssertions.True(watch.Elapsed < _BreakTimeout, "The external break does not wait for the acknowledgment.");
                await ExpectBreakAsync(holder, key, token).ConfigureAwait(false);
                int again = await cluster.Servers[0].BreakDirectoryCachingAsync(cluster.FileSystem, information.FileId, token).WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(0, again, "Nothing is left to break once the lease is breaking to none.");
                await AcknowledgeAsync(holder, key, token).ConfigureAwait(false);
                await CloseAsync(holder, directory, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task DirectoryLeasingDisabledAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, options => options.EnableDirectoryLeasing = false).ConfigureAwait(false);
            TestAssertions.Equal(0U, tree.Connection.ServerCapabilities & ComplianceSteps.CapDirectoryLeasing, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING is not advertised.");
            ComplianceCreateResponse made = await tree.OpenDirectoryAsync(DirectoryName, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
            await tree.CloseAsync(made, token).ConfigureAwait(false);
            ComplianceMessage created = await tree.CreateAsync(DirectoryName, token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle, Guid.Empty) }).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory with a V2 lease request");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
            TestAssertions.Equal((byte)0, open.OplockLevel, "No lease on a directory.");
            TestAssertions.True(open.FindContext("RqLs") == null, "No lease response context.");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
        }

        private static async Task RunWithClusterAsync(Func<LoopbackServerCluster, ClusterTree, ClusterTree, Task> body, CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            Directory.CreateDirectory(Path.Combine(sharePath, DirectoryName));

            try
            {
                IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 2, _BreakTimeout, "127.0.0.1", null, token).ConfigureAwait(false);
                await using ComplianceConnection first = await ComplianceConnection.ConnectAsync(cluster.Ports[0], token).ConfigureAwait(false);
                await using ComplianceConnection second = await ComplianceConnection.ConnectAsync(cluster.Ports[1], token).ConfigureAwait(false);
                ClusterTree holder = await ConnectTreeAsync(first, token).ConfigureAwait(false);
                ClusterTree other = await ConnectTreeAsync(second, token).ConfigureAwait(false);
                await body(cluster, holder, other).ConfigureAwait(false);
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static async Task<ClusterTree> ConnectTreeAsync(ComplianceConnection connection, CancellationToken token)
        {
            ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
            TestAssertions.True((connection.ServerCapabilities & ComplianceSteps.CapDirectoryLeasing) != 0, "Every instance advertises SMB2_GLOBAL_CAP_DIRECTORY_LEASING.");
            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token, TestEnvironmentDefaults.DefaultUserName, TestEnvironmentDefaults.DefaultPassword, TestEnvironmentDefaults.DefaultUserDomain).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
            ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, TestEnvironmentDefaults.DefaultShareName, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
            return new ClusterTree(connection, tree.Header.TreeId);
        }

        private static async Task<ComplianceCreateResponse> OpenDirectoryWithLeaseAsync(ClusterTree tree, Guid key, CancellationToken token)
        {
            byte[] body = ComplianceRequests.Create(DirectoryName, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.AttributeDirectory, ComplianceRequests.OplockLease, ComplianceRequests.ImpersonationImpersonation, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(key, LeaseRead | LeaseHandle, Guid.Empty) });
            ComplianceMessage created = await tree.Connection.ExchangeAsync(tree.Request(Smb2Command.Create, body), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, created, "CREATE of the directory with a V2 lease");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
            ComplianceCreateContext? lease = open.FindContext("RqLs");
            TestAssertions.True(lease != null, "The directory lease is granted.");
            TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(lease!.Data, 16, "LeaseState"), "Read-handle caching is granted.");
            return open;
        }

        private static async Task<ComplianceCreateResponse> CreateChildAsync(ClusterTree tree, string name, Guid? parentKey, CancellationToken token)
        {
            ComplianceCreateContext[]? contexts = parentKey.HasValue
                ? new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(Guid.NewGuid(), LeaseRead | LeaseHandle, parentKey.Value, ParentLeaseKeySet) }
                : null;
            byte[] body = ComplianceRequests.Create(name, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionCreate, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.AttributeNormal, parentKey.HasValue ? ComplianceRequests.OplockLease : ComplianceRequests.OplockNone, ComplianceRequests.ImpersonationImpersonation, contexts);
            ComplianceMessage created = await tree.Connection.ExchangeAsync(tree.Request(Smb2Command.Create, body), token, _BreakTimeout).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, created, "CREATE of '" + name + "'");
            return ComplianceCreateResponse.Parse(created.Body);
        }

        private static async Task CloseAsync(ClusterTree tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage closed = await tree.Connection.ExchangeAsync(tree.Request(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId)), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, closed, "CLOSE");
        }

        private static async Task AcknowledgeAsync(ClusterTree tree, Guid key, CancellationToken token)
        {
            ComplianceMessage ack = await tree.Connection.ExchangeAsync(tree.Request(Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(key, 0)), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, ack, "Lease Break Acknowledgment to none on the owning instance");
        }

        private static async Task ExpectBreakAsync(ClusterTree tree, Guid key, CancellationToken token)
        {
            while (true)
            {
                ComplianceFrame frame = await tree.Connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    ComplianceMessage message = frame.Messages[index];

                    if (message.Header.MessageId != UnsolicitedMessageId)
                    {
                        continue;
                    }

                    TestAssertions.Equal(key, new Guid(message.Body.AsSpan(8, 16)), "The owning instance sends the break for the directory lease.");
                    TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(message.Body, 24, "CurrentLeaseState"), "CurrentLeaseState is read-handle.");
                    TestAssertions.Equal(0U, ComplianceReader.U32(message.Body, 28, "NewLeaseState"), "The directory lease breaks to none.");
                    return;
                }
            }
        }

        private static async Task ExpectNoBreakAsync(ClusterTree tree, string because, CancellationToken token)
        {
            ComplianceFrame? frame;

            try
            {
                frame = await tree.Connection.TryReceiveFrameAsync(token, _NoBreakWindow).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return;
            }

            TestAssertions.True(frame == null, because + ": no lease break arrives.");
        }
    }
}
