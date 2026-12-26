namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Previous versions outside a single connection: the keys of versions in the shared-state store, share modes of a
    /// version across server instances, and the protocol helpers. The behavior at each dialect is in the compliance
    /// suites (<c>PreviousVersions.*</c>).
    /// </summary>
    internal static class ServerPreviousVersionsSuite
    {
        internal const string SuiteId = "Server-PreviousVersions";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server previous versions: shared state and protocol helpers",
                cases: new List<TestCaseDescriptor>
                {
                    Case("SharedFileKeys", "A version has a key of its own in the shared-state store, the same on every instance, and the live file keeps its key", SharedFileKeysAsync),
                    Case("ShareModesAcrossInstances", "An open of a version without sharing holds on every instance and does not touch the live file or another version", ShareModesAcrossInstancesAsync),
                    Case("TimewarpContext", "SMB2_CREATE_TIMEWARP_TOKEN round trip, and the times a FILETIME or a DateTime cannot hold ([MS-SMB2] 2.2.13.2.7)", TimewarpContextAsync),
                    Case("SnapshotArrayTokens", "@GMT tokens and the size-only form of SRV_SNAPSHOT_ARRAY ([MS-SMB2] 2.2.32.2)", SnapshotArrayTokensAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> body)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: body);
        }

        private static async Task SharedFileKeysAsync(CancellationToken token)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            OpenCifsSharedFileKey live = OpenCifsServerSharedState.GetFileKey(fileSystem, 7);
            OpenCifsSharedFileKey old = OpenCifsServerSharedState.GetFileKey(fileSystem, 7, SnapshotInMemoryFileSystem.OldSnapshot);
            OpenCifsSharedFileKey recent = OpenCifsServerSharedState.GetFileKey(fileSystem, 7, SnapshotInMemoryFileSystem.RecentSnapshot);
            TestAssertions.Equal(live, OpenCifsServerSharedState.GetFileKey(fileSystem, 7, null), "No snapshot is the live file's key.");
            TestAssertions.Equal(old, OpenCifsServerSharedState.GetFileKey(fileSystem, 7, SnapshotInMemoryFileSystem.OldSnapshot), "The key of a version is stable.");
            TestAssertions.Equal(3, new HashSet<OpenCifsSharedFileKey> { live, old, recent }.Count, "The live file and each version have their own keys.");
            TestAssertions.Equal(7UL, old.FileId, "The key keeps the FileId.");

            string prefix = new string('v', OpenCifsSharedFileKey.MaximumVolumeIdLength - 1);
            fileSystem.SharedStateVolumeId = prefix + "1";
            OpenCifsSharedFileKey first = OpenCifsServerSharedState.GetFileKey(fileSystem, 7, SnapshotInMemoryFileSystem.OldSnapshot);
            fileSystem.SharedStateVolumeId = prefix + "2";
            OpenCifsSharedFileKey second = OpenCifsServerSharedState.GetFileKey(fileSystem, 7, SnapshotInMemoryFileSystem.OldSnapshot);
            TestAssertions.True(first.VolumeId.Length <= OpenCifsSharedFileKey.MaximumVolumeIdLength, "The longest volume identifier still fits.");
            TestAssertions.False(first.Equals(second), "Two long volume identifiers stay apart.");
        }

        private static async Task ShareModesAcrossInstancesAsync(CancellationToken token)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 2, TimeSpan.FromSeconds(5), "127.0.0.1", null, token).ConfigureAwait(false);
            await using ComplianceConnection first = await ComplianceConnection.ConnectAsync(cluster.Ports[0], token).ConfigureAwait(false);
            await using ComplianceConnection second = await ComplianceConnection.ConnectAsync(cluster.Ports[1], token).ConfigureAwait(false);
            ClusterTree holder = await ConnectTreeAsync(first, token).ConfigureAwait(false);
            ClusterTree other = await ConnectTreeAsync(second, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await OpenAsync(holder, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), "A version opened without sharing");
            ComplianceAssert.Status(NtStatus.SharingViolation, await OpenAsync(other, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), "The same version through the other instance");
            ComplianceAssert.Status(NtStatus.Success, await OpenAsync(other, SnapshotInMemoryFileSystem.RecentSnapshot, token).ConfigureAwait(false), "Another version through the other instance");
            ComplianceAssert.Status(NtStatus.Success, await OpenAsync(other, null, token).ConfigureAwait(false), "The live file through the other instance");
        }

        private static async Task<ClusterTree> ConnectTreeAsync(ComplianceConnection connection, CancellationToken token)
        {
            ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false), "Setup: NEGOTIATE");
            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token, TestEnvironmentDefaults.DefaultUserName, TestEnvironmentDefaults.DefaultPassword, TestEnvironmentDefaults.DefaultUserDomain).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
            ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, TestEnvironmentDefaults.DefaultShareName, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
            return new ClusterTree(connection, tree.Header.TreeId);
        }

        private static Task<ComplianceMessage> OpenAsync(ClusterTree tree, DateTime? snapshot, CancellationToken token)
        {
            List<ComplianceCreateContext> contexts = new List<ComplianceCreateContext>();

            if (snapshot.HasValue)
            {
                contexts.Add(new ComplianceCreateContext("TWrp", Smb2CreateTimewarpContext.FromDateTime(snapshot.Value).ToCreateContext().Data));
            }

            byte[] body = ComplianceRequests.Create(SnapshotInMemoryFileSystem.ReportPath, ComplianceRequests.GenericRead, ComplianceRequests.ShareNone, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.AttributeNormal, ComplianceRequests.OplockNone, ComplianceRequests.ImpersonationImpersonation, contexts);
            return tree.Connection.ExchangeAsync(tree.Request(Smb2Command.Create, body), token);
        }

        private static Task TimewarpContextAsync(CancellationToken token)
        {
            DateTime time = SnapshotInMemoryFileSystem.OldSnapshot.AddTicks(1);
            Smb2CreateContext context = Smb2CreateTimewarpContext.FromDateTime(time).ToCreateContext();
            TestAssertions.True(context.Name.SequenceEqual(new byte[] { (byte)'T', (byte)'W', (byte)'r', (byte)'p' }), "The name is TWrp.");
            TestAssertions.True(context.Data.SequenceEqual(BitConverter.GetBytes(time.ToFileTimeUtc())), "The data is the FILETIME, little endian.");
            TestAssertions.True(Smb2CreateTimewarpContext.ReadFrom(context).TryGetDateTime(out DateTime parsed), "The time is read back.");
            TestAssertions.Equal(time, parsed, "The time keeps its precision.");
            TestAssertions.Equal(DateTimeKind.Utc, parsed.Kind, "The time is UTC.");
            TestAssertions.Equal((ulong)time.ToFileTimeUtc(), Smb2CreateTimewarpContext.FromDateTime(time.ToLocalTime()).Timestamp, "A local time is converted.");
            TestAssertions.Equal((ulong)time.ToFileTimeUtc(), Smb2CreateTimewarpContext.FromDateTime(DateTime.SpecifyKind(time, DateTimeKind.Unspecified)).Timestamp, "An unspecified time is UTC.");
            TestAssertions.True(new Smb2CreateTimewarpContext { Timestamp = (ulong)DateTime.MaxValue.ToFileTimeUtc() }.TryGetDateTime(out _), "The last time a DateTime holds.");
            TestAssertions.False(new Smb2CreateTimewarpContext { Timestamp = (ulong)DateTime.MaxValue.ToFileTimeUtc() + 1 }.TryGetDateTime(out _), "One tick later.");
            TestAssertions.False(new Smb2CreateTimewarpContext { Timestamp = UInt64.MaxValue }.TryGetDateTime(out _), "The largest Timestamp.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => Smb2CreateTimewarpContext.FromDateTime(new DateTime(1600, 12, 31, 0, 0, 0, DateTimeKind.Utc)), "A time before 1601.");
            TestAssertions.Throws<ProtocolEncodingException>(() => Smb2CreateTimewarpContext.ReadFrom(new Smb2CreateContext { Name = context.Name, Data = new byte[7] }), "Seven bytes of data.");
            return Task.CompletedTask;
        }

        private static Task SnapshotArrayTokensAsync(CancellationToken token)
        {
            TestAssertions.Equal("@GMT-2025.01.02-03.04.05", SrvSnapshotArray.FormatToken(SnapshotInMemoryFileSystem.OldSnapshot.AddMilliseconds(999)), "A token holds whole seconds.");
            TestAssertions.Equal("@GMT-2025.01.02-03.04.05", SrvSnapshotArray.FormatToken(SnapshotInMemoryFileSystem.OldSnapshot.ToLocalTime()), "A local time is converted.");
            TestAssertions.True(SrvSnapshotArray.TryParseToken("@GMT-2025.01.02-03.04.05", out DateTime parsed), "A token is read.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.OldSnapshot, parsed, "The token's time.");
            TestAssertions.Equal(DateTimeKind.Utc, parsed.Kind, "The token's time is UTC.");
            string?[] invalid = new string?[] { null, string.Empty, "@GMT-2025.01.02-03.04", "@GMT-2025.13.02-03.04.05", "@gmt-2025.01.02-03.04.05", "@GMT-2025.01.02-03.04.05 " };

            for (int index = 0; index < invalid.Length; index++)
            {
                TestAssertions.False(SrvSnapshotArray.TryParseToken(invalid[index], out _), "Not a token: '" + invalid[index] + "'.");
            }

            byte[] sizeOnly = new SrvSnapshotArray { NumberOfSnapshots = 3, SnapshotArraySize = 152 }.ToByteArray();
            TestAssertions.Equal(16, sizeOnly.Length, "The size-only form is 16 bytes.");
            SrvSnapshotArray read = SrvSnapshotArray.ReadFrom(sizeOnly);
            TestAssertions.Equal(3U, read.NumberOfSnapshots, "The count.");
            TestAssertions.Equal(152U, read.SnapshotArraySize, "The size needed.");
            TestAssertions.Equal(0, read.Snapshots.Length, "No tokens.");
            return Task.CompletedTask;
        }
    }
}
