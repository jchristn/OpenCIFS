namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Many library clients working on one server at once for a fixed time: private files written, read back by
    /// checksum, renamed and deleted; a shared file whose regions are rewritten under exclusive byte-range locks and read
    /// by other opens, which must see either a lock conflict or a whole region ([MS-FSA] 2.1.4.10, 2.1.5.2); lease and
    /// batch-oplock holders whose caching another connection breaks ([MS-SMB2] 3.3.4.6, 3.3.4.7); and clients that connect,
    /// work and go away, some without closing their opens. The case fails on any data mismatch, any request that does
    /// not finish in time (a deadlock), any exception the listener reports, any connection, open, storage handle or
    /// shared-state entry left once every client is gone, heap growth during the steady state, or thread growth.
    /// </summary>
    /// <remarks>
    /// The default run lasts <see cref="DefaultSeconds" /> seconds with <see cref="DefaultClients" /> workers, which keeps
    /// CI fast. <c>OPENCIFS_STRESS_SECONDS</c> and <c>OPENCIFS_STRESS_CLIENTS</c> set a longer or wider run.
    /// </remarks>
    internal static class ServerStressSuite
    {
        internal const string SuiteId = "Stress-Server";

        internal const int DefaultSeconds = 8;

        internal const int DefaultClients = 16;

        private const string SecondsVariable = "OPENCIFS_STRESS_SECONDS";

        private const string ClientsVariable = "OPENCIFS_STRESS_CLIENTS";

        private const int RegionCount = 4;

        private const int RegionSize = 32768;

        private const int RegionHeaderSize = 16;

        private const int RegionHashSize = 32;

        private const uint GenericReadWrite = 0xC0000000U;

        private const uint ShareAll = 0x00000007U;

        private const long HeapGrowthLimitBytes = 96L * 1024 * 1024;

        private const long ResidualHeapLimitBytes = 48L * 1024 * 1024;

        private static readonly TimeSpan _OperationLimit = TimeSpan.FromSeconds(60);

        private static readonly TimeSpan _ReleaseLimit = TimeSpan.FromSeconds(15);

        private static readonly TimeSpan _ChurnInterval = TimeSpan.FromMilliseconds(100);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server stress: parallel clients, data integrity, deadlock, leak, memory and thread checks",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ParallelClientsKeepDataIntactAndReleaseEverything",
                        displayName: "Parallel clients doing create, write, read, rename, delete, byte-range locks and oplock and lease breaks keep every byte intact, never deadlock, and leave no connection, open, handle, lock, heap or thread behind",
                        executeAsync: ParallelClientsKeepDataIntactAndReleaseEverythingAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ConnectionListSnapshotIsConsistentWhileConnectionsComeAndGo",
                        displayName: "The instance's connection list, which every CREATE, READ and change notification walks, never throws and never holds a null connection while connections register and unregister",
                        executeAsync: ConnectionListSnapshotIsConsistentWhileConnectionsComeAndGoAsync)
                });
        }

        internal static int ReadSetting(string variable, int defaultValue, int minimum, int maximum)
        {
            string? text = Environment.GetEnvironmentVariable(variable);

            if (!string.IsNullOrWhiteSpace(text) && int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int value))
            {
                return Math.Clamp(value, minimum, maximum);
            }

            return defaultValue;
        }

        private static async Task ParallelClientsKeepDataIntactAndReleaseEverythingAsync(CancellationToken token)
        {
            int seconds = ReadSetting(SecondsVariable, DefaultSeconds, 1, 86400);
            int clients = ReadSetting(ClientsVariable, DefaultClients, 4, 512);
            TimeSpan duration = TimeSpan.FromSeconds(seconds);
            long baselineHeap = CollectAndMeasureHeap();
            int baselineThreads = CurrentThreadCount();
            StressLedger ledger = new StressLedger();
            List<long> heapSamples = new List<long>();
            ConcurrentDictionary<string, string> survivingFiles = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Stopwatch runWatch = Stopwatch.StartNew();
            string report;

            await using (StressServer server = await StressServer.StartAsync(options => options.BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(30), token).ConfigureAwait(false))
            {
                PrepareShare(server, clients);

                DateTime stopAt = DateTime.UtcNow + duration;
                using CancellationTokenSource monitorStop = new CancellationTokenSource();
                Task monitor = SampleHeapAsync(heapSamples, duration, monitorStop.Token);
                Task[] workers = new Task[clients];

                for (int index = 0; index < clients; index++)
                {
                    int workerIndex = index;
                    workers[index] = Task.Run(() => RunWorkerAsync(server, workerIndex, stopAt, ledger, survivingFiles, token), token);
                }

                try
                {
                    await Task.WhenAll(workers).WaitAsync(duration + TimeSpan.FromSeconds(90), token).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    throw new InvalidOperationException("The stress workers did not finish within " + (duration.TotalSeconds + 90) + " s; the server deadlocked or stalled (" + server.Describe() + "; " + ledger.DescribeCounts() + ")." + Environment.NewLine + "Last activity per worker:" + Environment.NewLine + ledger.DescribeActivities() + Environment.NewLine + DescribeExceptions(server));
                }

                monitorStop.Cancel();
                await monitor.ConfigureAwait(false);
                TestAssertions.True(ledger.FailureCount == 0, ledger.FailureCount + " stress operation(s) failed (" + ledger.DescribeCounts() + "):" + Environment.NewLine + ledger.DescribeFailures());

                // A fresh client sees exactly the private files the workers left, with the bytes they wrote.
                await using (ConnectedShare checker = await server.ConnectAsync(SmbDialect.Smb311, token).ConfigureAwait(false))
                {
                    await VerifySurvivingFilesAsync(checker.Share, clients, survivingFiles, token).ConfigureAwait(false);
                    byte[] shared = await checker.Share.Files.ReadAllBytesAsync("shared.bin", token).ConfigureAwait(false);

                    for (int region = 0; region < RegionCount; region++)
                    {
                        string? problem = CheckRegion(shared.AsSpan(region * RegionSize, RegionSize));
                        TestAssertions.True(problem == null, "Region " + region + " of shared.bin is torn at the end of the run: " + problem);
                    }
                }

                await server.AssertReleasedAsync(_ReleaseLimit, "After every stress client disconnected", token).ConfigureAwait(false);
                server.AssertNoListenerExceptions();
                report = server.Describe() + "; storage handles opened=" + server.FileSystem.TotalHandles.ToString(CultureInfo.InvariantCulture);
            }

            runWatch.Stop();
            long residualHeap = CollectAndMeasureHeap() - baselineHeap;
            long steadyGrowth = heapSamples.Count >= 3 ? heapSamples[heapSamples.Count - 1] - heapSamples[1] : 0;
            int threads = await WaitForThreadsAsync(baselineThreads, token).ConfigureAwait(false);
            string summary = string.Format(
                CultureInfo.InvariantCulture,
                "{0} clients for {1} s ({2:F1} s with checks): {3} operations ({4}); heap samples MB [{5}]; residual heap {6:F1} MB; threads {7} -> {8}; {9}",
                clients,
                seconds,
                runWatch.Elapsed.TotalSeconds,
                ledger.TotalOperations,
                ledger.DescribeCounts(),
                string.Join(", ", heapSamples.ConvertAll(sample => (sample / (1024.0 * 1024.0)).ToString("F1", CultureInfo.InvariantCulture))),
                residualHeap / (1024.0 * 1024.0),
                baselineThreads,
                threads,
                report);
            WriteRunLog(summary);
            TestAssertions.True(steadyGrowth < HeapGrowthLimitBytes, "The managed heap grew by " + (steadyGrowth / (1024 * 1024)) + " MB between the first steady-state sample and the last: " + summary);
            TestAssertions.True(residualHeap < ResidualHeapLimitBytes, "The managed heap kept " + (residualHeap / (1024 * 1024)) + " MB after the server stopped: " + summary);
            TestAssertions.True(threads <= ThreadLimit(baselineThreads), "The process kept " + threads + " threads after the run (" + baselineThreads + " before): " + summary);
        }

        private static async Task ConnectionListSnapshotIsConsistentWhileConnectionsComeAndGoAsync(CancellationToken token)
        {
            OpenCifsServerOptions options = new OpenCifsServerOptions { ServerName = "127.0.0.1" };
            OpenCifsServerSharedState sharedState = new OpenCifsServerSharedState(options);
            using CancellationTokenSource stop = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            long snapshots = 0;
            long churn = 0;

            // Connections register when their host is created and unregister when the connection ends; the
            // CREATE, READ and CHANGE_NOTIFY paths read the list from other connections' tasks at the same time.
            Task[] churners = new Task[4];

            for (int index = 0; index < churners.Length; index++)
            {
                churners[index] = Task.Run(
                    () =>
                    {
                        while (!stop.IsCancellationRequested)
                        {
                            OpenCifsServerHost host = new OpenCifsServerHost(options, sharedState);
                            host.UnregisterFromSharedState();
                            Interlocked.Increment(ref churn);
                        }
                    },
                    token);
            }

            Task[] readers = new Task[4];

            for (int index = 0; index < readers.Length; index++)
            {
                readers[index] = Task.Run(
                    () =>
                    {
                        while (!stop.IsCancellationRequested)
                        {
                            IReadOnlyList<OpenCifsServerHost> hosts = sharedState.Hosts;

                            for (int position = 0; position < hosts.Count; position++)
                            {
                                if (hosts[position] == null)
                                {
                                    throw new InvalidOperationException("The connection list held a null connection at position " + position + " of " + hosts.Count + ".");
                                }
                            }

                            Interlocked.Increment(ref snapshots);
                        }
                    },
                    token);
            }

            await Task.WhenAll(churners).ConfigureAwait(false);
            await Task.WhenAll(readers).ConfigureAwait(false);
            TestAssertions.True(Interlocked.Read(ref churn) > 1000 && Interlocked.Read(ref snapshots) > 1000, "The churn (" + churn + " connections) and the reads (" + snapshots + " snapshots) both ran.");
        }

        internal static async Task RunWorkerAsync(StressServer server, int workerIndex, DateTime stopAt, StressLedger ledger, ConcurrentDictionary<string, string> survivingFiles, CancellationToken token)
        {
            string worker = "worker-" + workerIndex.ToString(CultureInfo.InvariantCulture);

            try
            {
                switch (workerIndex % 4)
                {
                    case 0:
                        await RunPrivateFileWorkerAsync(server, workerIndex, stopAt, ledger, survivingFiles, token).ConfigureAwait(false);
                        break;
                    case 1:
                        await RunRegionWorkerAsync(server, workerIndex, stopAt, ledger, token).ConfigureAwait(false);
                        break;
                    case 2:
                        await RunBreakWorkerAsync(server, workerIndex, stopAt, ledger, token).ConfigureAwait(false);
                        break;
                    default:
                        await RunChurnWorkerAsync(server, workerIndex, stopAt, ledger, token).ConfigureAwait(false);
                        break;
                }
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                ledger.Fail(worker, exception);
            }
        }

        /// <summary>
        /// Create the shared region file and one directory per worker in the share.
        /// </summary>
        internal static void PrepareShare(StressServer server, int clients)
        {
            File.WriteAllBytes(Path.Combine(server.SharePath, "shared.bin"), new byte[RegionCount * RegionSize]);

            for (int index = 0; index < clients; index++)
            {
                Directory.CreateDirectory(Path.Combine(server.SharePath, WorkerDirectory(index)));
            }
        }

        private static SmbDialect WorkerDialect(int workerIndex, int iteration)
        {
            switch ((workerIndex + iteration) % 3)
            {
                case 0:
                    return SmbDialect.Smb21;
                case 1:
                    return SmbDialect.Smb302;
                default:
                    return SmbDialect.Smb311;
            }
        }

        private static async Task RunPrivateFileWorkerAsync(StressServer server, int workerIndex, DateTime stopAt, StressLedger ledger, ConcurrentDictionary<string, string> survivingFiles, CancellationToken token)
        {
            Random random = new Random(1000 + workerIndex);
            string directory = WorkerDirectory(workerIndex);
            await using ConnectedShare session = await server.ConnectAsync(WorkerDialect(workerIndex, 0), token).ConfigureAwait(false);
            OpenCifsShareSession share = session.Share;

            for (int iteration = 0; DateTime.UtcNow < stopAt; iteration++)
            {
                string name = directory + "\\f" + iteration.ToString(CultureInfo.InvariantCulture) + ".bin";
                string renamed = directory + "\\r" + iteration.ToString(CultureInfo.InvariantCulture) + ".bin";
                byte[] content = new byte[random.Next(1, 300 * 1024)];
                random.NextBytes(content);
                string hash = Convert.ToHexString(SHA256.HashData(content));

                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunPrivateFileWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WriteAllBytesAsync");
                await share.Files.WriteAllBytesAsync(name, content, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("write");
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunPrivateFileWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": ReadAllBytesAsync");
                byte[] read = await share.Files.ReadAllBytesAsync(name, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("read");
                ExpectHash(hash, read, name);
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunPrivateFileWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": RenameAsync");
                await share.Files.RenameAsync(name, renamed, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("rename");
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunPrivateFileWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": ReadAsync");
                byte[] partial = await share.Files.ReadAsync(renamed, 0, Math.Min(4096, content.Length), token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("read");

                if (!partial.AsSpan().SequenceEqual(content.AsSpan(0, partial.Length)))
                {
                    throw new InvalidDataException("The first bytes of " + renamed + " differ from what was written before the rename.");
                }

                if (iteration % 2 == 0)
                {
                    ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunPrivateFileWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": DeleteAsync");
                    await share.Files.DeleteAsync(renamed, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                    ledger.Count("delete");
                }
                else
                {
                    survivingFiles[renamed] = hash;
                }
            }
        }

        private static async Task RunRegionWorkerAsync(StressServer server, int workerIndex, DateTime stopAt, StressLedger ledger, CancellationToken token)
        {
            Random random = new Random(2000 + workerIndex);
            await using ConnectedShare session = await server.ConnectAsync(WorkerDialect(workerIndex, 0), token).ConfigureAwait(false);
            OpenCifsClientConnection connection = session.Share.AdvancedConnection;
            OpenCifsClientOpenHandle? handle = null;
            long sequence = 0;

            try
            {
                for (int iteration = 0; DateTime.UtcNow < stopAt; iteration++)
                {
                    if (handle == null)
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": OpenAsync");
                        handle = await connection.OpenAsync(session.Share.AdvancedTreeHandle, "shared.bin", GenericReadWrite, shareAccess: ShareAll, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("open");
                    }

                    int region = random.Next(RegionCount);
                    ulong offset = (ulong)(region * RegionSize);
                    Smb2LockElement exclusive = new Smb2LockElement { Offset = offset, Length = RegionSize, Flags = Smb2LockFlags.ExclusiveLock };
                    Smb2LockElement unlock = new Smb2LockElement { Offset = offset, Length = RegionSize, Flags = Smb2LockFlags.Unlock };

                    // A lock without FAIL_IMMEDIATELY waits for the other holders of the region ([MS-SMB2] 3.3.5.14).
                    ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": LockAsync");
                    await connection.LockAsync(handle, new[] { exclusive }, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                    ledger.Count("lock");

                    try
                    {
                        sequence++;
                        byte[] record = BuildRegion(random, workerIndex, sequence);
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WriteAsync");
                        await connection.WriteAsync(handle, record, offset, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("write");
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": ReadAsync");
                        byte[] back = await connection.ReadAsync(handle, RegionSize, offset, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("read");

                        if (!back.AsSpan().SequenceEqual(record))
                        {
                            throw new InvalidDataException("Region " + region + " changed under an exclusive lock held by " + workerIndex + ".");
                        }
                    }
                    finally
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": LockAsync");
                        await connection.LockAsync(handle, new[] { unlock }, CancellationToken.None).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("unlock");
                    }

                    // An unlocked read of another region sees the whole region or a lock conflict, never a torn region.
                    int otherRegion = random.Next(RegionCount);

                    try
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": ReadAsync");
                        byte[] other = await connection.ReadAsync(handle, RegionSize, (ulong)(otherRegion * RegionSize), cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("read");
                        string? problem = CheckRegion(other);

                        if (problem != null)
                        {
                            throw new InvalidDataException("An unlocked read of region " + otherRegion + " returned a torn region: " + problem);
                        }
                    }
                    catch (OpenCifsStatusException exception) when (exception.Status == NtStatus.FileLockConflict)
                    {
                        ledger.Count("read-lock-conflict");
                    }

                    if (iteration % 8 == 7)
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunRegionWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": CloseAsync");
                        await connection.CloseAsync(handle, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("close");
                        handle = null;
                    }
                }
            }
            finally
            {
                if (handle != null && connection.IsConnected)
                {
                    await connection.TryCloseAsync(handle, cancellationToken: CancellationToken.None).ConfigureAwait(false);
                }
            }
        }

        private static async Task RunBreakWorkerAsync(StressServer server, int workerIndex, DateTime stopAt, StressLedger ledger, CancellationToken token)
        {
            Random random = new Random(3000 + workerIndex);
            string path = "break-" + workerIndex.ToString(CultureInfo.InvariantCulture) + ".bin";
            Smb2LeaseState full = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;

            // The two connections last the whole run: a new pair per iteration would use up the client's ephemeral
            // ports (TIME_WAIT) in a long run.
            SmbDialect dialect = (workerIndex / 4) % 2 == 0 ? SmbDialect.Smb311 : SmbDialect.Smb21;
            await using ConnectedShare holderSession = await server.ConnectAsync(dialect, token).ConfigureAwait(false);
            await using ConnectedShare breakerSession = await server.ConnectAsync(dialect, token).ConfigureAwait(false);
            OpenCifsClientConnection holder = holderSession.Share.AdvancedConnection;
            OpenCifsClientConnection breaker = breakerSession.Share.AdvancedConnection;

            for (int iteration = 0; DateTime.UtcNow < stopAt; iteration++)
            {
                bool useLease = iteration % 2 == 0;
                OpenCifsClientOpenHandle held = useLease
                    ? await holder.OpenAsync(holderSession.Share.AdvancedTreeHandle, path, GenericReadWrite, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Lease, requestedLeaseState: full).WaitAsync(_OperationLimit, token).ConfigureAwait(false)
                    : await holder.OpenAsync(holderSession.Share.AdvancedTreeHandle, path, GenericReadWrite, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Batch).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("open");
                byte[] content = new byte[random.Next(1, 60000)];
                random.NextBytes(content);
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": SetEndOfFileAsync");
                await holder.SetEndOfFileAsync(held, 0, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WriteAsync");
                await holder.WriteAsync(held, content, 0, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("write");
                bool expectBreak = useLease ? (held.LeaseState & Smb2LeaseState.WriteCaching) != 0 : held.OplockLevel == Smb2OplockLevel.Batch || held.OplockLevel == Smb2OplockLevel.Exclusive;

                // A second connection's open conflicts with the holder's caching and waits for the break to be
                // acknowledged ([MS-SMB2] 3.3.4.6, 3.3.4.7, 3.3.5.9).
                Task<OpenCifsClientOpenHandle> conflicting = breaker.OpenAsync(breakerSession.Share.AdvancedTreeHandle, path, GenericReadWrite, shareAccess: ShareAll, cancellationToken: token);

                if (expectBreak)
                {
                    if (useLease)
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WaitForLeaseBreakAsync");
                        await holder.WaitForLeaseBreakAsync(token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("lease-break");
                    }
                    else
                    {
                        ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WaitForOplockBreakAsync");
                        await holder.WaitForOplockBreakAsync(token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                        ledger.Count("oplock-break");
                    }
                }

                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WaitAsync");
                OpenCifsClientOpenHandle other = await conflicting.WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("open");
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": ReadAsync");
                byte[] seen = await breaker.ReadAsync(other, (uint)content.Length, 0, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("read");

                if (!seen.AsSpan().SequenceEqual(content))
                {
                    throw new InvalidDataException("After the break of " + path + " the other connection read different bytes than the holder wrote.");
                }

                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": CloseAsync");
                await breaker.CloseAsync(other, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunBreakWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": CloseAsync");
                await holder.CloseAsync(held, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("close");
            }
        }

        private static async Task RunChurnWorkerAsync(StressServer server, int workerIndex, DateTime stopAt, StressLedger ledger, CancellationToken token)
        {
            string directory = WorkerDirectory(workerIndex);

            for (int iteration = 0; DateTime.UtcNow < stopAt; iteration++)
            {
                if (iteration != 0)
                {
                    // At most ten connections a second per churn worker, so a long run does not exhaust the client's
                    // ephemeral ports (each closed connection holds one in TIME_WAIT).
                    await Task.Delay(_ChurnInterval, token).ConfigureAwait(false);
                }

                await using ConnectedShare session = await server.ConnectAsync(WorkerDialect(workerIndex, iteration), token).ConfigureAwait(false);
                ledger.Count("connect");
                string name = directory + "\\c" + iteration.ToString(CultureInfo.InvariantCulture) + ".txt";
                byte[] content = Encoding.UTF8.GetBytes("churn " + workerIndex + " " + iteration);
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunChurnWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": WriteAllBytesAsync");
                await session.Share.Files.WriteAllBytesAsync(name, content, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("write");
                ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunChurnWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": EnumerateAsync");
                OpenCifsClientDirectoryEntry[] entries = await session.Share.Directories.EnumerateAsync(directory, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                ledger.Count("enumerate");

                if (Array.FindIndex(entries, entry => string.Equals(directory + "\\" + entry.FileName, name, StringComparison.OrdinalIgnoreCase)) < 0)
                {
                    throw new InvalidDataException("The enumeration of " + directory + " does not list " + name + ".");
                }

                if (iteration % 3 == 2)
                {
                    // Leave an open (and a byte-range lock on it) behind: the disconnect must release both.
                    ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunChurnWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": OpenAsync");
                    OpenCifsClientOpenHandle abandoned = await session.Share.AdvancedConnection.OpenAsync(session.Share.AdvancedTreeHandle, name, GenericReadWrite, shareAccess: ShareAll, cancellationToken: token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                    ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunChurnWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": LockAsync");
                    await session.Share.AdvancedConnection.LockAsync(abandoned, new[] { new Smb2LockElement { Offset = 0, Length = 1, Flags = Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately } }, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                    ledger.Count("abandoned-open");
                }
                else
                {
                    ledger.Activity("worker-" + workerIndex.ToString(CultureInfo.InvariantCulture), "RunChurnWorkerAsync iteration " + iteration.ToString(CultureInfo.InvariantCulture) + ": DeleteAsync");
                    await session.Share.Files.DeleteAsync(name, token).WaitAsync(_OperationLimit, token).ConfigureAwait(false);
                    ledger.Count("delete");
                }
            }
        }

        private static async Task VerifySurvivingFilesAsync(OpenCifsShareSession share, int clients, ConcurrentDictionary<string, string> survivingFiles, CancellationToken token)
        {
            for (int index = 0; index < clients; index += 4)
            {
                string directory = WorkerDirectory(index);
                OpenCifsClientDirectoryEntry[] entries = await share.Directories.EnumerateAsync(directory, cancellationToken: token).ConfigureAwait(false);
                SortedSet<string> names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (OpenCifsClientDirectoryEntry entry in entries)
                {
                    if (entry.FileName != "." && entry.FileName != "..")
                    {
                        names.Add(directory + "\\" + entry.FileName);
                    }
                }

                SortedSet<string> expected = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (KeyValuePair<string, string> entry in survivingFiles)
                {
                    if (entry.Key.StartsWith(directory + "\\", StringComparison.OrdinalIgnoreCase))
                    {
                        expected.Add(entry.Key);
                    }
                }

                TestAssertions.Equal(string.Join(",", expected), string.Join(",", names), "Worker " + index + " left exactly the files it renamed and did not delete.");

                foreach (string name in expected)
                {
                    byte[] bytes = await share.Files.ReadAllBytesAsync(name, token).ConfigureAwait(false);
                    ExpectHash(survivingFiles[name], bytes, name);
                }
            }
        }

        private static byte[] BuildRegion(Random random, int workerIndex, long sequence)
        {
            byte[] region = new byte[RegionSize];
            int payloadLength = random.Next(1, RegionSize - RegionHeaderSize - RegionHashSize);
            BinaryPrimitives.WriteInt64LittleEndian(region.AsSpan(0, 8), sequence);
            BinaryPrimitives.WriteInt32LittleEndian(region.AsSpan(8, 4), workerIndex);
            BinaryPrimitives.WriteInt32LittleEndian(region.AsSpan(12, 4), payloadLength);
            random.NextBytes(region.AsSpan(RegionHeaderSize, payloadLength));
            SHA256.HashData(region.AsSpan(0, RegionHeaderSize + payloadLength), region.AsSpan(RegionHeaderSize + payloadLength, RegionHashSize));
            return region;
        }

        /// <summary>
        /// Null when <paramref name="region" /> is all zero (never written) or one whole record; otherwise what is wrong.
        /// </summary>
        private static string? CheckRegion(ReadOnlySpan<byte> region)
        {
            if (region.Length != RegionSize)
            {
                return "the read returned " + region.Length + " bytes instead of " + RegionSize;
            }

            if (region.IndexOfAnyExcept((byte)0) < 0)
            {
                return null;
            }

            int payloadLength = BinaryPrimitives.ReadInt32LittleEndian(region.Slice(12, 4));

            if (payloadLength <= 0 || payloadLength > RegionSize - RegionHeaderSize - RegionHashSize)
            {
                return "the payload length field is " + payloadLength;
            }

            byte[] expected = SHA256.HashData(region.Slice(0, RegionHeaderSize + payloadLength));

            if (!region.Slice(RegionHeaderSize + payloadLength, RegionHashSize).SequenceEqual(expected))
            {
                return "the checksum of the record by worker " + BinaryPrimitives.ReadInt32LittleEndian(region.Slice(8, 4)) + " sequence " + BinaryPrimitives.ReadInt64LittleEndian(region.Slice(0, 8)) + " does not match";
            }

            if (region.Slice(RegionHeaderSize + payloadLength + RegionHashSize).IndexOfAnyExcept((byte)0) >= 0)
            {
                return "bytes after the record are not zero (two records interleaved)";
            }

            return null;
        }

        private static string DescribeExceptions(StressServer server)
        {
            StringBuilder builder = new StringBuilder("Listener exceptions:");

            foreach (Exception exception in server.Exceptions)
            {
                builder.AppendLine().Append(exception.GetType().FullName).Append(": ").Append(exception.Message).AppendLine().Append(exception.StackTrace);
            }

            return builder.ToString();
        }

        private static void ExpectHash(string expectedHash, byte[] actual, string path)
        {
            string actualHash = Convert.ToHexString(SHA256.HashData(actual));

            if (!string.Equals(expectedHash, actualHash, StringComparison.Ordinal))
            {
                throw new InvalidDataException("The SHA-256 of " + path + " (" + actual.Length + " bytes) is " + actualHash + "; " + expectedHash + " was written.");
            }
        }

        private static async Task SampleHeapAsync(List<long> samples, TimeSpan duration, CancellationToken stop)
        {
            TimeSpan interval = TimeSpan.FromMilliseconds(Math.Max(500, duration.TotalMilliseconds / 6));

            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await Task.Delay(interval, stop).ConfigureAwait(false);

                    lock (samples)
                    {
                        samples.Add(CollectAndMeasureHeap());
                    }
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }
        }

        internal static long CollectAndMeasureHeap()
        {
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
            return GC.GetTotalMemory(true);
        }

        internal static int CurrentThreadCount()
        {
            using Process process = Process.GetCurrentProcess();
            process.Refresh();
            return process.Threads.Count;
        }

        internal static int ThreadLimit(int baselineThreads)
        {
            // The thread pool may keep some workers it injected under load; a per-connection or per-request thread
            // leak exceeds this by far after hundreds of connections.
            return baselineThreads + Math.Max(48, Environment.ProcessorCount * 4);
        }

        internal static async Task<int> WaitForThreadsAsync(int baselineThreads, CancellationToken token)
        {
            int threads = CurrentThreadCount();
            Stopwatch watch = Stopwatch.StartNew();

            while (threads > ThreadLimit(baselineThreads) && watch.Elapsed < TimeSpan.FromSeconds(30))
            {
                await Task.Delay(500, token).ConfigureAwait(false);
                threads = CurrentThreadCount();
            }

            return threads;
        }

        internal static void WriteRunLog(string summary)
        {
            string? path = Environment.GetEnvironmentVariable("OPENCIFS_STRESS_LOG");

            if (!string.IsNullOrEmpty(path))
            {
                File.AppendAllText(path, DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) + " " + summary + Environment.NewLine);
            }
        }

        private static string WorkerDirectory(int index)
        {
            return "w" + index.ToString(CultureInfo.InvariantCulture);
        }
    }
}
