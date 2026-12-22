namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Concurrent request processing over direct TCP: a slow storage call on one session does not hold up other
    /// sessions, and many sessions doing mixed work at once stay consistent and never deadlock. The in-memory copy of
    /// the suite (<see cref="ServerInMemoryBackendSuites" />) runs the same cases against the in-memory file system.
    /// </summary>
    internal static class ServerConcurrencySuite
    {
        internal const string SuiteId = "Server-Concurrency";

        private static readonly TimeSpan _SlowReadDelay = TimeSpan.FromMilliseconds(100);

        private static readonly TimeSpan _DeadlockLimit = TimeSpan.FromSeconds(120);

        private const int _ParallelSlowSessions = 8;

        private const int _StressSessions = 32;

        private const int _StressIterations = 6;

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server concurrent request processing",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "SlowStorageCallOnOneSessionDoesNotDelayAnotherSession",
                        displayName: "A read whose storage call takes 100 ms on one session does not delay another session's request, and slow reads of eight sessions overlap",
                        executeAsync: SlowStorageCallOnOneSessionDoesNotDelayAnotherSessionAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "ThirtyTwoSessionsDoingMixedWorkStayConsistent",
                        displayName: "32 concurrent sessions doing create, write, read, rename, lock, close and query-directory finish without deadlock and leave a consistent share",
                        executeAsync: ThirtyTwoSessionsDoingMixedWorkStayConsistentAsync),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "BlockingLockWaitsForUnlockAndCancelEndsTheWait",
                        displayName: "A lock without FAIL_IMMEDIATELY waits for the conflicting lock to go away, and SMB2 CANCEL ends such a wait without granting the lock",
                        executeAsync: BlockingLockWaitsForUnlockAndCancelEndsTheWaitAsync)
                });
        }

        private static async Task SlowStorageCallOnOneSessionDoesNotDelayAnotherSessionAsync(CancellationToken token)
        {
            string sharePath = CreateShareDirectory();
            byte[] content = Encoding.ASCII.GetBytes("concurrency");

            for (int index = 0; index < _ParallelSlowSessions; index++)
            {
                File.WriteAllBytes(Path.Combine(sharePath, "slow-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".bin"), content);
            }

            File.WriteAllBytes(Path.Combine(sharePath, "fast.bin"), content);
            DelayingFileSystem fileSystem = new DelayingFileSystem(ServerTestBackend.CreateFileSystem(sharePath), _SlowReadDelay);
            List<ConnectedShare> sessions = new List<ConnectedShare>();

            try
            {
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 1, TimeSpan.FromSeconds(5), "127.0.0.1", null, token).ConfigureAwait(false);

                for (int index = 0; index < _ParallelSlowSessions + 1; index++)
                {
                    sessions.Add(await cluster.ConnectAsync(0, token).ConfigureAwait(false));
                }

                ConnectedShare fastSession = sessions[_ParallelSlowSessions];

                // One session's slow read is in its storage call; another session's read must finish meanwhile.
                Task<byte[]> slowRead = sessions[0].Share.Files.ReadAsync("slow-0.bin", 0, content.Length, token);
                await fileSystem.FirstSlowReadStarted.WaitAsync(TimeSpan.FromSeconds(10), token).ConfigureAwait(false);
                Stopwatch fastWatch = Stopwatch.StartNew();
                byte[] fastBytes = await fastSession.Share.Files.ReadAsync("fast.bin", 0, content.Length, token).ConfigureAwait(false);
                fastWatch.Stop();
                bool slowStillRunning = fileSystem.SlowReadsInProgress == 1 && !slowRead.IsCompleted;
                TestAssertions.SequenceEqual(content, fastBytes, "The other session reads the file.");
                byte[] slowBytes = await slowRead.ConfigureAwait(false);
                TestAssertions.SequenceEqual(content, slowBytes, "The slow session reads the file.");
                TestAssertions.True(
                    slowStillRunning,
                    "The other session's read finished while the slow storage call was still running (it took " + fastWatch.Elapsed.TotalMilliseconds.ToString("F1", System.Globalization.CultureInfo.InvariantCulture) + " ms).");

                // Eight sessions' slow reads at once overlap in storage instead of running one after another.
                Stopwatch parallelWatch = Stopwatch.StartNew();
                Task<byte[]>[] reads = new Task<byte[]>[_ParallelSlowSessions];

                for (int index = 0; index < _ParallelSlowSessions; index++)
                {
                    reads[index] = sessions[index].Share.Files.ReadAsync("slow-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".bin", 0, content.Length, token);
                }

                await Task.WhenAll(reads).WaitAsync(_DeadlockLimit, token).ConfigureAwait(false);
                parallelWatch.Stop();
                double serializedMilliseconds = _ParallelSlowSessions * _SlowReadDelay.TotalMilliseconds;
                TestAssertions.True(fileSystem.MaximumConcurrentSlowReads >= 2, "Slow reads of different sessions overlapped (at most " + fileSystem.MaximumConcurrentSlowReads + " ran at once).");
                TestAssertions.True(
                    parallelWatch.Elapsed.TotalMilliseconds < serializedMilliseconds * 0.75,
                    "Eight 100 ms reads on eight sessions took " + parallelWatch.Elapsed.TotalMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) + " ms; one after another they take at least " + serializedMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) + " ms.");
            }
            finally
            {
                await DisposeAllAsync(sessions).ConfigureAwait(false);
                DeleteShareDirectory(sharePath);
            }
        }

        private static async Task ThirtyTwoSessionsDoingMixedWorkStayConsistentAsync(CancellationToken token)
        {
            string sharePath = CreateShareDirectory();
            File.WriteAllBytes(Path.Combine(sharePath, "shared-lock.bin"), new byte[64]);

            for (int index = 0; index < _StressSessions; index++)
            {
                Directory.CreateDirectory(Path.Combine(sharePath, SessionDirectory(index)));
            }

            IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
            List<ConnectedShare> sessions = new List<ConnectedShare>();

            try
            {
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 1, TimeSpan.FromSeconds(5), "127.0.0.1", null, token).ConfigureAwait(false);

                for (int index = 0; index < _StressSessions; index++)
                {
                    sessions.Add(await cluster.ConnectAsync(0, token).ConfigureAwait(false));
                }

                Task[] workers = new Task[_StressSessions];

                for (int index = 0; index < _StressSessions; index++)
                {
                    int sessionIndex = index;
                    workers[index] = Task.Run(() => RunStressWorkerAsync(sessions[sessionIndex].Share, sessionIndex, token), token);
                }

                Task all = Task.WhenAll(workers);

                try
                {
                    await all.WaitAsync(_DeadlockLimit, token).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    throw new InvalidOperationException("The 32 sessions did not finish within " + _DeadlockLimit.TotalSeconds + " s; the server deadlocked or stalled.");
                }

                // Every session sees exactly the files it left, through a fresh session.
                await using ConnectedShare checker = await cluster.ConnectAsync(0, token).ConfigureAwait(false);

                for (int index = 0; index < _StressSessions; index++)
                {
                    OpenCifsClientDirectoryEntry[] entries = await checker.Share.Directories.EnumerateAsync(SessionDirectory(index), cancellationToken: token).ConfigureAwait(false);
                    SortedSet<string> names = new SortedSet<string>(StringComparer.Ordinal);

                    foreach (OpenCifsClientDirectoryEntry entry in entries)
                    {
                        if (entry.FileName != "." && entry.FileName != "..")
                        {
                            names.Add(entry.FileName);
                        }
                    }

                    SortedSet<string> expected = ExpectedStressFiles(index);
                    TestAssertions.Equal(string.Join(",", expected), string.Join(",", names), "Session " + index + " left exactly its renamed, undeleted files.");

                    foreach (string name in expected)
                    {
                        byte[] bytes = await checker.Share.Files.ReadAllBytesAsync(SessionDirectory(index) + "\\" + name, token).ConfigureAwait(false);
                        TestAssertions.SequenceEqual(StressContent(index, ParseIteration(name)), bytes, "File " + name + " of session " + index + " holds what the session wrote.");
                    }
                }
            }
            finally
            {
                await DisposeAllAsync(sessions).ConfigureAwait(false);
                DeleteShareDirectory(sharePath);
            }
        }

        private static async Task RunStressWorkerAsync(OpenCifsShareSession share, int sessionIndex, CancellationToken token)
        {
            string directory = SessionDirectory(sessionIndex);

            for (int iteration = 0; iteration < _StressIterations; iteration++)
            {
                string iterationText = iteration.ToString(System.Globalization.CultureInfo.InvariantCulture);
                string workPath = directory + "\\work-" + iterationText + ".bin";
                string finalPath = directory + "\\done-" + iterationText + ".bin";
                byte[] content = StressContent(sessionIndex, iteration);

                await share.Files.WriteAllBytesAsync(workPath, content, token).ConfigureAwait(false);
                byte[] readBack = await share.Files.ReadAllBytesAsync(workPath, token).ConfigureAwait(false);
                TestAssertions.SequenceEqual(content, readBack, "Session " + sessionIndex + " reads back what it wrote.");

                // Every session contends for the same byte range of one file, waiting for it rather than failing.
                await using (OpenCifsShareFileLock contended = await share.Locks.AcquireExclusiveAsync("shared-lock.bin", 0, 1, failImmediately: false, token).ConfigureAwait(false))
                {
                    await Task.Yield();
                }

                // A range of its own on the same file never conflicts with the other sessions.
                await using (OpenCifsShareFileLock own = await share.Locks.AcquireExclusiveAsync("shared-lock.bin", (ulong)(sessionIndex + 1), 1, failImmediately: true, token).ConfigureAwait(false))
                {
                    await share.Files.RenameAsync(workPath, finalPath, cancellationToken: token).ConfigureAwait(false);
                }

                OpenCifsClientDirectoryEntry[] entries = await share.Directories.EnumerateAsync(directory, cancellationToken: token).ConfigureAwait(false);
                bool found = false;

                foreach (OpenCifsClientDirectoryEntry entry in entries)
                {
                    found |= string.Equals(entry.FileName, "done-" + iterationText + ".bin", StringComparison.Ordinal);
                }

                TestAssertions.True(found, "Session " + sessionIndex + " sees its renamed file in the directory listing.");

                if (iteration % 2 == 1)
                {
                    await share.Files.DeleteAsync(finalPath, token).ConfigureAwait(false);
                }
            }
        }

        private static async Task BlockingLockWaitsForUnlockAndCancelEndsTheWaitAsync(CancellationToken token)
        {
            string sharePath = CreateShareDirectory();
            File.WriteAllBytes(Path.Combine(sharePath, "locked.bin"), new byte[16]);
            IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
            List<ConnectedShare> sessions = new List<ConnectedShare>();

            try
            {
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(fileSystem, 1, TimeSpan.FromSeconds(5), "127.0.0.1", null, token).ConfigureAwait(false);

                for (int index = 0; index < 3; index++)
                {
                    sessions.Add(await cluster.ConnectAsync(0, token).ConfigureAwait(false));
                }

                OpenCifsShareSession holder = sessions[0].Share;
                OpenCifsShareSession waiter = sessions[1].Share;
                OpenCifsShareSession observer = sessions[2].Share;

                // A waiting lock completes once the holder unlocks.
                OpenCifsShareFileLock held = await holder.Locks.AcquireExclusiveAsync("locked.bin", 0, 8, failImmediately: true, token).ConfigureAwait(false);
                Task<OpenCifsShareFileLock> waiting = waiter.Locks.AcquireExclusiveAsync("locked.bin", 0, 8, failImmediately: false, token);
                await Task.Delay(300, token).ConfigureAwait(false);
                TestAssertions.False(waiting.IsCompleted, "The lock without FAIL_IMMEDIATELY waits while the conflicting lock is held.");
                await held.ReleaseAsync(token).ConfigureAwait(false);
                OpenCifsShareFileLock granted = await waiting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                OpenCifsClientResult<OpenCifsShareFileLock> conflicting = await observer.Locks.TryAcquireExclusiveAsync("locked.bin", 0, 8, failImmediately: true, token).ConfigureAwait(false);
                TestAssertions.False(conflicting.IsSuccess, "The waiting session now holds the range.");
                TestAssertions.True(
                    conflicting.Exception is OpenCifsStatusException statusException && statusException.Status == NtStatus.LockNotGranted,
                    "A FAIL_IMMEDIATELY lock on a held range fails with STATUS_LOCK_NOT_GRANTED.");

                // SMB2 CANCEL ends a waiting lock without granting it.
                using (CancellationTokenSource cancelWait = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    Task<OpenCifsShareFileLock> canceled = holder.Locks.AcquireExclusiveAsync("locked.bin", 0, 8, failImmediately: false, cancelWait.Token);
                    await Task.Delay(300, token).ConfigureAwait(false);
                    TestAssertions.False(canceled.IsCompleted, "The second waiting lock waits.");
                    cancelWait.Cancel();

                    try
                    {
                        await canceled.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                        throw new InvalidOperationException("Canceling the wait does not grant the lock.");
                    }
                    catch (OperationCanceledException) when (!token.IsCancellationRequested)
                    {
                    }
                }

                await granted.ReleaseAsync(token).ConfigureAwait(false);
                await using OpenCifsShareFileLock afterCancel = await observer.Locks.AcquireExclusiveAsync("locked.bin", 0, 8, failImmediately: true, token).ConfigureAwait(false);
                TestAssertions.Equal(8UL, afterCancel.Length, "After the canceled wait, the range is free: the canceled lock was never granted.");
            }
            finally
            {
                await DisposeAllAsync(sessions).ConfigureAwait(false);
                DeleteShareDirectory(sharePath);
            }
        }

        private static string SessionDirectory(int sessionIndex)
        {
            return "s" + sessionIndex.ToString("D2", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static SortedSet<string> ExpectedStressFiles(int sessionIndex)
        {
            SortedSet<string> names = new SortedSet<string>(StringComparer.Ordinal);

            for (int iteration = 0; iteration < _StressIterations; iteration++)
            {
                if (iteration % 2 == 0)
                {
                    names.Add("done-" + iteration.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".bin");
                }
            }

            return names;
        }

        private static int ParseIteration(string name)
        {
            string digits = name.Substring("done-".Length, name.Length - "done-".Length - ".bin".Length);
            return int.Parse(digits, System.Globalization.CultureInfo.InvariantCulture);
        }

        private static byte[] StressContent(int sessionIndex, int iteration)
        {
            return Encoding.ASCII.GetBytes("session " + sessionIndex + " iteration " + iteration + " " + new string((char)('a' + (sessionIndex % 26)), 64 + iteration));
        }

        internal static string CreateShareDirectory()
        {
            string sharePath = Path.Combine(Path.GetTempPath(), "OpenCifsConcurrency_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(sharePath);
            return sharePath;
        }

        internal static void DeleteShareDirectory(string sharePath)
        {
            try
            {
                if (Directory.Exists(sharePath))
                {
                    Directory.Delete(sharePath, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        internal static async Task DisposeAllAsync(List<ConnectedShare> sessions)
        {
            for (int index = 0; index < sessions.Count; index++)
            {
                try
                {
                    await sessions[index].DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                }
            }

            sessions.Clear();
        }
    }
}
