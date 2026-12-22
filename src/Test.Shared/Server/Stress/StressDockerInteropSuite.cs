namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Security.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Real clients in Docker and library clients on one in-process server at the same time: xfstests fsx (every
    /// operation checked against a model of the file) and fsstress against a Linux mount.cifs mount, a mount-side
    /// writer that checks MD5 sums, and four smbclient processes that put, get, compare and delete, while the
    /// <see cref="ServerStressSuite" /> workers run in this process. The image is built from <c>eng/docker/stress</c>.
    /// </summary>
    /// <remarks>
    /// Tag <c>docker</c>; skips when Docker or privileged containers are unavailable or <c>OPENCIFS_SKIP_DOCKER=1</c>.
    /// Containers are named <c>ocifs-hard-stress-*</c> and labelled <see cref="RunLabel" />; the server listens on a
    /// port in 46200-46399. The run lasts <c>OPENCIFS_STRESS_DOCKER_SECONDS</c> seconds (default
    /// <see cref="DefaultSeconds" />).
    /// </remarks>
    internal static class StressDockerInteropSuite
    {
        internal const string SuiteId = "Interop-StressDocker";

        internal const string ImageName = "ocifs-hard-stress-peer:1";

        internal const string RunLabel = "ocifs-hard-stress=1";

        internal const int DefaultSeconds = 45;

        private const string DockerTag = "docker";

        private const string Marker = "OCIFS-HARD-STRESS-DONE";

        private const int FirstPort = 46200;

        private const int LastPort = 46399;

        private const int LibraryClients = 8;

        private static readonly TimeSpan _ImageBuildTimeout = TimeSpan.FromMinutes(20);

        private static readonly object _PortLock = new object();

        private static int _NextPort = FirstPort;

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "fsx, fsstress, mount.cifs, smbclient and library clients on one server at once, in Docker",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "FsxFsstressSmbclientAndLibraryClientsTogether",
                        displayName: "fsx and fsstress on a mount.cifs mount, checksummed mount and smbclient traffic, and library clients run together without a data error, a hang, a listener exception or state left behind",
                        executeAsync: FsxFsstressSmbclientAndLibraryClientsTogetherAsync,
                        tags: new[] { DockerTag },
                        skipReason: SecurityDocker.PrivilegedSkipReason)
                },
                beforeSuiteAsync: BeforeSuiteAsync,
                afterSuiteAsync: AfterSuiteAsync);
        }

        private static async ValueTask BeforeSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.PrivilegedSkipReason != null)
            {
                return;
            }

            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "stress");
            SecurityProcessResult build = await SecurityDocker.RunAsync(new[] { "build", "--label", RunLabel, "-t", ImageName, context }, _ImageBuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + ImageName + " failed:" + Environment.NewLine + build.Output);
            }
        }

        private static async ValueTask AfterSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.PrivilegedSkipReason != null)
            {
                return;
            }

            await RemoveLabelledContainersAsync(token).ConfigureAwait(false);
            await SecurityDocker.RunAsync(new[] { "rmi", ImageName }, TimeSpan.FromSeconds(60), token).ConfigureAwait(false);
        }

        private static async Task FsxFsstressSmbclientAndLibraryClientsTogetherAsync(CancellationToken token)
        {
            int seconds = ServerStressSuite.ReadSetting("OPENCIFS_STRESS_DOCKER_SECONDS", DefaultSeconds, 10, 86400);
            int seed = ServerStressSuite.ReadSetting("OPENCIFS_STRESS_SEED", 4242, 1, int.MaxValue);
            int baselineThreads = ServerStressSuite.CurrentThreadCount();
            StressLedger ledger = new StressLedger();
            ConcurrentDictionary<string, string> survivingFiles = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string containerName = "ocifs-hard-stress-mount-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            SecurityProcessResult result;

            await using (StressServer server = await StressServer.StartAsync(options => options.BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(30), token, "127.0.0.1", AllocatePort()).ConfigureAwait(false))
            {
                ServerStressSuite.PrepareShare(server, LibraryClients);
                Directory.CreateDirectory(Path.Combine(server.SharePath, "docker"));
                DateTime stopAt = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
                Task[] workers = new Task[LibraryClients];

                for (int index = 0; index < LibraryClients; index++)
                {
                    int workerIndex = index;
                    workers[index] = Task.Run(() => ServerStressSuite.RunWorkerAsync(server, workerIndex, stopAt, ledger, survivingFiles, token), token);
                }

                List<string> arguments = new List<string> { "run", "--rm", "--name", containerName, "--label", RunLabel, "--privileged" };

                if (SecurityDocker.UseHostNetwork)
                {
                    arguments.Add("--network");
                    arguments.Add("host");
                }

                arguments.AddRange(new[]
                {
                    "-e", "OCIFS_PASSWORD=" + TestEnvironmentDefaults.DefaultPassword,
                    ImageName, "bash", "-c", Script, "stress",
                    SecurityDocker.HostAddressForContainers,
                    server.Port.ToString(CultureInfo.InvariantCulture),
                    TestEnvironmentDefaults.DefaultUserName,
                    TestEnvironmentDefaults.DefaultUserDomain,
                    seconds.ToString(CultureInfo.InvariantCulture),
                    seed.ToString(CultureInfo.InvariantCulture)
                });

                try
                {
                    result = await SecurityDocker.RunAsync(arguments, TimeSpan.FromSeconds(seconds + 300), token).ConfigureAwait(false);
                }
                finally
                {
                    await SecurityDocker.RunAsync(new[] { "rm", "-f", containerName }, TimeSpan.FromSeconds(60), CancellationToken.None).ConfigureAwait(false);
                }

                try
                {
                    await Task.WhenAll(workers).WaitAsync(TimeSpan.FromSeconds(120), token).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    throw new InvalidOperationException("The library workers did not finish 120 s after the Docker clients; the server stalled (" + server.Describe() + "):" + Environment.NewLine + ledger.DescribeActivities());
                }

                TestAssertions.True(
                    result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal),
                    "The Docker clients failed with exit code " + result.ExitCode + ":" + Environment.NewLine + result.Output + Environment.NewLine + DescribeLeftovers(Path.Combine(server.SharePath, "docker")) + Environment.NewLine + server.Describe() + " open storage handles: " + server.FileSystem.DescribeOpenHandles());
                TestAssertions.True(ledger.FailureCount == 0, ledger.FailureCount + " library-client operation(s) failed (" + ledger.DescribeCounts() + "):" + Environment.NewLine + ledger.DescribeFailures());
                string forwarderNote = string.Empty;

                try
                {
                    await server.AssertReleasedAsync(TimeSpan.FromSeconds(20), "After the mount was unmounted and every client disconnected", token).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    // Docker Desktop's port forwarder can keep the host side of a connection open after its container
                    // was removed; to the server that is a live, idle connection. Only such connections, holding
                    // nothing, are let through, and the run log says so.
                    string peers = DescribePeers(server.Port);

                    if (!OnlyForwarderConnectionsRemain(server, peers))
                    {
                        throw new InvalidOperationException(exception.Message + Environment.NewLine + "Docker clients: " + ExtractCounts(result.Output) + Environment.NewLine + "Peers of the server's listening port: " + peers, exception);
                    }

                    forwarderNote = "; " + server.HostCount.ToString(CultureInfo.InvariantCulture) + " idle connection(s) still held open by Docker's port forwarder after the container was removed";
                }
                server.AssertNoListenerExceptions();
                int threads = await ServerStressSuite.WaitForThreadsAsync(baselineThreads, token).ConfigureAwait(false);
                string summary = "Docker " + seconds + " s, seed " + seed + ": " + ExtractCounts(result.Output) + "; library: " + ledger.TotalOperations + " operations (" + ledger.DescribeCounts() + "); threads " + baselineThreads + " -> " + threads + "; " + server.Describe() + forwarderNote;
                ServerStressSuite.WriteRunLog(summary);
                TestAssertions.True(threads <= ServerStressSuite.ThreadLimit(baselineThreads), "The process kept " + threads + " threads after the run: " + summary);
            }
        }

        /// <summary>
        /// True when the server holds nothing but connections, and lsof shows each of their peers owned by Docker's
        /// port forwarder (a process whose name starts with "com.docke") rather than by this process.
        /// </summary>
        private static bool OnlyForwarderConnectionsRemain(StressServer server, string peers)
        {
            if (server.OpenCount != 0 || server.DetachedDurableOpenCount != 0 || server.PendingNotifyCount != 0 || server.FileSystem.OpenHandles != 0 || server.Store.FileCount != 0)
            {
                return false;
            }

            IReadOnlyList<int> remotePorts = server.RemotePorts();

            if (remotePorts.Count == 0)
            {
                return false;
            }

            string[] lines = peers.Split('\n');

            for (int index = 0; index < remotePorts.Count; index++)
            {
                string owned = "127.0.0.1:" + remotePorts[index].ToString(CultureInfo.InvariantCulture) + "->";
                bool forwarder = false;

                for (int line = 0; line < lines.Length; line++)
                {
                    if (lines[line].StartsWith("com.docke", StringComparison.Ordinal) && lines[line].Contains(owned, StringComparison.Ordinal))
                    {
                        forwarder = true;
                    }
                }

                if (!forwarder)
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// The processes on this machine with a TCP connection to <paramref name="port" /> (from lsof), which tells a
        /// connection the test process holds from one Docker's port forwarder holds for a container.
        /// </summary>
        private static string DescribePeers(int port)
        {
            try
            {
                ProcessStartInfo startInfo = new ProcessStartInfo("lsof", "-nP -iTCP:" + port.ToString(CultureInfo.InvariantCulture))
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };

                using Process? process = Process.Start(startInfo);

                if (process == null)
                {
                    return "(lsof did not start)";
                }

                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit(10000);
                return Environment.NewLine + output;
            }
            catch (Exception exception) when (exception is System.ComponentModel.Win32Exception || exception is InvalidOperationException)
            {
                return "(lsof unavailable: " + exception.Message + ")";
            }
        }

        private static string DescribeLeftovers(string root)
        {
            List<string> lines = new List<string> { "Left in the share's docker directory:" };

            if (Directory.Exists(root))
            {
                foreach (string entry in Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories))
                {
                    FileAttributes attributes = File.GetAttributes(entry);
                    lines.Add("  " + Path.GetRelativePath(root, entry) + " (" + attributes + ")");

                    if (lines.Count > 60)
                    {
                        break;
                    }
                }
            }

            return string.Join(Environment.NewLine, lines);
        }

        private static string ExtractCounts(string output)
        {
            List<string> counts = new List<string>();

            foreach (string line in output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.StartsWith("RUNS ", StringComparison.Ordinal))
                {
                    counts.Add(line.Substring(5));
                }
            }

            return string.Join(", ", counts);
        }

        private static int AllocatePort()
        {
            lock (_PortLock)
            {
                for (int attempt = 0; attempt <= LastPort - FirstPort; attempt++)
                {
                    int port = _NextPort;
                    _NextPort = port == LastPort ? FirstPort : port + 1;

                    try
                    {
                        TcpListener listener = new TcpListener(IPAddress.Loopback, port);
                        listener.Start();
                        listener.Stop();
                        return port;
                    }
                    catch (SocketException)
                    {
                    }
                }
            }

            throw new InvalidOperationException("No free host port in 46200-46399.");
        }

        private static async Task RemoveLabelledContainersAsync(CancellationToken token)
        {
            SecurityProcessResult list = await SecurityDocker.RunAsync(new[] { "ps", "-aq", "--filter", "label=" + RunLabel }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);

            foreach (string id in list.Output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                await SecurityDocker.RunAsync(new[] { "rm", "-f", id.Trim() }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
            }
        }

        // fsx checks every read against its model of the file and exits non-zero on the first difference; fsstress
        // runs random namespace and data operations on four processes. Every loop runs until the deadline.
        private const string Script =
            "set -u\n" +
            "H=$1; P=$2; U=$3; W=$4; SECS=$5; SEED=$6\n" +
            "END=$(( $(date +%s) + SECS ))\n" +
            "mkdir -p /mnt/m\n" +
            "mount -t cifs \"//$H/public\" /mnt/m -o \"port=$P,username=$U,password=$OCIFS_PASSWORD,domain=$W,vers=3.1.1,noserverino,closetimeo=0\" || { echo MOUNT-FAILED; exit 20; }\n" +
            "D=/mnt/m/docker\n" +
            "fsxloop() { n=0; while [ $(date +%s) -lt $END ]; do s=$((SEED+n)); if ! fsx -q -N 1000 -S $s -l 1048576 $D/fsx-$n.bin > /tmp/fsx.log 2>&1; then echo \"FSX-FAILED seed=$s\"; tail -60 /tmp/fsx.log; return 1; fi; rm -f $D/fsx-$n.bin $D/fsx-$n.bin.fsxgood $D/fsx-$n.bin.fsxlog; n=$((n+1)); done; echo \"RUNS fsx=$n\"; }\n" +
            "fssloop() { n=0; while [ $(date +%s) -lt $END ]; do if ! fsstress -d $D/fss-$n -n 300 -p 4 -s $((SEED+n)) > /tmp/fss.log 2>&1; then echo FSSTRESS-FAILED; tail -60 /tmp/fss.log; return 1; fi; rm -rf $D/fss-$n 2>/tmp/rm.log || { echo FSSTRESS-CLEANUP-FAILED; cat /tmp/rm.log; echo KERNEL-OPEN-FILES; cat /proc/fs/cifs/open_files 2>&1 | head -40; ls -laR $D/fss-$n | head -60; return 1; }; n=$((n+1)); done; echo \"RUNS fsstress=$n\"; }\n" +
            "mountloop() { n=0; while [ $(date +%s) -lt $END ]; do dd if=/dev/urandom of=/tmp/mw.bin bs=4096 count=$((RANDOM % 64 + 1)) status=none; cp /tmp/mw.bin $D/mw-$n.bin || { echo MOUNT-COPY-FAILED; return 1; }; a=$(md5sum < /tmp/mw.bin); b=$(md5sum < $D/mw-$n.bin); [ \"$a\" = \"$b\" ] || { echo \"MOUNT-MISMATCH $n\"; return 1; }; mv $D/mw-$n.bin $D/mw-r$n.bin && rm $D/mw-r$n.bin || { echo MOUNT-RENAME-FAILED; return 1; }; n=$((n+1)); done; echo \"RUNS mount-md5=$n\"; }\n" +
            "scloop() { c=$1; n=0; while [ $(date +%s) -lt $END ]; do head -c $(( RANDOM * 8 + 1 )) /dev/urandom > /tmp/sc-$c.bin; rm -f /tmp/sc-$c.back; if ! smbclient \"//$H/public\" -p \"$P\" -U \"$U%$OCIFS_PASSWORD\" -W \"$W\" -m SMB3 -c \"put /tmp/sc-$c.bin docker/sc-$c-$n.bin; get docker/sc-$c-$n.bin /tmp/sc-$c.back; del docker/sc-$c-$n.bin\" > /tmp/sc-$c.log 2>&1; then echo \"SMBCLIENT-FAILED $c\"; cat /tmp/sc-$c.log; return 1; fi; cmp -s /tmp/sc-$c.bin /tmp/sc-$c.back || { echo \"SMBCLIENT-MISMATCH $c $n\"; cat /tmp/sc-$c.log; return 1; }; n=$((n+1)); done; echo \"RUNS smbclient$c=$n\"; }\n" +
            "fsxloop & P1=$!\n" +
            "fssloop & P2=$!\n" +
            "mountloop & P3=$!\n" +
            "scloop 1 & P4=$!; scloop 2 & P5=$!; scloop 3 & P6=$!; scloop 4 & P7=$!\n" +
            "FAIL=0\n" +
            "for p in $P1 $P2 $P3 $P4 $P5 $P6 $P7; do wait $p || FAIL=1; done\n" +
            "rm -rf $D/* 2>/dev/null\n" +
            "umount /mnt/m || { echo UMOUNT-FAILED; FAIL=1; }\n" +
            "[ $FAIL -eq 0 ] && echo " + Marker + "\n" +
            "exit $FAIL\n";
    }
}
