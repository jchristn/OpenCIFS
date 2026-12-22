namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Security.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Two OpenCIFS server instances that serve one local-disk share through one shared-state store, used by real
    /// Linux clients in Docker: two smbclient processes see a sharing violation ([MS-FSA] 2.1.5.1.2.2) and two
    /// mount.cifs mounts see a byte-range lock conflict ([MS-FSA] 2.1.5.8, 2.1.4.10) across the instances.
    /// </summary>
    internal static class ClusterDockerInteropSuite
    {
        internal const string SuiteId = "Interop-ClusterDocker";

        private const string DockerTag = "docker";

        private const string Marker = "OCIFS-CONC-DONE";

        private static readonly TimeSpan _PeerTimeout = TimeSpan.FromMinutes(3);

        private static readonly TimeSpan _ImageBuildTimeout = TimeSpan.FromMinutes(15);

        private static readonly TimeSpan _BreakTimeout = TimeSpan.FromSeconds(5);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Two server instances sharing one state store, used by smbclient and mount.cifs in Docker",
                cases: new List<TestCaseDescriptor>
                {
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "SmbclientSeesSharingViolationAcrossInstances",
                        displayName: "smbclient deleting a file through instance 2 gets STATUS_SHARING_VIOLATION while another smbclient holds it open through instance 1",
                        executeAsync: SmbclientSeesSharingViolationAcrossInstancesAsync,
                        tags: new[] { DockerTag },
                        skipReason: ClusterDocker.DockerSkipReason),
                    new TestCaseDescriptor(
                        suiteId: SuiteId,
                        caseId: "MountCifsSeesLockConflictAcrossInstances",
                        displayName: "A mount.cifs lock through instance 2 is refused, and its read of the range fails, while another mount holds the range through instance 1",
                        executeAsync: MountCifsSeesLockConflictAcrossInstancesAsync,
                        tags: new[] { DockerTag },
                        skipReason: ClusterDocker.PrivilegedSkipReason)
                },
                beforeSuiteAsync: BeforeSuiteAsync,
                afterSuiteAsync: AfterSuiteAsync);
        }

        private static async ValueTask BeforeSuiteAsync(CancellationToken token)
        {
            if (ClusterDocker.DockerSkipReason != null)
            {
                return;
            }

            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "security-interop");
            SecurityProcessResult build = await ClusterDocker.RunAsync(new[] { "build", "--label", ClusterDocker.RunLabel, "-t", ClusterDocker.ImageName, context }, _ImageBuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + ClusterDocker.ImageName + " failed:" + Environment.NewLine + build.Output);
            }
        }

        private static async ValueTask AfterSuiteAsync(CancellationToken token)
        {
            if (ClusterDocker.DockerSkipReason != null)
            {
                return;
            }

            await ClusterDocker.RemoveLabelledContainersAsync(token).ConfigureAwait(false);
            await ClusterDocker.RunAsync(new[] { "rmi", ClusterDocker.ImageName }, TimeSpan.FromSeconds(60), token).ConfigureAwait(false);
        }

        private static async Task SmbclientSeesSharingViolationAcrossInstancesAsync(CancellationToken token)
        {
            // smbclient's "open" opens with FILE_SHARE_READ | FILE_SHARE_WRITE and keeps the open until the process
            // ends; "del" opens with DELETE access, which that share mode does not allow. stdbuf makes the holder print
            // its "fnum" line while it still runs.
            const string Script =
                "set -u\n" +
                "H=$1; P1=$2; P2=$3; U=$4; W=$5\n" +
                "run() { port=$1; shift; smbclient \"//$H/public\" -p \"$port\" -U \"$U%$OCIFS_PASSWORD\" -W \"$W\" -m SMB3 \"$@\"; }\n" +
                "printf 'held by instance 1' > /tmp/h.txt\n" +
                "run \"$P1\" -c 'put /tmp/h.txt held.txt' || exit 10\n" +
                "( echo 'open held.txt'; while [ ! -f /tmp/release ]; do sleep 0.2; done ) | stdbuf -oL -eL smbclient \"//$H/public\" -p \"$P1\" -U \"$U%$OCIFS_PASSWORD\" -W \"$W\" -m SMB3 > /tmp/a.log 2>&1 &\n" +
                "A=$!\n" +
                "for i in $(seq 1 150); do grep -q 'fnum' /tmp/a.log && break; sleep 0.2; done\n" +
                "cat /tmp/a.log\n" +
                "grep -q 'fnum' /tmp/a.log || exit 11\n" +
                "run \"$P2\" -c 'del held.txt' > /tmp/b.log 2>&1\n" +
                "cat /tmp/b.log\n" +
                "grep -q NT_STATUS_SHARING_VIOLATION /tmp/b.log || exit 12\n" +
                "echo SHARING-VIOLATION-SEEN\n" +
                "touch /tmp/release\n" +
                "wait $A\n" +
                "run \"$P2\" -c 'del held.txt' || exit 13\n" +
                "echo " + Marker + "\n";

            await RunAgainstClusterAsync(
                "smbclient",
                privileged: false,
                Script,
                (sharePath, output) =>
                {
                    TestAssertions.True(output.Contains("SHARING-VIOLATION-SEEN", StringComparison.Ordinal), "Expected STATUS_SHARING_VIOLATION from instance 2:" + Environment.NewLine + output);
                    TestAssertions.False(File.Exists(Path.Combine(sharePath, "held.txt")), "The delete through instance 2 must succeed once instance 1's open is closed.");
                },
                token).ConfigureAwait(false);
        }

        private static async Task MountCifsSeesLockConflictAcrossInstancesAsync(CancellationToken token)
        {
            // Linux CIFS sends fcntl locks as SMB2 LOCK requests with FAIL_IMMEDIATELY for F_SETLK, and cache=none sends
            // every read to the server.
            const string HolderScript =
                "import fcntl, os, time\n" +
                "f = open('/mnt/a/locked.txt', 'r+b')\n" +
                "fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB, 4, 0)\n" +
                "open('/tmp/locked', 'w').close()\n" +
                "while not os.path.exists('/tmp/unlock'):\n" +
                "    time.sleep(0.1)\n" +
                "fcntl.lockf(f, fcntl.LOCK_UN, 4, 0)\n" +
                "f.close()\n";
            const string ContenderScript =
                "import fcntl, os, sys\n" +
                "f = open('/mnt/b/locked.txt', 'r+b')\n" +
                "try:\n" +
                "    fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB, 4, 0)\n" +
                "    print('LOCK-GRANTED')\n" +
                "    sys.exit(1)\n" +
                "except OSError as e:\n" +
                "    print('LOCK-REFUSED', e.errno)\n" +
                "try:\n" +
                "    os.pread(f.fileno(), 4, 0)\n" +
                "    print('READ-ALLOWED')\n" +
                "    sys.exit(2)\n" +
                "except OSError as e:\n" +
                "    print('READ-REFUSED', e.errno)\n" +
                "f.close()\n";
            const string AfterScript =
                "import fcntl\n" +
                "f = open('/mnt/b/locked.txt', 'r+b')\n" +
                "fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB, 4, 0)\n" +
                "print('LOCK-AFTER-UNLOCK-GRANTED')\n" +
                "fcntl.lockf(f, fcntl.LOCK_UN, 4, 0)\n" +
                "f.close()\n";
            string script =
                "set -u\n" +
                "H=$1; P1=$2; P2=$3; U=$4; W=$5\n" +
                "mkdir -p /mnt/a /mnt/b\n" +
                "opts=\"username=$U,password=$OCIFS_PASSWORD,domain=$W,vers=3.1.1,cache=none,noserverino\"\n" +
                "mount -t cifs \"//$H/public\" /mnt/a -o \"port=$P1,$opts\" || exit 20\n" +
                "mount -t cifs \"//$H/public\" /mnt/b -o \"port=$P2,$opts\" || exit 21\n" +
                "printf 'locked-data' > /mnt/a/locked.txt || exit 22\n" +
                "cat > /tmp/holder.py <<'PYEOF'\n" + HolderScript + "PYEOF\n" +
                "cat > /tmp/contender.py <<'PYEOF'\n" + ContenderScript + "PYEOF\n" +
                "cat > /tmp/after.py <<'PYEOF'\n" + AfterScript + "PYEOF\n" +
                "python3 -I /tmp/holder.py &\n" +
                "A=$!\n" +
                "for i in $(seq 1 150); do [ -f /tmp/locked ] && break; sleep 0.2; done\n" +
                "[ -f /tmp/locked ] || exit 23\n" +
                "python3 -I /tmp/contender.py || exit 24\n" +
                "touch /tmp/unlock\n" +
                "wait $A || exit 25\n" +
                "python3 -I /tmp/after.py || exit 26\n" +
                "umount /mnt/a; umount /mnt/b\n" +
                "echo " + Marker + "\n";

            await RunAgainstClusterAsync(
                "mount",
                privileged: true,
                script,
                (sharePath, output) =>
                {
                    TestAssertions.True(output.Contains("LOCK-REFUSED", StringComparison.Ordinal), "Expected the lock through instance 2 to be refused:" + Environment.NewLine + output);
                    TestAssertions.True(output.Contains("READ-REFUSED", StringComparison.Ordinal), "Expected the read of the locked range through instance 2 to fail:" + Environment.NewLine + output);
                    TestAssertions.True(output.Contains("LOCK-AFTER-UNLOCK-GRANTED", StringComparison.Ordinal), "Expected the lock through instance 2 to be granted after instance 1 unlocked:" + Environment.NewLine + output);
                },
                token).ConfigureAwait(false);
        }

        private static async Task RunAgainstClusterAsync(
            string nameSuffix,
            bool privileged,
            string script,
            Action<string, string> verify,
            CancellationToken token)
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();

            try
            {
                IReadOnlyList<int> ports = ClusterDocker.AllocatePorts(2);
                await using LoopbackServerCluster cluster = await LoopbackServerCluster.StartAsync(
                    ServerTestBackend.CreateFileSystem(sharePath),
                    2,
                    _BreakTimeout,
                    "127.0.0.1",
                    ports,
                    token).ConfigureAwait(false);

                List<string> arguments = ClusterDocker.RunArguments(nameSuffix, privileged);
                arguments.AddRange(new[]
                {
                    "-e", "OCIFS_PASSWORD=" + TestEnvironmentDefaults.DefaultPassword,
                    ClusterDocker.ImageName, "bash", "-c", script, nameSuffix,
                    ClusterDocker.HostAddressForContainers,
                    ports[0].ToString(CultureInfo.InvariantCulture),
                    ports[1].ToString(CultureInfo.InvariantCulture),
                    TestEnvironmentDefaults.DefaultUserName,
                    TestEnvironmentDefaults.DefaultUserDomain
                });
                SecurityProcessResult result = await ClusterDocker.RunAsync(arguments, _PeerTimeout, token).ConfigureAwait(false);
                TestAssertions.True(
                    result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal),
                    "The Docker client script failed with exit code " + result.ExitCode + ":" + Environment.NewLine + result.Output);
                verify(sharePath, result.Output);
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }
    }
}
