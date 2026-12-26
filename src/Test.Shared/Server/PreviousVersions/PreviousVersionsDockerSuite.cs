namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Previous versions with real clients in Docker: Samba's smbclient (<c>allinfo</c>, which lists the snapshots, and
    /// <c>@GMT-</c> paths, which it opens with SMB2_CREATE_TIMEWARP_TOKEN) at every dialect, and Linux
    /// <c>mount.cifs -o snapshot=</c>. Every container is named <c>ocifs-l14-*</c> and labelled <c>ocifs-l14=1</c>, and
    /// every host port comes from 47500 to 47999.
    /// </summary>
    internal static class PreviousVersionsDockerSuite
    {
        internal const string SuiteId = "Server-PreviousVersions-Docker";

        private const string ImageName = "ocifs-l14-peer:1";
        private const string NamePrefix = "ocifs-l14-";
        private const string RunLabel = "ocifs-l14=1";
        private const string DockerTag = "docker";
        private const string ShareName = "share";
        private const string Marker = "OCIFS_L14_OK";
        private const string OldToken = "@GMT-2025.01.02-03.04.05";
        private const string RecentToken = "@GMT-2025.06.07-08.09.10";
        private const int FirstPort = 47500;
        private const int LastPort = 47999;

        private static readonly TimeSpan ImageBuildTimeout = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan PeerTimeout = TimeSpan.FromMinutes(3);
        private static int _NextPort = FirstPort - 1;

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            string[] protocols = new string[] { "SMB2_02", "SMB2_10", "SMB3_00", "SMB3_02", "SMB3_11" };

            for (int index = 0; index < protocols.Length; index++)
            {
                string protocol = protocols[index];
                cases.Add(Case(
                    "Smbclient-" + protocol.Replace('_', '-'),
                    "smbclient -m " + protocol + ": allinfo lists the snapshots and each version, ls and get on @GMT- paths read a snapshot, and put and del there fail with NT_STATUS_MEDIA_WRITE_PROTECTED and NT_STATUS_CANNOT_DELETE",
                    SecurityDocker.DockerSkipReason,
                    token => SmbclientAsync(protocol, token)));
            }

            string[] versions = new string[] { "2.1", "3.0", "3.1.1" };

            for (int index = 0; index < versions.Length; index++)
            {
                string version = versions[index];
                cases.Add(Case(
                    "MountCifs-" + version.Replace('.', '-'),
                    "mount.cifs vers=" + version + ",snapshot= reads files and directories as they were beside a live mount (the kernel makes it read-only), and smbinfo list-snapshots lists the snapshots",
                    SecurityDocker.PrivilegedSkipReason,
                    token => MountCifsAsync(version, token)));
            }

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Previous versions with smbclient and mount.cifs in Docker",
                cases: cases,
                beforeSuiteAsync: BeforeSuiteAsync,
                afterSuiteAsync: AfterSuiteAsync);
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, string? skipReason, Func<CancellationToken, Task> body)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: body, tags: new[] { DockerTag }, skipReason: skipReason);
        }

        private static async ValueTask BeforeSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.DockerSkipReason != null)
            {
                return;
            }

            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "security-interop");
            SecurityProcessResult build = await SecurityDocker.RunAsync(new[] { "build", "--label", RunLabel, "-t", ImageName, context }, ImageBuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + ImageName + " failed:" + Environment.NewLine + build.Output);
            }
        }

        private static async ValueTask AfterSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.DockerSkipReason != null)
            {
                return;
            }

            SecurityProcessResult list = await SecurityDocker.RunAsync(new[] { "ps", "-aq", "--filter", "label=" + RunLabel }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);

            foreach (string id in list.Output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                await SecurityDocker.RunAsync(new[] { "rm", "-f", id.Trim() }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
            }
        }

        private static async Task SmbclientAsync(string protocol, CancellationToken token)
        {
            const string Script =
                "set -u\n" +
                "printf 'payload' > /tmp/p.txt\n" +
                "run() { echo \"BEGIN $1\"; smbclient \"//$HOST/share\" -p \"$PORT\" -U \"$USERPASS\" -W \"$DOMAIN\" --option=\"client min protocol=$PROTOCOL\" --option=\"client max protocol=$PROTOCOL\" -c \"$2\" 2>&1; echo \"END $1\"; }\n" +
                "run allinfo 'allinfo docs\\report.txt'\n" +
                "run allinforoot 'allinfo \\'\n" +
                "run ls 'ls " + OldToken + "\\docs\\*'\n" +
                "run getold 'get " + OldToken + "\\docs\\report.txt /tmp/old.txt'\n" +
                "run getrecent 'get docs\\" + RecentToken + "\\report.txt /tmp/recent.txt'\n" +
                "run getlive 'get docs\\report.txt /tmp/live.txt'\n" +
                "run missing 'get @GMT-2001.01.01-00.00.00\\docs\\report.txt /tmp/missing.txt'\n" +
                "run put 'put /tmp/p.txt " + OldToken + "\\docs\\put.txt'\n" +
                "run del 'del " + OldToken + "\\docs\\report.txt'\n" +
                "for f in old recent live; do echo \"CONTENT $f=$(cat /tmp/$f.txt)\"; done\n" +
                "echo " + Marker + "\n";
            string output = await RunAsync(Script, protocol, false, token).ConfigureAwait(false);
            string allinfo = Section(output, "allinfo");
            RequireText(allinfo, RecentToken, "allinfo lists the recent snapshot", output);
            RequireText(allinfo, OldToken, "allinfo lists the old snapshot", output);
            RequireText(allinfo, "size: " + SnapshotInMemoryFileSystem.OldReport.Length, "allinfo shows the size of the old version", output);
            RequireText(allinfo, "size: " + SnapshotInMemoryFileSystem.RecentReport.Length, "allinfo shows the size of the recent version", output);
            RequireText(Section(output, "allinforoot"), OldToken, "allinfo of the share root lists the snapshots", output);
            string listing = Section(output, "ls");
            RequireText(listing, "deleted.txt", "ls in the snapshot shows a file deleted since", output);
            TestAssertions.False(listing.Contains("new.txt", StringComparison.Ordinal), "ls in the snapshot does not show a file created since:" + Environment.NewLine + output);
            RequireText(output, "CONTENT old=" + SnapshotInMemoryFileSystem.OldReport, "get reads the old version", output);
            RequireText(output, "CONTENT recent=" + SnapshotInMemoryFileSystem.RecentReport, "get reads the recent version, with the token inside the path", output);
            RequireText(output, "CONTENT live=" + SnapshotInMemoryFileSystem.LiveReport, "get reads the live file", output);
            RequireText(Section(output, "missing"), "NT_STATUS_OBJECT_NAME_NOT_FOUND", "A snapshot that does not exist", output);
            RequireText(Section(output, "put"), "NT_STATUS_MEDIA_WRITE_PROTECTED", "put into a snapshot", output);
            RequireText(Section(output, "del"), "NT_STATUS_CANNOT_DELETE", "del in a snapshot", output);
        }

        private static async Task MountCifsAsync(string version, CancellationToken token)
        {
            const string Script =
                "set -eu\n" +
                "mkdir -p /mnt/live /mnt/old /mnt/recent\n" +
                "OPTIONS=\"port=$PORT,vers=$PROTOCOL,username=${USERPASS%%%*},password=${USERPASS#*%},domain=$DOMAIN\"\n" +
                "mount -t cifs \"//$HOST/share\" /mnt/live -o \"$OPTIONS\"\n" +
                "mount -t cifs \"//$HOST/share\" /mnt/old -o \"$OPTIONS,snapshot=" + OldToken + "\"\n" +
                "mount -t cifs \"//$HOST/share\" /mnt/recent -o \"$OPTIONS,snapshot=" + RecentToken + "\"\n" +
                "grep ' /mnt/' /proc/mounts\n" +
                "for m in live old recent; do echo \"CONTENT $m=$(cat /mnt/$m/docs/report.txt)\"; echo \"LIST $m=$(ls /mnt/$m/docs | tr '\\n' ' ')\"; done\n" +
                "if sh -c 'echo x > /mnt/old/docs/made.txt'; then echo CHANGED create; fi\n" +
                "if sh -c 'echo x >> /mnt/old/docs/report.txt'; then echo CHANGED append; fi\n" +
                "if rm -f /mnt/old/docs/report.txt; then echo CHANGED remove; fi\n" +
                "if mv /mnt/old/docs/report.txt /mnt/old/docs/moved.txt; then echo CHANGED rename; fi\n" +
                "echo 'written live' > /mnt/live/docs/report.txt\n" +
                "echo 3 > /proc/sys/vm/drop_caches || true\n" +
                "echo \"AFTER old=$(cat /mnt/old/docs/report.txt)\"\n" +
                "echo \"AFTER live=$(cat /mnt/live/docs/report.txt)\"\n" +
                "smbinfo list-snapshots /mnt/live/docs/report.txt\n" +
                "umount /mnt/live /mnt/old /mnt/recent\n" +
                "echo " + Marker + "\n";
            string output = await RunAsync(Script, version, true, token).ConfigureAwait(false);
            RequireText(output, "CONTENT live=" + SnapshotInMemoryFileSystem.LiveReport, "The live mount", output);
            RequireText(output, "CONTENT old=" + SnapshotInMemoryFileSystem.OldReport, "The mount of the old snapshot", output);
            RequireText(output, "CONTENT recent=" + SnapshotInMemoryFileSystem.RecentReport, "The mount of the recent snapshot", output);
            RequireText(output, "LIST old=deleted.txt report.txt", "The old snapshot's directory", output);
            RequireText(output, "LIST live=new.txt report.txt", "The live directory", output);
            RequireText(output, "Number of snapshots: 2 Number of snapshots returned: 2", "smbinfo list-snapshots", output);
            RequireText(output, "1) GMT:" + RecentToken, "smbinfo lists the recent snapshot first", output);
            RequireText(output, "2) GMT:" + OldToken, "smbinfo lists the old snapshot last", output);
            RequireText(output, "AFTER old=" + SnapshotInMemoryFileSystem.OldReport, "The version after a write to the live file", output);
            RequireText(output, "AFTER live=written live", "The live file after the write", output);
            TestAssertions.False(output.Contains("CHANGED", StringComparison.Ordinal), "The snapshot was changed:" + Environment.NewLine + output);
        }

        /// <summary>
        /// Serve <see cref="SnapshotInMemoryFileSystem" /> and run a script against it in a container, which must print
        /// the marker.
        /// </summary>
        private static async Task<string> RunAsync(string script, string protocol, bool privileged, CancellationToken token)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            int port = AllocatePort();
            StringBuilder diagnostics = new StringBuilder();
            object diagnosticsLock = new object();
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port,
                RequireSigning = false,
                RequireEncryptionForSmb3 = false,
                DiagnosticLogger = message =>
                {
                    lock (diagnosticsLock)
                    {
                        diagnostics.AppendLine(message);
                    }
                }
            });
            builder.AddShare(ShareName, fileSystem);
            builder.AddSrvsvcShareEnumerationEndpoint();
            builder.AddAccount(new OpenCifsServerAccount(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain));
            using CancellationTokenSource stop = new CancellationTokenSource();
            Task server = builder.BuildDirectTcpServer().RunAsync(stop.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                List<string> arguments = new List<string> { "run", "--rm", "--name", NamePrefix + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel };

                if (privileged)
                {
                    arguments.Add("--privileged");
                }

                if (SecurityDocker.UseHostNetwork)
                {
                    arguments.Add("--network");
                    arguments.Add("host");
                }

                string[] variables = new string[]
                {
                    "HOST=" + SecurityDocker.HostAddressForContainers,
                    "PORT=" + port.ToString(CultureInfo.InvariantCulture),
                    "PROTOCOL=" + protocol,
                    "USERPASS=" + SecurityTestSupport.UserName + "%" + SecurityTestSupport.Password,
                    "DOMAIN=" + SecurityTestSupport.UserDomain
                };

                for (int index = 0; index < variables.Length; index++)
                {
                    arguments.Add("-e");
                    arguments.Add(variables[index]);
                }

                arguments.AddRange(new[] { ImageName, "bash", "-c", script });
                SecurityProcessResult result = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);

                lock (diagnosticsLock)
                {
                    TestAssertions.True(result.Output.Contains(Marker, StringComparison.Ordinal), "The script did not finish:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + diagnostics);
                }

                TestAssertions.True(fileSystem.VersionChanges.IsEmpty, "The server asked the store to change a version: " + string.Join(", ", fileSystem.VersionChanges));
                return result.Output;
            }
            finally
            {
                stop.Cancel();

                try
                {
                    await server.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }
        }

        private static string Section(string output, string name)
        {
            int start = output.IndexOf("BEGIN " + name, StringComparison.Ordinal);
            int end = output.IndexOf("END " + name, StringComparison.Ordinal);
            TestAssertions.True(start >= 0 && end > start, "smbclient ran " + name + ":" + Environment.NewLine + output);
            return output.Substring(start, end - start);
        }

        private static void RequireText(string text, string expected, string because, string output)
        {
            TestAssertions.True(text.Contains(expected, StringComparison.Ordinal), because + ": '" + expected + "' is missing:" + Environment.NewLine + output);
        }

        private static int AllocatePort()
        {
            for (int attempt = 0; attempt <= LastPort - FirstPort; attempt++)
            {
                int port = FirstPort + ((Interlocked.Increment(ref _NextPort) - FirstPort) % (LastPort - FirstPort + 1));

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

            throw new InvalidOperationException("No free host port in 47500-47999.");
        }
    }
}
