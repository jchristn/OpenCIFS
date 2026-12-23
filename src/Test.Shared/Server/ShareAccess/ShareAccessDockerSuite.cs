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
    /// Share authorization against Samba's smbclient in Docker: on a read-only share get succeeds and put, mkdir and
    /// del fail with NT_STATUS_ACCESS_DENIED; a guest is refused by a share that denies guests and reads but cannot
    /// write under the default policy; an anonymous session is refused by default. Every container is named
    /// <c>ocifs-sa-*</c> and labelled <c>ocifs-sa=1</c>, and every host port comes from 47000 to 47499.
    /// </summary>
    internal static class ShareAccessDockerSuite
    {
        internal const string SuiteId = "Server-ShareAccess-Docker";

        private const string ImageName = "ocifs-sa-peer:1";
        private const string RunLabel = "ocifs-sa=1";
        private const string DockerTag = "docker";
        private const int FirstPort = 47000;
        private const int LastPort = 47499;
        private const string SeedContent = "seeded on the host";

        private static readonly TimeSpan ImageBuildTimeout = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan PeerTimeout = TimeSpan.FromMinutes(3);
        private static readonly object _PortLock = new object();
        private static int _NextPort = FirstPort;

        internal static TestSuiteDescriptor Create()
        {
            string? skip = SecurityDocker.DockerSkipReason;
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                Case("SmbclientReadOnlyShare-SMB2-0-2", "smbclient -m SMB2_02 on a read-only share: get succeeds; put, mkdir and del fail with NT_STATUS_ACCESS_DENIED; put on the read-write share succeeds ([MS-SMB2] 3.3.5.7, 3.3.5.9)", skip, token => ReadOnlyShareAsync("SMB2_02", token)),
                Case("SmbclientReadOnlyShare-SMB3-1-1", "smbclient -m SMB3_11 on a read-only share: get succeeds; put, mkdir and del fail with NT_STATUS_ACCESS_DENIED; put on the read-write share succeeds ([MS-SMB2] 3.3.5.7, 3.3.5.9)", skip, token => ReadOnlyShareAsync("SMB3_11", token)),
                Case("SmbclientGuestAndAnonymous", "smbclient as a guest is refused by a DenyGuestAndAnonymous share, reads and cannot put under the default policy; smbclient -N (anonymous) is refused by default ([MS-SMB2] 3.3.5.7)", skip, GuestAndAnonymousAsync)
            };

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Share authorization against smbclient in Docker",
                cases: cases,
                beforeSuiteAsync: BeforeSuiteAsync,
                afterSuiteAsync: AfterSuiteAsync);
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, string? skipReason, Func<CancellationToken, Task> body)
        {
            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: body,
                tags: new[] { DockerTag, ShareAccessWire.Tag },
                skipReason: skipReason);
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

            throw new InvalidOperationException("No free host port in 47000-47499.");
        }

        private static async Task RunServerAsync(Action<OpenCifsServerBuilder, string> configure, Func<int, string, StringBuilder, Task> body, CancellationToken token)
        {
            int port = AllocatePort();
            string root = Path.Combine(Path.GetTempPath(), "ocifs-sa-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            File.WriteAllText(Path.Combine(root, "seed.txt"), SeedContent);
            StringBuilder diagnostics = new StringBuilder();
            object diagnosticsLock = new object();
            OpenCifsServerBuilder builder = new OpenCifsServerBuilder(new OpenCifsServerOptions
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
            builder.AddUser(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain);
            configure(builder, root);
            using CancellationTokenSource serverCancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer().RunAsync(serverCancellation.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                await body(port, root, diagnostics).ConfigureAwait(false);
            }
            finally
            {
                serverCancellation.Cancel();

                try
                {
                    await serverTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }

                try
                {
                    Directory.Delete(root, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        /// <summary>
        /// Run one smbclient per command line in a single container and return its output, in which each command's
        /// exit status follows a line <c>RC name=status</c>.
        /// </summary>
        private static async Task<string> RunSmbclientAsync(int port, string protocol, IReadOnlyList<string> commands, CancellationToken token)
        {
            StringBuilder script = new StringBuilder();
            script.Append("set -u\n");
            script.Append("printf 'ocifs-sa put payload' > /tmp/p.txt\n");

            for (int index = 0; index < commands.Count; index++)
            {
                script.Append(commands[index]).Append('\n');
            }

            List<string> arguments = new List<string> { "run", "--rm", "--name", "ocifs-sa-smbclient-" + Guid.NewGuid().ToString("N").Substring(0, 8), "--label", RunLabel };

            if (SecurityDocker.UseHostNetwork)
            {
                arguments.Add("--network");
                arguments.Add("host");
            }

            arguments.AddRange(new[]
            {
                ImageName, "bash", "-c", script.ToString(), "ocifs-sa-smbclient",
                SecurityDocker.HostAddressForContainers,
                port.ToString(CultureInfo.InvariantCulture),
                protocol
            });
            SecurityProcessResult result = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);
            return result.Output;
        }

        /// <summary>
        /// A script line: smbclient against <paramref name="share" /> with <paramref name="authentication" />, the
        /// dialect range pinned to the protocol in $3, running <paramref name="command" />; prints its exit status.
        /// </summary>
        private static string Smbclient(string name, string share, string authentication, string command)
        {
            return "smbclient \"//$1/" + share + "\" -p \"$2\" " + authentication + " -W " + SecurityTestSupport.UserDomain +
                " --option=\"client min protocol=$3\" --option=\"client max protocol=$3\" -c '" + command + "' 2>&1; echo \"RC " + name + "=$?\"";
        }

        private static void ExpectSucceeded(string output, string name, string because, StringBuilder diagnostics)
        {
            TestAssertions.True(output.Contains("RC " + name + "=0", StringComparison.Ordinal), because + ":" + Environment.NewLine + output + Environment.NewLine + "server:" + Environment.NewLine + diagnostics);
        }

        private static void ExpectDenied(string output, string name, string because, StringBuilder diagnostics)
        {
            // smbclient's exit status is 0 after a failed mkdir or del, so the status it prints is what is checked.
            int end = output.IndexOf("RC " + name + "=", StringComparison.Ordinal);
            TestAssertions.True(end >= 0, because + " printed its exit status:" + Environment.NewLine + output);
            int previous = end == 0 ? -1 : output.LastIndexOf("RC ", end - 1, StringComparison.Ordinal);
            int start = previous < 0 ? 0 : previous;
            string section = output.Substring(start, end - start);
            TestAssertions.True(section.Contains("NT_STATUS_ACCESS_DENIED", StringComparison.Ordinal), because + " fails with NT_STATUS_ACCESS_DENIED:" + Environment.NewLine + output + Environment.NewLine + "server:" + Environment.NewLine + diagnostics);
        }

        private static async Task ReadOnlyShareAsync(string protocol, CancellationToken token)
        {
            await RunServerAsync(
                (builder, root) =>
                {
                    builder.AddShare("rw", share => share.UseLocalFileSystem(root));
                    builder.AddShare("ro", share => share.UseLocalFileSystem(root).ReadOnly());
                },
                async (port, root, diagnostics) =>
                {
                    string user = "-U '" + SecurityTestSupport.UserName + "%" + SecurityTestSupport.Password + "'";
                    string output = await RunSmbclientAsync(port, protocol, new List<string>
                    {
                        Smbclient("get", "ro", user, "get seed.txt /tmp/g.txt"),
                        "cat /tmp/g.txt; echo",
                        Smbclient("put", "ro", user, "put /tmp/p.txt p.txt"),
                        Smbclient("mkdir", "ro", user, "mkdir newdir"),
                        Smbclient("del", "ro", user, "del seed.txt"),
                        Smbclient("rwput", "rw", user, "put /tmp/p.txt rw.txt")
                    }, token).ConfigureAwait(false);

                    ExpectSucceeded(output, "get", "smbclient get from the read-only share", diagnostics);
                    TestAssertions.True(output.Contains(SeedContent, StringComparison.Ordinal), "smbclient read the seeded content:" + Environment.NewLine + output);
                    ExpectDenied(output, "put", "smbclient put to the read-only share", diagnostics);
                    ExpectDenied(output, "mkdir", "smbclient mkdir on the read-only share", diagnostics);
                    ExpectDenied(output, "del", "smbclient del on the read-only share", diagnostics);
                    ExpectSucceeded(output, "rwput", "smbclient put to the read-write share", diagnostics);
                    TestAssertions.False(File.Exists(Path.Combine(root, "p.txt")), "The refused put created nothing.");
                    TestAssertions.False(Directory.Exists(Path.Combine(root, "newdir")), "The refused mkdir created nothing.");
                    TestAssertions.True(File.Exists(Path.Combine(root, "seed.txt")), "The refused del deleted nothing.");
                    TestAssertions.True(File.Exists(Path.Combine(root, "rw.txt")), "The put to the read-write share reached the store.");
                },
                token).ConfigureAwait(false);
        }

        private static async Task GuestAndAnonymousAsync(CancellationToken token)
        {
            await RunServerAsync(
                (builder, root) =>
                {
                    builder.WithGuestAccess(allowGuest: true, allowAnonymous: true, mapUnknownUsersToGuest: true);
                    builder.AddShare("pub", share => share.UseLocalFileSystem(root));
                    builder.AddShare("noguest", share => share.UseLocalFileSystem(root).WithAuthorizer(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous));
                },
                async (port, root, diagnostics) =>
                {
                    string guest = "-U 'nobody%anything'";
                    string output = await RunSmbclientAsync(port, "SMB3_11", new List<string>
                    {
                        Smbclient("guestdenied", "noguest", guest, "ls"),
                        Smbclient("guestget", "pub", guest, "get seed.txt /tmp/g.txt"),
                        Smbclient("guestput", "pub", guest, "put /tmp/p.txt guest.txt"),
                        Smbclient("anonymous", "pub", "-N", "ls"),
                        Smbclient("user", "noguest", "-U '" + SecurityTestSupport.UserName + "%" + SecurityTestSupport.Password + "'", "ls")
                    }, token).ConfigureAwait(false);

                    ExpectDenied(output, "guestdenied", "A guest's smbclient session on the share that denies guests", diagnostics);
                    ExpectSucceeded(output, "guestget", "A guest's smbclient get under the default policy", diagnostics);
                    ExpectDenied(output, "guestput", "A guest's smbclient put under the default policy", diagnostics);
                    ExpectDenied(output, "anonymous", "An anonymous smbclient session under the default policy", diagnostics);
                    ExpectSucceeded(output, "user", "An authenticated smbclient session on the share that denies guests", diagnostics);
                    TestAssertions.False(File.Exists(Path.Combine(root, "guest.txt")), "The guest's refused put created nothing.");
                },
                token).ConfigureAwait(false);
        }
    }
}
