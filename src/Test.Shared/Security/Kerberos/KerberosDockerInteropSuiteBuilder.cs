namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Kerberos against real peers: an MIT KDC (eng/docker/kerberos-interop) issues tickets to Samba's smbclient, to the
    /// Linux kernel client (mount.cifs sec=krb5), and to OpenCIFS.Client through a credential cache, and the OpenCIFS
    /// server validates them with the KDC's exported keytab.
    /// </summary>
    internal static class KerberosDockerInteropSuiteBuilder
    {
        private const string SuiteId = "Security-KerberosDockerInterop";
        private const string DockerTag = "docker";
        private const string ServiceHost = "opencifs.test";
        private const string UserPassword = "alice-password";
        private const string Marker = "OCIFS-KRB-OK";

        private static readonly TimeSpan ImageBuildTimeout = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan PeerTimeout = TimeSpan.FromMinutes(3);

        private static readonly string[] EncryptionTypeNames = new string[]
        {
            "aes256-cts-hmac-sha1-96",
            "aes128-cts-hmac-sha1-96",
            "aes256-cts-hmac-sha384-192",
            "aes128-cts-hmac-sha256-128"
        };

        private static string? _KdcContainer;
        private static IReadOnlyList<KerberosKeytabEntry>? _Keytab;

        /// <summary>
        /// Build the suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            string? dockerSkip = SecurityDocker.DockerSkipReason;
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (string name in EncryptionTypeNames)
            {
                string captured = name;
                cases.Add(Case(
                    "SmbclientKerberosRequired-" + captured,
                    "smbclient --use-kerberos=required with a " + captured + " service ticket from MIT krb5kdc authenticates to OpenCIFS (SMB 3.1.1) and round-trips a file",
                    dockerSkip,
                    token => RunSmbclientAsync(captured + "." + ServiceHost, captured, token)));
            }

            cases.Add(Case(
                "SmbclientKerberosWithWrongServiceKeyFailsLogon",
                "smbclient --use-kerberos=required fails with NT_STATUS_LOGON_FAILURE when the server's service key is not the KDC's ([MS-SMB2] 3.3.5.5.3)",
                dockerSkip,
                RunSmbclientWrongKeyAsync));
            cases.Add(Case(
                "OpenCifsClientWithMitCredentialCache",
                "OpenCIFS.Client authenticates to OpenCIFS with a service ticket read from an MIT credential cache (kinit, kvno) and round-trips a file",
                dockerSkip,
                RunOpenCifsClientAsync));
            cases.Add(Case(
                "MountCifsSecKrb5",
                "Linux mount.cifs sec=krb5 (cifs.upcall) mounts an OpenCIFS share with a ticket from MIT krb5kdc and round-trips a file",
                dockerSkip ?? KerberosDocker.MountSkipReason,
                RunMountAsync));
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Kerberos interop (MIT KDC, smbclient, mount.cifs sec=krb5, OpenCIFS.Client)",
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
                tags: new[] { DockerTag },
                skipReason: skipReason);
        }

        private static async ValueTask BeforeSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.DockerSkipReason != null)
            {
                return;
            }

            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "kerberos-interop");
            SecurityProcessResult build = await SecurityDocker.RunAsync(new[] { "build", "--label", KerberosDocker.RunLabel, "-t", KerberosDocker.ImageName, context }, ImageBuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + KerberosDocker.ImageName + " failed:" + Environment.NewLine + build.Output);
            }

            List<string> hosts = new List<string> { ServiceHost };

            foreach (string name in EncryptionTypeNames)
            {
                hosts.Add(name + "." + ServiceHost);
            }

            List<string> arguments = KerberosDocker.RunArguments("kdc", detached: true, hosts);

            if (KerberosDocker.MountSkipReason == null)
            {
                arguments.Insert(1, "--privileged");
            }

            arguments.AddRange(new[] { "-e", "USER_PASSWORD=" + UserPassword, "-e", "SERVICE_HOST=" + ServiceHost, KerberosDocker.ImageName, "/usr/local/bin/start-kdc.sh" });
            SecurityProcessResult started = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);

            if (started.ExitCode != 0)
            {
                throw new InvalidOperationException("Starting the KDC failed:" + Environment.NewLine + started.Output);
            }

            _KdcContainer = started.Output.Trim();

            for (int attempt = 0; attempt < 60; attempt++)
            {
                SecurityProcessResult ready = await SecurityDocker.RunAsync(new[] { "exec", _KdcContainer, "test", "-f", "/out/ready" }, PeerTimeout, token).ConfigureAwait(false);

                if (ready.ExitCode == 0)
                {
                    break;
                }

                await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false);
            }

            string keytabPath = Path.Combine(Path.GetTempPath(), KerberosDocker.NamePrefix + "-" + Guid.NewGuid().ToString("N") + ".keytab");

            try
            {
                SecurityProcessResult copied = await SecurityDocker.RunAsync(new[] { "cp", _KdcContainer + ":/out/service.keytab", keytabPath }, PeerTimeout, token).ConfigureAwait(false);

                if (copied.ExitCode != 0)
                {
                    throw new InvalidOperationException("Copying the service keytab failed:" + Environment.NewLine + copied.Output);
                }

                _Keytab = KerberosKeytab.ReadFile(keytabPath);
            }
            finally
            {
                File.Delete(keytabPath);
            }
        }

        private static async ValueTask AfterSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.DockerSkipReason != null)
            {
                return;
            }

            SecurityProcessResult list = await SecurityDocker.RunAsync(new[] { "ps", "-aq", "--filter", "label=" + KerberosDocker.RunLabel }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);

            foreach (string id in list.Output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                await SecurityDocker.RunAsync(new[] { "rm", "-f", id.Trim() }, TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
            }

            _KdcContainer = null;
            _Keytab = null;
        }

        private static string Kdc => _KdcContainer ?? throw new InvalidOperationException("The KDC container did not start.");

        private static IReadOnlyList<KerberosKeytabEntry> Keytab => _Keytab ?? throw new InvalidOperationException("The service keytab was not read.");

        private static Task<SecurityServerHandle> StartServerAsync(IReadOnlyList<KerberosKeytabEntry> keytab, CancellationToken token)
        {
            return SecurityServerHandle.StartAsync(KerberosDocker.AllocatePort(), options =>
            {
                options.KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(keytab);
            }, token);
        }

        private static Task<SecurityProcessResult> ExecAsync(string script, CancellationToken token, params string[] scriptArguments)
        {
            List<string> arguments = new List<string> { "exec", Kdc, "bash", "-c", script, "krb" };
            arguments.AddRange(scriptArguments);
            return SecurityDocker.RunAsync(arguments, PeerTimeout, token);
        }

        private static async Task RunSmbclientAsync(string host, string encryptionType, CancellationToken token)
        {
            await using SecurityServerHandle server = await StartServerAsync(Keytab, token).ConfigureAwait(false);
            const string Script =
                "set -eu\n" +
                "export KRB5CCNAME=FILE:/tmp/cc-smbclient-$1\n" +
                "printf '%s\\n' \"$3\" | kinit alice >/dev/null\n" +
                "printf 'ocifs-krb smbclient payload' > /tmp/p-$1.txt\n" +
                "smbclient \"//$1/share\" -p \"$2\" --use-kerberos=required -m SMB3_11 -c \"put /tmp/p-$1.txt p.txt; get p.txt /tmp/r-$1.txt; del p.txt\"\n" +
                "cmp /tmp/p-$1.txt /tmp/r-$1.txt\n" +
                "klist -e\n" +
                "kdestroy\n" +
                "echo " + Marker + "\n";
            SecurityProcessResult result = await ExecAsync(Script, token, host, server.Port.ToString(CultureInfo.InvariantCulture), UserPassword).ConfigureAwait(false);
            TestAssertions.True(result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal), "smbclient with Kerberos failed:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
            TestAssertions.True(result.Output.Contains("cifs/" + host, StringComparison.Ordinal), "klist must show the service ticket for cifs/" + host + ":" + Environment.NewLine + result.Output);
            TestAssertions.True(server.Diagnostics.Contains("alice@OPENCIFS.TEST", StringComparison.Ordinal), "The server must log the authenticated principal:" + Environment.NewLine + server.Diagnostics);
            TestAssertions.True(server.Diagnostics.Contains("ticket " + ToTypeName(encryptionType), StringComparison.Ordinal), "The ticket must be " + encryptionType + ":" + Environment.NewLine + server.Diagnostics);
        }

        private static string ToTypeName(string encryptionType)
        {
            switch (encryptionType)
            {
                case "aes256-cts-hmac-sha1-96":
                    return KerberosEncryptionType.Aes256CtsHmacSha196.ToString();
                case "aes128-cts-hmac-sha1-96":
                    return KerberosEncryptionType.Aes128CtsHmacSha196.ToString();
                case "aes256-cts-hmac-sha384-192":
                    return KerberosEncryptionType.Aes256CtsHmacSha384192.ToString();
                default:
                    return KerberosEncryptionType.Aes128CtsHmacSha256128.ToString();
            }
        }

        private static async Task RunSmbclientWrongKeyAsync(CancellationToken token)
        {
            List<KerberosKeytabEntry> wrong = new List<KerberosKeytabEntry>();

            foreach (KerberosKeytabEntry entry in Keytab)
            {
                KerberosKey key = new KerberosKey(entry.Key.EncryptionType, KerberosCryptography.GenerateRandomKey(entry.Key.EncryptionType), entry.Key.KeyVersionNumber);
                wrong.Add(new KerberosKeytabEntry(entry.Realm, entry.Principal, key, entry.Timestamp));
            }

            await using SecurityServerHandle server = await StartServerAsync(wrong, token).ConfigureAwait(false);
            const string Script =
                "export KRB5CCNAME=FILE:/tmp/cc-wrongkey\n" +
                "printf '%s\\n' \"$3\" | kinit alice >/dev/null\n" +
                "smbclient \"//$1/share\" -p \"$2\" --use-kerberos=required -m SMB3_11 -c 'ls'\n" +
                "echo exit=$?\n" +
                "kdestroy\n";
            SecurityProcessResult result = await ExecAsync(Script, token, ServiceHost, server.Port.ToString(CultureInfo.InvariantCulture), UserPassword).ConfigureAwait(false);
            TestAssertions.False(result.Output.Contains("exit=0", StringComparison.Ordinal), "smbclient must fail with the wrong service key:" + Environment.NewLine + result.Output);
            TestAssertions.True(result.Output.Contains("NT_STATUS_LOGON_FAILURE", StringComparison.Ordinal), "Expected NT_STATUS_LOGON_FAILURE:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
        }

        private static async Task RunOpenCifsClientAsync(CancellationToken token)
        {
            await using SecurityServerHandle server = await StartServerAsync(Keytab, token).ConfigureAwait(false);
            const string Script =
                "set -eu\n" +
                "export KRB5CCNAME=FILE:/tmp/cc-opencifs\n" +
                "printf '%s\\n' \"$1\" | kinit alice >/dev/null\n" +
                "kvno cifs/" + ServiceHost + "\n" +
                "echo " + Marker + "\n";
            SecurityProcessResult result = await ExecAsync(Script, token, UserPassword).ConfigureAwait(false);
            TestAssertions.True(result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal), "kinit or kvno failed:" + Environment.NewLine + result.Output);
            string cachePath = Path.Combine(Path.GetTempPath(), KerberosDocker.NamePrefix + "-" + Guid.NewGuid().ToString("N") + ".ccache");
            IReadOnlyList<KerberosCredential> credentials;

            try
            {
                SecurityProcessResult copied = await SecurityDocker.RunAsync(new[] { "cp", Kdc + ":/tmp/cc-opencifs", cachePath }, PeerTimeout, token).ConfigureAwait(false);
                TestAssertions.True(copied.ExitCode == 0, "Copying the credential cache failed:" + Environment.NewLine + copied.Output);
                credentials = KerberosCredentialCache.ReadFile(cachePath);
            }
            finally
            {
                File.Delete(cachePath);
            }

            KerberosCredential? ticket = KerberosCredentialCache.FindServiceCredential(
                credentials,
                new KerberosPrincipalName(KerberosPrincipalName.NameServiceInstance, new string[] { "cifs", ServiceHost }));
            TestAssertions.True(ticket != null, "The credential cache must hold the cifs/" + ServiceHost + " ticket.");
            OpenCifsClientOptions clientOptions = new OpenCifsClientOptions { ServerName = "127.0.0.1", ServerPort = server.Port };
            await using OpenCifsClientConnection client = new OpenCifsClientConnection(clientOptions);
            await client.ConnectAsync(token).ConfigureAwait(false);
            OpenCifsClientResult authenticated = await client.TryAuthenticateAsync(new OpenCifsClientCredential
            {
                UserName = "alice",
                UserDomain = "OPENCIFS.TEST",
                AuthenticationMechanism = OpenCifsAuthenticationMechanism.Kerberos,
                KerberosCredential = ticket
            }, token).ConfigureAwait(false);
            TestAssertions.True(authenticated.IsSuccess, "Kerberos authentication with the MIT ticket failed: " + authenticated.Status + " " + authenticated.Exception + Environment.NewLine + server.Diagnostics);
            OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(SecurityTestSupport.ShareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle file = await client.OpenAsync(tree, "mit.txt", desiredAccess: 0xC0000000, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
            byte[] expected = Encoding.UTF8.GetBytes("OpenCIFS.Client Kerberos payload");
            await client.WriteAsync(file, expected, 0, token).ConfigureAwait(false);
            byte[] actual = await client.ReadAsync(file, (uint)expected.Length, 0, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.SequenceEqual(expected, actual, "The payload must round-trip.");
            await client.CloseAsync(file, cancellationToken: token).ConfigureAwait(false);
            await client.TreeDisconnectAsync(tree, token).ConfigureAwait(false);
        }

        private static async Task RunMountAsync(CancellationToken token)
        {
            await using SecurityServerHandle server = await StartServerAsync(Keytab, token).ConfigureAwait(false);
            const string Payload = "ocifs-krb mount.cifs payload";
            const string Script =
                "set -eu\n" +
                "printf '%s\\n' \"$2\" | kinit alice >/dev/null\n" +
                "mkdir -p /mnt/k\n" +
                "mount -t cifs //" + ServiceHost + "/share /mnt/k -o \"port=$1,sec=krb5,vers=3.1.1,seal,cruid=0,cache=none,noserverino\"\n" +
                "grep ' /mnt/k ' /proc/mounts | grep -q 'sec=krb5'\n" +
                "printf '%s' \"$3\" > /mnt/k/m.txt\n" +
                "test \"$(cat /mnt/k/m.txt)\" = \"$3\"\n" +
                "umount /mnt/k\n" +
                "kdestroy\n" +
                "echo " + Marker + "\n";
            SecurityProcessResult result = await ExecAsync(Script, token, server.Port.ToString(CultureInfo.InvariantCulture), UserPassword, Payload).ConfigureAwait(false);
            TestAssertions.True(result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal), "mount.cifs sec=krb5 failed:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
            TestAssertions.Equal(Payload, File.ReadAllText(Path.Combine(server.SharePath, "m.txt")), "The file must land in the share.");
        }
    }
}
