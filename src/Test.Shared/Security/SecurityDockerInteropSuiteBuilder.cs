namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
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
    /// SMB 3.1.1 interoperability with real peers in Docker: smbclient, mount.cifs, and Python smbprotocol against
    /// OpenCIFS, and OpenCIFS.Client against Samba smbd. Containers are named <c>ocifs-sec-*</c>, host ports come from
    /// 22100 to 22199, and the suite removes every container it starts.
    /// </summary>
    internal static class SecurityDockerInteropSuiteBuilder
    {
        private const string SuiteId = "Security-DockerInterop";
        private const string DockerTag = "docker";
        private const string Marker = "OCIFS_SEC_OK";
        private const string SmbConnectFailure = "NT_STATUS_ACCESS_DENIED";
        private const uint GenericReadWrite = 0xC0010000U;
        private const int SambaReadyAttempts = 60;

        private static readonly TimeSpan PeerTimeout = TimeSpan.FromMinutes(3);
        private static readonly TimeSpan ImageBuildTimeout = TimeSpan.FromMinutes(15);

        /// <summary>
        /// Build the Docker interop suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            string? dockerSkip = SecurityDocker.DockerSkipReason;
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes256Gcm, SmbCipherAlgorithmId.Aes256Ccm })
            {
                SmbCipherAlgorithmId selected = cipher;
                cases.Add(Case(
                    "SmbclientSmb311EncryptsWith" + selected,
                    "smbclient -m SMB3_11 with encryption required and client smb3 encryption algorithms = " + SambaCipherName(selected) + " round-trips a file through OpenCIFS",
                    dockerSkip,
                    token => RunSmbclientAgainstOpenCifsAsync(
                        options => options.EncryptionCiphers = new[] { selected },
                        "--client-protection=encrypt",
                        "client smb3 encryption algorithms = " + SambaCipherName(selected),
                        expectSuccess: true,
                        token)));
            }

            cases.Add(Case(
                "SmbclientSmb311RejectedWithAccessDeniedWithoutCommonCipher",
                "smbclient requiring encryption with only AES-256-CCM is refused with STATUS_ACCESS_DENIED by an OpenCIFS server that allows only AES-128-GCM",
                dockerSkip,
                token => RunSmbclientAgainstOpenCifsAsync(
                    options => options.EncryptionCiphers = new[] { SmbCipherAlgorithmId.Aes128Gcm },
                    "--client-protection=encrypt",
                    "client smb3 encryption algorithms = AES-256-CCM",
                    expectSuccess: false,
                    token)));

            foreach (SigningAlgorithmId signing in new[] { SigningAlgorithmId.AesGmac, SigningAlgorithmId.AesCmac, SigningAlgorithmId.HmacSha256 })
            {
                SigningAlgorithmId selected = signing;
                cases.Add(Case(
                    "SmbclientSmb311SignsWith" + selected,
                    "smbclient -m SMB3_11 with signing required and client smb3 signing algorithms = " + SambaSigningName(selected) + " round-trips a file through OpenCIFS",
                    dockerSkip,
                    token => RunSmbclientAgainstOpenCifsAsync(
                        options =>
                        {
                            options.SigningAlgorithms = new[] { selected };
                            options.RequireEncryptionForSmb3 = false;
                        },
                        "--client-protection=sign",
                        "client smb3 signing algorithms = " + SambaSigningName(selected),
                        expectSuccess: true,
                        token)));
            }

            cases.Add(Case(
                "MountCifsVers311SealAcceptsReadsAndWrites",
                "Linux kernel mount.cifs with vers=3.1.1,seal mounts an OpenCIFS share and writes a file the server stores",
                SecurityDocker.PrivilegedSkipReason,
                RunMountCifsAsync));

            cases.Add(Case(
                "PythonSmbprotocolSmb311EncryptedSmokeAccepts",
                "Python smbprotocol 1.16.1 runs eng/real-client-smoke.py at SMB 3.1.1 with encryption required against OpenCIFS",
                dockerSkip,
                RunSmbprotocolAsync));

            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes256Gcm, SmbCipherAlgorithmId.Aes256Ccm })
            {
                SmbCipherAlgorithmId selected = cipher;
                cases.Add(Case(
                    "OpenCifsClientNegotiatesSambaSmb311Cipher" + selected,
                    "OpenCIFS.Client negotiates SMB 3.1.1 with Samba smbd restricted to " + SambaCipherName(selected) + " and round-trips encrypted file I/O",
                    dockerSkip,
                    token => RunOpenCifsClientAgainstSambaAsync(
                        "server smb encrypt = required;server smb3 encryption algorithms = " + SambaCipherName(selected),
                        clientOptions => { },
                        client =>
                        {
                            TestAssertions.Equal(selected, client.Session.NegotiatedCipher, "Unexpected cipher selected by Samba.");
                            TestAssertions.True(client.Session.IsSessionEncryptionRequired, "Samba requires encryption, so the session must be encrypted.");
                        },
                        SecurityTestSupport.Password,
                        token)));
            }

            foreach (SigningAlgorithmId signing in new[] { SigningAlgorithmId.AesGmac, SigningAlgorithmId.AesCmac, SigningAlgorithmId.HmacSha256 })
            {
                SigningAlgorithmId selected = signing;
                cases.Add(Case(
                    "OpenCifsClientNegotiatesSambaSmb311Signing" + selected,
                    "OpenCIFS.Client negotiates SMB 3.1.1 signing with Samba smbd restricted to " + SambaSigningName(selected) + " and round-trips signed file I/O",
                    dockerSkip,
                    token => RunOpenCifsClientAgainstSambaAsync(
                        "server smb encrypt = off;server smb3 signing algorithms = " + SambaSigningName(selected),
                        clientOptions => clientOptions.PreferEncryption = false,
                        client =>
                        {
                            TestAssertions.Equal(selected, client.Session.NegotiatedSigningAlgorithm, "Unexpected signing algorithm selected by Samba.");
                            TestAssertions.False(client.Session.IsSessionEncryptionRequired, "Expected a signed, unencrypted session.");
                        },
                        SecurityTestSupport.Password,
                        token)));
            }

            cases.Add(Case(
                "OpenCifsClientRejectedBySambaWithLogonFailureForWrongPassword",
                "OpenCIFS.Client with a wrong password is refused by Samba smbd at SMB 3.1.1 with STATUS_LOGON_FAILURE",
                dockerSkip,
                token => RunOpenCifsClientAgainstSambaAsync(
                    "server smb encrypt = required",
                    clientOptions => { },
                    client => { },
                    "not-the-password",
                    token)));

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "SMB 3.1.1 interop with smbclient, mount.cifs, smbprotocol, and Samba smbd in Docker",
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

            string context = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng", "docker", "security-interop");
            SecurityProcessResult build = await SecurityDocker.RunAsync(new[] { "build", "--label", SecurityDocker.RunLabel, "-t", SecurityDocker.ImageName, context }, ImageBuildTimeout, token).ConfigureAwait(false);

            if (build.ExitCode != 0)
            {
                throw new InvalidOperationException("Building " + SecurityDocker.ImageName + " failed:" + Environment.NewLine + build.Output);
            }
        }

        private static async ValueTask AfterSuiteAsync(CancellationToken token)
        {
            if (SecurityDocker.DockerSkipReason != null)
            {
                return;
            }

            await SecurityDocker.RemoveLabelledContainersAsync(token).ConfigureAwait(false);
        }

        private static async Task RunSmbclientAgainstOpenCifsAsync(
            Action<OpenCifsServerOptions> configure,
            string protectionArgument,
            string algorithmOption,
            bool expectSuccess,
            CancellationToken token)
        {
            await using SecurityServerHandle server = await SecurityServerHandle.StartAsync(SecurityDocker.AllocatePort(), options =>
            {
                options.MinimumDialect = SmbDialect.Smb311;
                options.MaximumDialect = SmbDialect.Smb311;
                configure(options);
            }, token).ConfigureAwait(false);

            const string Script =
                "set -eu\n" +
                "printf 'ocifs-sec smbclient payload' > /tmp/p.txt\n" +
                "smbclient \"//$1/share\" -p \"$2\" -U \"$3\" -W \"$4\" -m SMB3_11 \"$5\" \"--option=$6\" -c 'put /tmp/p.txt p.txt; get p.txt /tmp/r.txt; ls; del p.txt'\n" +
                "cmp /tmp/p.txt /tmp/r.txt\n" +
                "echo " + Marker + "\n";
            List<string> arguments = SecurityDocker.RunArguments("smbclient", detached: false);
            arguments.AddRange(new[]
            {
                SecurityDocker.ImageName, "bash", "-c", Script, "smbclient-smoke",
                SecurityDocker.HostAddressForContainers,
                server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                SecurityTestSupport.UserName + "%" + SecurityTestSupport.Password,
                SecurityTestSupport.UserDomain,
                protectionArgument,
                algorithmOption
            });
            SecurityProcessResult result = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);

            if (expectSuccess)
            {
                TestAssertions.True(result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal), "smbclient failed:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
                TestAssertions.False(File.Exists(Path.Combine(server.SharePath, "p.txt")), "smbclient deleted the file, so the share must be empty.");
            }
            else
            {
                TestAssertions.True(result.ExitCode != 0, "smbclient must fail without a common cipher:" + Environment.NewLine + result.Output);
                TestAssertions.True(result.Output.Contains(SmbConnectFailure, StringComparison.Ordinal), "Expected " + SmbConnectFailure + ":" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
            }
        }

        private static async Task RunMountCifsAsync(CancellationToken token)
        {
            await using SecurityServerHandle server = await SecurityServerHandle.StartAsync(SecurityDocker.AllocatePort(), options =>
            {
                options.MinimumDialect = SmbDialect.Smb311;
                options.MaximumDialect = SmbDialect.Smb311;
            }, token).ConfigureAwait(false);

            const string Payload = "ocifs-sec mount.cifs payload";
            const string Script =
                "set -eu\n" +
                "mkdir -p /mnt/s\n" +
                "mount -t cifs \"//$1/share\" /mnt/s -o \"port=$2,vers=3.1.1,seal,username=$3,password=$4,domain=$5,cache=none,noserverino\"\n" +
                "grep ' /mnt/s ' /proc/mounts\n" +
                "grep ' /mnt/s ' /proc/mounts | grep -q 'vers=3.1.1'\n" +
                "grep ' /mnt/s ' /proc/mounts | grep -q 'seal'\n" +
                "printf '%s' \"$6\" > /mnt/s/m.txt\n" +
                "test \"$(cat /mnt/s/m.txt)\" = \"$6\"\n" +
                "ls -la /mnt/s\n" +
                "umount /mnt/s\n" +
                "echo " + Marker + "\n";
            List<string> arguments = SecurityDocker.RunArguments("mount", detached: false);
            arguments.Insert(1, "--privileged");
            arguments.AddRange(new[]
            {
                SecurityDocker.ImageName, "bash", "-c", Script, "mount-smoke",
                SecurityDocker.HostAddressForContainers,
                server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                SecurityTestSupport.UserName,
                SecurityTestSupport.Password,
                SecurityTestSupport.UserDomain,
                Payload
            });
            SecurityProcessResult result = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);
            TestAssertions.True(result.ExitCode == 0 && result.Output.Contains(Marker, StringComparison.Ordinal), "mount.cifs failed:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
            string stored = Path.Combine(server.SharePath, "m.txt");
            TestAssertions.True(File.Exists(stored), "The file written through the mount must exist in the share.");
            TestAssertions.Equal(Payload, File.ReadAllText(stored), "Unexpected stored content.");
        }

        private static async Task RunSmbprotocolAsync(CancellationToken token)
        {
            await using SecurityServerHandle server = await SecurityServerHandle.StartAsync(SecurityDocker.AllocatePort(), options =>
            {
                options.MinimumDialect = SmbDialect.Smb311;
                options.MaximumDialect = SmbDialect.Smb311;
            }, token).ConfigureAwait(false);

            string engPath = Path.Combine(RepositoryPaths.GetRepositoryRoot(), "eng");
            List<string> arguments = SecurityDocker.RunArguments("smbprotocol", detached: false);
            arguments.AddRange(new[]
            {
                "-v", engPath + ":/eng:ro",
                SecurityDocker.ImageName, "python3", "-I", "/eng/real-client-smoke.py",
                "--server", SecurityDocker.HostAddressForContainers,
                "--port", server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--share", SecurityTestSupport.ShareName,
                "--username", SecurityTestSupport.UserName,
                "--password", SecurityTestSupport.Password,
                "--domain", SecurityTestSupport.UserDomain,
                "--dialect", "smb311"
            });
            SecurityProcessResult result = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);
            TestAssertions.True(result.ExitCode == 0, "real-client-smoke.py failed:" + Environment.NewLine + result.Output + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics);
            TestAssertions.True(result.Output.Contains("SMB 3.1.1", StringComparison.Ordinal), "The smoke summary must report SMB 3.1.1:" + Environment.NewLine + result.Output);
        }

        private static async Task RunOpenCifsClientAgainstSambaAsync(
            string extraGlobal,
            Action<OpenCifsClientOptions> configureClient,
            Action<OpenCifsClientConnection> assertSession,
            string password,
            CancellationToken token)
        {
            int port = SecurityDocker.AllocatePort();
            List<string> arguments = new List<string>
            {
                "run", "-d",
                "--name", "ocifs-sec-samba-" + Guid.NewGuid().ToString("N").Substring(0, 8),
                "--label", SecurityDocker.RunLabel,
                "-p", "127.0.0.1:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":445",
                "-e", "SAMBA_USERNAME=" + SecurityTestSupport.UserName,
                "-e", "SAMBA_PASSWORD=" + SecurityTestSupport.Password,
                "-e", "SAMBA_WORKGROUP=" + SecurityTestSupport.UserDomain,
                "-e", "SAMBA_EXTRA_GLOBAL=" + extraGlobal,
                SecurityDocker.ImageName,
                "/usr/local/bin/start-security-samba.sh"
            };
            SecurityProcessResult started = await SecurityDocker.RunAsync(arguments, PeerTimeout, token).ConfigureAwait(false);
            TestAssertions.True(started.ExitCode == 0, "Failed to start smbd:" + Environment.NewLine + started.Output);
            string containerId = started.Output.Trim();

            try
            {
                OpenCifsClientOptions clientOptions = new OpenCifsClientOptions { ServerName = "127.0.0.1", ServerPort = port };
                configureClient(clientOptions);
                await using OpenCifsClientConnection client = await ConnectWhenReadyAsync(clientOptions, containerId, token).ConfigureAwait(false);
                TestAssertions.Equal(SmbDialect.Smb311, client.Session.NegotiatedDialect, "Samba is SMB 3.1.1 only.");
                OpenCifsClientCredential credential = new OpenCifsClientCredential
                {
                    UserName = SecurityTestSupport.UserName,
                    UserDomain = SecurityTestSupport.UserDomain,
                    Password = password
                };

                if (!string.Equals(password, SecurityTestSupport.Password, StringComparison.Ordinal))
                {
                    OpenCifsClientResult refused = await client.TryAuthenticateAsync(credential, token).ConfigureAwait(false);
                    TestAssertions.False(refused.IsSuccess, "Samba must refuse a wrong password.");
                    TestAssertions.Equal<NtStatus?>(NtStatus.LogonFailure, refused.Status, "Expected STATUS_LOGON_FAILURE from Samba.");
                    return;
                }

                await client.AuthenticateAsync(credential, token).ConfigureAwait(false);
                assertSession(client);
                OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(SecurityTestSupport.ShareName, token).ConfigureAwait(false);
                OpenCifsClientOpenHandle file = await client.OpenAsync(tree, "sec.txt", desiredAccess: GenericReadWrite, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
                byte[] expected = Encoding.UTF8.GetBytes("OpenCIFS.Client to Samba SMB 3.1.1 payload");
                uint written = await client.WriteAsync(file, expected, 0, token).ConfigureAwait(false);
                TestAssertions.Equal((uint)expected.Length, written, "Unexpected write length.");
                byte[] actual = await client.ReadAsync(file, (uint)expected.Length, 0, cancellationToken: token).ConfigureAwait(false);
                TestAssertions.SequenceEqual(expected, actual, "The payload must round-trip through Samba.");
                await client.CloseAsync(file, cancellationToken: token).ConfigureAwait(false);
                await client.TreeDisconnectAsync(tree, token).ConfigureAwait(false);
            }
            finally
            {
                await SecurityDocker.RunAsync(new[] { "rm", "-f", containerId }, PeerTimeout, CancellationToken.None).ConfigureAwait(false);
            }
        }

        private static async Task<OpenCifsClientConnection> ConnectWhenReadyAsync(OpenCifsClientOptions options, string containerId, CancellationToken token)
        {
            string lastError = string.Empty;

            for (int attempt = 0; attempt < SambaReadyAttempts; attempt++)
            {
                OpenCifsClientConnection client = new OpenCifsClientConnection(options);
                OpenCifsClientResult result = await client.TryConnectAsync(token).ConfigureAwait(false);

                if (result.IsSuccess)
                {
                    return client;
                }

                lastError = result.Exception?.Message ?? "unknown";
                await client.DisposeAsync().ConfigureAwait(false);
                await Task.Delay(500, token).ConfigureAwait(false);
            }

            SecurityProcessResult logs = await SecurityDocker.RunAsync(new[] { "logs", containerId }, PeerTimeout, token).ConfigureAwait(false);
            throw new TimeoutException("Samba did not accept SMB connections: " + lastError + Environment.NewLine + logs.Output);
        }

        private static string SambaCipherName(SmbCipherAlgorithmId cipher)
        {
            switch (cipher)
            {
                case SmbCipherAlgorithmId.Aes128Gcm:
                    return "AES-128-GCM";
                case SmbCipherAlgorithmId.Aes128Ccm:
                    return "AES-128-CCM";
                case SmbCipherAlgorithmId.Aes256Gcm:
                    return "AES-256-GCM";
                case SmbCipherAlgorithmId.Aes256Ccm:
                    return "AES-256-CCM";
                default:
                    throw new ArgumentOutOfRangeException(nameof(cipher), cipher, "Unknown cipher.");
            }
        }

        private static string SambaSigningName(SigningAlgorithmId signing)
        {
            switch (signing)
            {
                case SigningAlgorithmId.AesGmac:
                    return "AES-128-GMAC";
                case SigningAlgorithmId.AesCmac:
                    return "AES-128-CMAC";
                case SigningAlgorithmId.HmacSha256:
                    return "HMAC-SHA256";
                default:
                    throw new ArgumentOutOfRangeException(nameof(signing), signing, "Unknown signing algorithm.");
            }
        }
    }
}
