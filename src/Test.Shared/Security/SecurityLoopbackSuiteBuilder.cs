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
    /// OpenCIFS.Client against OpenCifsDirectTcpServer over loopback TCP with SMB 3.1.1: every cipher with encryption
    /// required, every signing algorithm with signing only, and the asynchronous credential resolver.
    /// </summary>
    internal static class SecurityLoopbackSuiteBuilder
    {
        private const string SuiteId = "Security-Smb311Loopback";
        private const uint GenericReadWrite = 0xC0010000U;
        private const string FileName = "sec.txt";

        /// <summary>
        /// Build the loopback suite.
        /// </summary>
        /// <returns>Suite descriptor.</returns>
        internal static TestSuiteDescriptor Build()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (SmbCipherAlgorithmId cipher in new[] { SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes256Gcm, SmbCipherAlgorithmId.Aes256Ccm })
            {
                SmbCipherAlgorithmId selected = cipher;
                cases.Add(new TestCaseDescriptor(
                    suiteId: SuiteId,
                    caseId: "NegotiatesAndEncryptsFileIoWith" + selected,
                    displayName: "OpenCIFS.Client negotiates SMB 3.1.1 with " + selected + " and round-trips encrypted file I/O against the direct-TCP server",
                    executeAsync: token => RunAsync(
                        options => options.EncryptionCiphers = new[] { selected },
                        clientOptions => { },
                        null,
                        client =>
                        {
                            TestAssertions.Equal(selected, client.Session.NegotiatedCipher, "Unexpected negotiated cipher.");
                            TestAssertions.True(client.Session.IsSessionEncryptionRequired, "Expected an encrypted session.");
                        },
                        token)));
            }

            foreach (SigningAlgorithmId signing in new[] { SigningAlgorithmId.AesGmac, SigningAlgorithmId.AesCmac, SigningAlgorithmId.HmacSha256 })
            {
                SigningAlgorithmId selected = signing;
                cases.Add(new TestCaseDescriptor(
                    suiteId: SuiteId,
                    caseId: "NegotiatesAndSignsFileIoWith" + selected,
                    displayName: "OpenCIFS.Client negotiates SMB 3.1.1 signing with " + selected + " and round-trips signed, unencrypted file I/O",
                    executeAsync: token => RunAsync(
                        options =>
                        {
                            options.SigningAlgorithms = new[] { selected };
                            options.RequireEncryptionForSmb3 = false;
                        },
                        clientOptions => clientOptions.PreferEncryption = false,
                        null,
                        client =>
                        {
                            TestAssertions.Equal(selected, client.Session.NegotiatedSigningAlgorithm, "Unexpected negotiated signing algorithm.");
                            TestAssertions.False(client.Session.IsSessionEncryptionRequired, "Expected a signed, unencrypted session.");
                            TestAssertions.True(client.Session.IsSigningRequired, "Expected signing to be required.");
                        },
                        token)));
            }

            cases.Add(new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: "AcceptsAsyncResolverCredentialOverTcp",
                displayName: "Direct-TCP server resolves the credential through an asynchronous IOpenCifsCredentialResolver outside the request lock",
                executeAsync: token =>
                {
                    SecurityDelegateCredentialResolver resolver = new SecurityDelegateCredentialResolver(async (request, resolveToken) =>
                    {
                        await Task.Delay(20, resolveToken).ConfigureAwait(false);
                        return string.Equals(request.UserName, SecurityTestSupport.UserName, StringComparison.OrdinalIgnoreCase)
                            ? OpenCifsServerCredential.FromPassword(SecurityTestSupport.Password)
                            : null;
                    });
                    return RunAsync(
                        options => options.CredentialResolver = resolver,
                        clientOptions => { },
                        false,
                        client => TestAssertions.True(!resolver.Requests.IsEmpty, "The resolver must be consulted."),
                        token);
                }));

            cases.Add(new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: "RejectsWrongPasswordOverTcpWithLogonFailure",
                displayName: "Direct-TCP server answers a wrong password with STATUS_LOGON_FAILURE",
                executeAsync: async token =>
                {
                    int port = SecurityTestSupport.AllocatePort();
                    OpenCifsServerOptions options = CreateServerOptions(port);
                    OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
                    builder.AddAccount(new OpenCifsServerAccount(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain));
                    using CancellationTokenSource serverCancellation = new CancellationTokenSource();
                    Task serverTask = builder.BuildDirectTcpServer().RunAsync(serverCancellation.Token);

                    try
                    {
                        await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                        await using OpenCifsClientConnection client = new OpenCifsClientConnection(new OpenCifsClientOptions { ServerName = "127.0.0.1", ServerPort = port });
                        await client.ConnectAsync(token).ConfigureAwait(false);
                        OpenCifsClientResult result = await client.TryAuthenticateAsync(new OpenCifsClientCredential
                        {
                            UserName = SecurityTestSupport.UserName,
                            UserDomain = SecurityTestSupport.UserDomain,
                            Password = "not-the-password"
                        }, token).ConfigureAwait(false);
                        TestAssertions.False(result.IsSuccess, "Authentication must fail.");
                        TestAssertions.Equal<NtStatus?>(NtStatus.LogonFailure, result.Status, "Expected STATUS_LOGON_FAILURE.");
                    }
                    finally
                    {
                        await StopAsync(serverCancellation, serverTask).ConfigureAwait(false);
                    }
                }));

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "SMB 3.1.1 loopback: OpenCIFS.Client and the direct-TCP server with every cipher and signing algorithm",
                cases: cases);
        }

        private static OpenCifsServerOptions CreateServerOptions(int port)
        {
            return new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port
            };
        }

        private static async Task RunAsync(
            Action<OpenCifsServerOptions> configureServer,
            Action<OpenCifsClientOptions> configureClient,
            bool? registerAccount,
            Action<OpenCifsClientConnection> assertSession,
            CancellationToken token)
        {
            int port = SecurityTestSupport.AllocatePort();
            string sharePath = Path.Combine(Path.GetTempPath(), "ocifs-sec-" + Guid.NewGuid().ToString("N"));
            OpenCifsServerOptions options = CreateServerOptions(port);
            configureServer(options);
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            builder.AddFileSystemShare(new OpenCifsServerFileSystemShare { ShareName = SecurityTestSupport.ShareName, RootPath = sharePath, CreateRootIfMissing = true });

            if (registerAccount != false)
            {
                builder.AddAccount(new OpenCifsServerAccount(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain));
            }

            using CancellationTokenSource serverCancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer().RunAsync(serverCancellation.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                OpenCifsClientOptions clientOptions = new OpenCifsClientOptions { ServerName = "127.0.0.1", ServerPort = port };
                configureClient(clientOptions);
                await using OpenCifsClientConnection client = new OpenCifsClientConnection(clientOptions);
                await client.ConnectAsync(token).ConfigureAwait(false);
                TestAssertions.Equal(SmbDialect.Smb311, client.Session.NegotiatedDialect, "Expected SMB 3.1.1 by default.");
                await client.AuthenticateAsync(new OpenCifsClientCredential
                {
                    UserName = SecurityTestSupport.UserName,
                    UserDomain = SecurityTestSupport.UserDomain,
                    Password = SecurityTestSupport.Password
                }, token).ConfigureAwait(false);
                assertSession(client);

                OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(SecurityTestSupport.ShareName, token).ConfigureAwait(false);
                OpenCifsClientOpenHandle file = await client.OpenAsync(tree, FileName, desiredAccess: GenericReadWrite, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
                byte[] expected = Encoding.UTF8.GetBytes("SMB 3.1.1 security loopback payload");
                uint written = await client.WriteAsync(file, expected, 0, token).ConfigureAwait(false);
                TestAssertions.Equal((uint)expected.Length, written, "Unexpected write length.");
                byte[] actual = await client.ReadAsync(file, (uint)expected.Length, 0, cancellationToken: token).ConfigureAwait(false);
                TestAssertions.SequenceEqual(expected, actual, "The payload must round-trip.");
                await client.CloseAsync(file, cancellationToken: token).ConfigureAwait(false);
                await client.TreeDisconnectAsync(tree, token).ConfigureAwait(false);
            }
            finally
            {
                await StopAsync(serverCancellation, serverTask).ConfigureAwait(false);

                if (Directory.Exists(sharePath))
                {
                    Directory.Delete(sharePath, recursive: true);
                }
            }
        }

        private static async Task StopAsync(CancellationTokenSource serverCancellation, Task serverTask)
        {
            serverCancellation.Cancel();

            try
            {
                await serverTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }
}
