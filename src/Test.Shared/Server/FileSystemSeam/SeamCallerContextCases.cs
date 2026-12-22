namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// The <see cref="OpenCifsServerCallerContext" /> a file system receives: the session identity, and whether the
    /// request being served was signed ([MS-SMB2] 3.3.5.2.4) or encrypted ([MS-SMB2] 3.3.5.2.1.1).
    /// </summary>
    internal static class SeamCallerContextCases
    {
        private const string ShareName = "share";

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CallerContextCarriesIdentityAndEncryptionOnSmb311",
                    displayName: "Over SMB 3.1.1 with encryption required the file system sees the session identity and encrypted, unsigned requests; FileNormalizedNameInformation answers",
                    executeAsync: token => RunAsync(
                        options => { },
                        SmbDialect.Smb311,
                        expectSigned: false,
                        expectEncrypted: true,
                        token)),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CallerContextReportsSignedRequestsOnSmb21",
                    displayName: "Over SMB 2.1 with signing required the file system sees signed, unencrypted requests",
                    executeAsync: token => RunAsync(
                        options => options.RequireEncryptionForSmb3 = false,
                        SmbDialect.Smb21,
                        expectSigned: true,
                        expectEncrypted: false,
                        token))
            };
        }

        private static async Task RunAsync(Action<OpenCifsServerOptions> configure, SmbDialect dialect, bool expectSigned, bool expectEncrypted, CancellationToken token)
        {
            int port = SecurityTestSupport.AllocatePort();
            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port
            };
            configure(options);
            RecordingFileSystem fileSystem = new RecordingFileSystem();
            OpenCifsServerHostBuilder builder = new OpenCifsServerHostBuilder(options);
            builder.AddShare(ShareName, fileSystem);
            builder.AddAccount(new OpenCifsServerAccount(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain));
            using CancellationTokenSource serverCancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer().RunAsync(serverCancellation.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                await using OpenCifsClientConnection client = new OpenCifsClientConnection(new OpenCifsClientOptions { ServerName = "127.0.0.1", ServerPort = port, MaximumDialect = dialect });
                await client.ConnectAsync(token).ConfigureAwait(false);
                TestAssertions.Equal(dialect, client.Session.NegotiatedDialect, "The client negotiated the requested dialect.");
                await client.AuthenticateAsync(new OpenCifsClientCredential
                {
                    UserName = SecurityTestSupport.UserName,
                    UserDomain = SecurityTestSupport.UserDomain,
                    Password = SecurityTestSupport.Password
                }, token).ConfigureAwait(false);
                OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, token).ConfigureAwait(false);
                OpenCifsClientOpenHandle file = await client.OpenAsync(tree, "context.txt", desiredAccess: 0xC0000000U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
                await client.WriteAsync(file, Encoding.UTF8.GetBytes("caller"), 0, token).ConfigureAwait(false);

                if (dialect == SmbDialect.Smb311)
                {
                    // [MS-SMB2] 3.3.5.20.1, [MS-FSA] 2.1.5.12.29: FileNormalizedNameInformation on SMB 3.1.1 is the
                    // share-relative path, empty for the share root.
                    TestAssertions.Equal("context.txt", FileNameInformation.ReadFrom(await client.QueryInfoAsync(file, FileInformationClass.NormalizedNameInformation, cancellationToken: token).ConfigureAwait(false)).FileName, "The normalized name of a file is its share-relative path.");
                    OpenCifsClientOpenHandle root = await client.OpenAsync(tree, string.Empty, desiredAccess: 0x00100080U, createDisposition: Smb2CreateDisposition.Open, createOptions: Smb2CreateOptions.DirectoryFile, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.Equal(string.Empty, FileNameInformation.ReadFrom(await client.QueryInfoAsync(root, FileInformationClass.NormalizedNameInformation, cancellationToken: token).ConfigureAwait(false)).FileName, "The normalized name of the share root is empty.");
                    await client.CloseAsync(root, cancellationToken: token).ConfigureAwait(false);
                }

                await client.CloseAsync(file, cancellationToken: token).ConfigureAwait(false);
                await client.TreeDisconnectAsync(tree, token).ConfigureAwait(false);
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
            }

            IReadOnlyList<OpenCifsServerCallerContext> contexts = fileSystem.Contexts;
            TestAssertions.True(contexts.Count >= 2, "The file system saw the CREATE and the WRITE.");

            for (int index = 0; index < contexts.Count; index++)
            {
                OpenCifsServerCallerContext context = contexts[index];
                TestAssertions.Equal(SecurityTestSupport.UserName, context.UserName, "UserName comes from the session identity.");
                TestAssertions.Equal(SecurityTestSupport.UserDomain, context.UserDomain, "UserDomain comes from the session identity.");
                TestAssertions.False(context.IsGuest || context.IsAnonymous, "An authenticated user is neither guest nor anonymous.");
                TestAssertions.True(context.Identity != null, "The session identity is passed through.");
                TestAssertions.Equal(context.Identity!.AuthenticationMechanism, context.AuthenticationMechanism!.Value, "AuthenticationMechanism is the session's.");
                TestAssertions.Equal(context.Identity.SessionId, context.SessionId, "The identity belongs to the calling session.");
                TestAssertions.Equal(ShareName, context.ShareName, "The share is the one connected.");
                TestAssertions.Equal(dialect, context.Dialect!.Value, "The dialect is the negotiated one.");
                TestAssertions.Equal(expectSigned, context.IsSigned, "IsSigned describes the request served.");
                TestAssertions.Equal(expectEncrypted, context.IsEncrypted, "IsEncrypted describes the request served.");
                TestAssertions.True(context.ClientEndPoint != null, "The client end point is known on direct TCP.");
            }
        }
    }
}
