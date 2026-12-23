namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// TREE_CONNECT ([MS-SMB2] 3.3.5.7): the share authorizer decides whether the session may connect, and the
    /// response's MaximalAccess ([MS-SMB2] 2.2.10) is the access it grants.
    /// </summary>
    internal static class ShareAccessTreeConnectCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            for (int index = 0; index < ComplianceDialects.All.Length; index++)
            {
                SmbDialect dialect = ComplianceDialects.All[index];
                string name = ComplianceDialects.Name(dialect);
                string suffix = ShareAccessWire.Suffix(dialect);
                cases.Add(ShareAccessWire.Case("TreeConnectReadWrite-" + suffix, name + ": by default an authenticated user's TREE_CONNECT MaximalAccess is FILE_ALL_ACCESS 0x001F01FF ([MS-SMB2] 3.3.5.7)", token => ReadWriteAsync(dialect, token)));
                cases.Add(ShareAccessWire.Case("TreeConnectReadOnly-" + suffix, name + ": under OpenCifsShareAccessPolicy.ReadOnly the TREE_CONNECT MaximalAccess is 0x001200A9 ([MS-SMB2] 3.3.5.7)", token => ReadOnlyAsync(dialect, token)));
                cases.Add(ShareAccessWire.Case("GuestReadOnlyByDefault-" + suffix, name + ": by default a guest session connects read-only, MaximalAccess 0x001200A9 ([MS-SMB2] 3.3.5.7)", token => GuestReadOnlyAsync(dialect, token)));
                cases.Add(ShareAccessWire.Case("GuestDenied-" + suffix, name + ": under DenyGuestAndAnonymous a guest's TREE_CONNECT is STATUS_ACCESS_DENIED and an authenticated user still connects ([MS-SMB2] 3.3.5.7)", token => GuestDeniedAsync(dialect, token)));
            }

            cases.Add(ShareAccessWire.Case("AnonymousDeniedByDefault", "SMB 3.1.1: by default an anonymous session's TREE_CONNECT to a disk share is STATUS_ACCESS_DENIED, while IPC$ still connects ([MS-SMB2] 3.3.5.7)", AnonymousDeniedAsync));
            cases.Add(ShareAccessWire.Case("AnonymousAllowedWhenHostOptsIn", "SMB 3.1.1: a policy that grants anonymous read-only access connects an anonymous session with MaximalAccess 0x001200A9, and its writes fail ([MS-SMB2] 3.3.5.7, 3.3.5.9)", AnonymousAllowedAsync));
            cases.Add(ShareAccessWire.Case("AuthorizerSeesRequest", "The authorizer receives the share name, the session identity, the client end point and the dialect; its Grant(GENERIC_READ) becomes MaximalAccess 0x00120089 ([MS-SMB2] 3.3.5.7, 2.2.13.1.1)", AuthorizerSeesRequestAsync));
            cases.Add(ShareAccessWire.Case("AuthorizerDenialAndFailures", "A Denied result, a null result and an authorizer exception each fail TREE_CONNECT with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.7)", AuthorizerDenialAndFailuresAsync));
            cases.Add(ShareAccessWire.Case("AuthorizerNotAskedForIpc", "IPC$ is not passed to the share authorizer: a denying authorizer leaves IPC$ connectable with MaximalAccess 0x001F01FF ([MS-SMB2] 3.3.5.7)", AuthorizerNotAskedForIpcAsync));
            return cases;
        }

        private static async Task ReadWriteAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.FullAccess, tree.MaximalAccess, "[MS-SMB2] 3.3.5.7: MaximalAccess is the highest access the user has under the share's security; the default policy grants authenticated users read-write.");
        }

        private static async Task ReadOnlyAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = OpenCifsShareAccessPolicy.ReadOnly, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, tree.MaximalAccess, "[MS-SMB2] 3.3.5.7: a read-only share grants FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (0x001200A9).");
        }

        private static async Task GuestReadOnlyAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(GuestOptions(null), token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, dialect, token, ShareAccessTree.UnknownUserName, "anything").ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, tree.MaximalAccess, "[MS-SMB2] 3.3.5.7: the default policy gives a guest session read-only access.");
            ComplianceMessage write = await tree.CreateAsync("guest.txt", ComplianceRequests.GenericWrite, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, write, "[MS-SMB2] 3.3.5.9: a guest's GENERIC_WRITE open on a read-only tree connect is refused");
        }

        private static async Task GuestDeniedAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(GuestOptions(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous), token).ConfigureAwait(false);
            await using (ComplianceConnection connection = await ShareAccessTree.ConnectAsync(server, dialect, ShareAccessTree.UnknownUserName, "anything", token).ConfigureAwait(false))
            {
                ComplianceMessage response = await ShareAccessTree.TreeConnectRawAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, response, "[MS-SMB2] 3.3.5.7: a guest the share policy denies cannot connect");
            }

            await using ShareAccessTree user = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.FullAccess, user.MaximalAccess, "DenyGuestAndAnonymous leaves authenticated users read-write.");
        }

        private static async Task AnonymousDeniedAsync(CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.AllowAnonymous = true, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await ShareAccessTree.ConnectAnonymousAsync(server, token).ConfigureAwait(false);
            ComplianceMessage disk = await ShareAccessTree.TreeConnectRawAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, disk, "[MS-SMB2] 3.3.5.7: the default policy denies anonymous sessions on disk shares");
            ComplianceMessage ipc = await ShareAccessTree.TreeConnectRawAsync(connection, "IPC$", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, ipc, "IPC$ is not a disk share and is not passed to the share authorizer");
        }

        private static async Task AnonymousAllowedAsync(CancellationToken token)
        {
            OpenCifsShareAccessPolicy policy = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadWrite, OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.ReadOnly);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => { options.AllowAnonymous = true; options.ShareAuthorizer = policy; }, token).ConfigureAwait(false);
            ComplianceConnection connection = await ShareAccessTree.ConnectAnonymousAsync(server, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.TreeConnectAsync(connection, SmbDialect.Smb311, ComplianceServer.ShareName, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, tree.MaximalAccess, "[MS-SMB2] 3.3.5.7: the anonymous session gets the read-only access the policy grants.");
            ComplianceMessage write = await tree.CreateAsync("anonymous.txt", ComplianceRequests.FileWriteData, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, write, "[MS-SMB2] 3.3.5.9: FILE_WRITE_DATA is not within a read-only MaximalAccess");
        }

        private static async Task AuthorizerSeesRequestAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.Grant(ComplianceRequests.GenericRead));
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb21, token).ConfigureAwait(false);
            TestAssertions.Equal(0x00120089U, tree.MaximalAccess, "[MS-SMB2] 2.2.13.1.1: GENERIC_READ granted by the authorizer is mapped to FILE_GENERIC_READ.");
            IReadOnlyList<OpenCifsShareAuthorizationRequest> requests = authorizer.Requests;
            TestAssertions.Equal(1, requests.Count, "The authorizer is asked once per TREE_CONNECT.");
            OpenCifsShareAuthorizationRequest request = requests[0];
            TestAssertions.Equal(ComplianceServer.ShareName, request.ShareName, "ShareName is the share connected to.");
            TestAssertions.Equal(ComplianceServer.UserName, request.Identity.UserName, "Identity is the session's.");
            TestAssertions.False(request.Identity.IsGuest || request.Identity.IsAnonymous, "An authenticated user is neither guest nor anonymous.");
            TestAssertions.True(request.ClientEndPoint != null, "The client end point is known on direct TCP.");
            TestAssertions.Equal(SmbDialect.Smb21, request.Dialect!.Value, "Dialect is the negotiated one.");

            // Grant(GENERIC_READ) gives no FILE_WRITE_DATA, so a write open fails ([MS-SMB2] 3.3.5.9).
            ComplianceMessage write = await tree.CreateAsync("granted.txt", ComplianceRequests.FileWriteData, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, write, "[MS-SMB2] 3.3.5.9: FILE_WRITE_DATA is not within MaximalAccess 0x00120089");
        }

        private static async Task AuthorizerDenialAndFailuresAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.Denied);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await ShareAccessTree.ConnectAsync(server, SmbDialect.Smb311, ComplianceServer.UserName, ComplianceServer.Password, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await ShareAccessTree.TreeConnectRawAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.7: an authorizer that denies the session fails TREE_CONNECT");

            authorizer = new ShareAccessDelegateAuthorizer(request => null);
            await using ComplianceServer nullServer = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ComplianceConnection nullConnection = await ShareAccessTree.ConnectAsync(nullServer, SmbDialect.Smb311, ComplianceServer.UserName, ComplianceServer.Password, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await ShareAccessTree.TreeConnectRawAsync(nullConnection, ComplianceServer.ShareName, token).ConfigureAwait(false), "A null authorization result is a denial");

            authorizer = new ShareAccessDelegateAuthorizer(request => throw new InvalidOperationException("share-access test authorizer failure"));
            await using ComplianceServer throwingServer = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ComplianceConnection throwingConnection = await ShareAccessTree.ConnectAsync(throwingServer, SmbDialect.Smb311, ComplianceServer.UserName, ComplianceServer.Password, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await ShareAccessTree.TreeConnectRawAsync(throwingConnection, ComplianceServer.ShareName, token).ConfigureAwait(false), "An authorizer exception fails closed");
            TestAssertions.True(throwingServer.Diagnostics.Contains("share-access test authorizer failure", StringComparison.Ordinal), "The authorizer exception is reported to the diagnostic logger:" + Environment.NewLine + throwingServer.Diagnostics);
            ComplianceMessage echo = await throwingConnection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, echo, "The connection survives the authorizer exception");
        }

        private static async Task AuthorizerNotAskedForIpcAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.Denied);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await ShareAccessTree.ConnectAsync(server, SmbDialect.Smb311, ComplianceServer.UserName, ComplianceServer.Password, token).ConfigureAwait(false);
            ComplianceMessage ipc = await ShareAccessTree.TreeConnectRawAsync(connection, "IPC$", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, ipc, "IPC$ connects whatever the share authorizer answers");
            TestAssertions.Equal(ShareAccessWire.FullAccess, ShareAccessTree.ReadMaximalAccess(ipc), "IPC$ keeps MaximalAccess 0x001F01FF.");
            TestAssertions.Equal(0, authorizer.Requests.Count, "The authorizer is not asked about IPC$.");
        }

        private static Action<OpenCifsServerOptions> GuestOptions(IOpenCifsShareAuthorizer? authorizer)
        {
            return options =>
            {
                options.AllowGuest = true;
                options.MapUnknownUsersToGuest = true;

                if (authorizer != null)
                {
                    options.ShareAuthorizer = authorizer;
                }
            };
        }
    }
}
