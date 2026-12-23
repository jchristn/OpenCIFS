namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// OpenCIFS.Client against per-share authorizers: one store served read-write as "rw" and read-only as "ro"
    /// (<see cref="OpenCifsServerShareBuilder.ReadOnly" />), and a share that denies guests.
    /// </summary>
    internal static class ShareAccessClientCases
    {
        private const string ReadWriteShare = "rw";
        private const string ReadOnlyShare = "ro";
        private const string NoGuestShare = "noguest";

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            SmbDialect[] dialects = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb311 };

            for (int index = 0; index < dialects.Length; index++)
            {
                SmbDialect dialect = dialects[index];
                cases.Add(ShareAccessWire.Case("ClientReadOnlyShare-" + ShareAccessWire.Suffix(dialect), "OpenCIFS.Client at " + ComplianceDialects.Name(dialect) + ": a file put through the read-write share is read through the read-only share, and a put through the read-only share fails with STATUS_ACCESS_DENIED, OpenCifsErrorCategory.AccessDenied ([MS-SMB2] 3.3.5.7, 3.3.5.9)", token => ReadOnlyShareAsync(dialect, token)));
            }

            cases.Add(ShareAccessWire.Case("ClientDurableReconnectKeepsShareLimit", "OpenCIFS.Client: a durable open made read-write and reconnected through a read-only tree connect keeps only the read-only part of its access, so READ works and WRITE fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.9.7, 3.3.5.13)", DurableReconnectAsync));
            cases.Add(ShareAccessWire.Case("ClientGuestPerShare", "OpenCIFS.Client as a guest: the default policy lets it read and refuses its writes, and a share with DenyGuestAndAnonymous refuses its TREE_CONNECT with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.7)", GuestPerShareAsync));
            return cases;
        }

        private static async Task<OpenCifsClientConnection> ConnectAsync(int port, SmbDialect dialect, string userName, string password, CancellationToken token)
        {
            OpenCifsClientConnection client = new OpenCifsClientConnection(new OpenCifsClientOptions
            {
                ServerName = "127.0.0.1",
                ServerPort = port,
                MaximumDialect = dialect,
                // A guest session has no signing key; an authenticated SMB 3.1.1 client signs TREE_CONNECT
                // ([MS-SMB2] 3.2.4.1.1).
                RequireSigning = !string.Equals(userName, "nobody", StringComparison.Ordinal)
            });

            try
            {
                await client.ConnectAsync(token).ConfigureAwait(false);
                await client.AuthenticateAsync(new OpenCifsClientCredential { UserName = userName, UserDomain = SecurityTestSupport.UserDomain, Password = password }, token).ConfigureAwait(false);
                return client;
            }
            catch
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        private static async Task RunServerAsync(Action<OpenCifsServerBuilder> configure, Func<int, Task> body, CancellationToken token)
        {
            int port = SecurityTestSupport.AllocatePort();
            ConcurrentQueue<string> diagnostics = new ConcurrentQueue<string>();
            OpenCifsServerBuilder builder = new OpenCifsServerBuilder(new OpenCifsServerOptions
            {
                ServerName = "127.0.0.1",
                BindAddress = "127.0.0.1",
                BindPort = port,
                RequireSigning = false,
                RequireEncryptionForSmb3 = false,
                DiagnosticLogger = message => diagnostics.Enqueue(message)
            });
            builder.AddUser(SecurityTestSupport.UserName, SecurityTestSupport.Password, SecurityTestSupport.UserDomain);
            configure(builder);
            using CancellationTokenSource serverCancellation = new CancellationTokenSource();
            Task serverTask = builder.BuildDirectTcpServer(exception => diagnostics.Enqueue("connection exception: " + exception)).RunAsync(serverCancellation.Token);

            try
            {
                await SecurityTestSupport.WaitForListenerAsync(port, token).ConfigureAwait(false);
                await body(port).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                throw new InvalidOperationException(exception.Message + Environment.NewLine + "server:" + Environment.NewLine + string.Join(Environment.NewLine, diagnostics), exception);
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
        }

        private static async Task ExpectAccessDeniedAsync(Func<Task> action, string because)
        {
            OpenCifsStatusException? failure = null;

            try
            {
                await action().ConfigureAwait(false);
            }
            catch (OpenCifsStatusException exception)
            {
                failure = exception;
            }

            TestAssertions.True(failure != null, because + ": the operation must fail.");
            TestAssertions.Equal(NtStatus.AccessDenied, failure!.Status, because + ": STATUS_ACCESS_DENIED.");
            TestAssertions.Equal(OpenCifsErrorCategory.AccessDenied, failure.Category, because + ": OpenCifsErrorCategory.AccessDenied.");
        }

        private static async Task ReadOnlyShareAsync(SmbDialect dialect, CancellationToken token)
        {
            OpenCifsServerInMemoryFileSystem store = new OpenCifsServerInMemoryFileSystem();
            byte[] payload = Encoding.UTF8.GetBytes("put through rw, read through ro");

            await RunServerAsync(
                builder =>
                {
                    builder.AddShare(ReadWriteShare, share => share.UseFileSystem(store));
                    builder.AddShare(ReadOnlyShare, share => share.UseFileSystem(store).ReadOnly());
                },
                async port =>
                {
                    await using OpenCifsClientConnection client = await ConnectAsync(port, dialect, SecurityTestSupport.UserName, SecurityTestSupport.Password, token).ConfigureAwait(false);
                    OpenCifsClientTreeHandle writable = await client.TreeConnectAsync(ReadWriteShare, token).ConfigureAwait(false);
                    OpenCifsClientOpenHandle put = await client.OpenAsync(writable, "file.txt", desiredAccess: 0xC0000000U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
                    await client.WriteAsync(put, payload, 0, token).ConfigureAwait(false);
                    await client.CloseAsync(put, cancellationToken: token).ConfigureAwait(false);

                    OpenCifsClientTreeHandle readOnly = await client.TreeConnectAsync(ReadOnlyShare, token).ConfigureAwait(false);
                    OpenCifsClientOpenHandle get = await client.OpenAsync(readOnly, "file.txt", desiredAccess: 0x80000000U, cancellationToken: token).ConfigureAwait(false);
                    byte[] read = await client.ReadAsync(get, 4096, 0, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.SequenceEqual(payload, read, "The read-only share serves the file.");
                    await client.CloseAsync(get, cancellationToken: token).ConfigureAwait(false);

                    await ExpectAccessDeniedAsync(() => client.OpenAsync(readOnly, "new.txt", desiredAccess: 0xC0000000U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token), "A put of a new file through the read-only share").ConfigureAwait(false);
                    await ExpectAccessDeniedAsync(() => client.OpenAsync(readOnly, "file.txt", desiredAccess: 0x40000000U, cancellationToken: token), "Opening the existing file for write through the read-only share").ConfigureAwait(false);
                    await ExpectAccessDeniedAsync(() => client.OpenAsync(readOnly, "file.txt", desiredAccess: 0x00010000U, cancellationToken: token), "Opening the existing file for delete through the read-only share").ConfigureAwait(false);

                    OpenCifsClientOpenHandle again = await client.OpenAsync(writable, "file.txt", desiredAccess: 0x80000000U, cancellationToken: token).ConfigureAwait(false);
                    byte[] unchanged = await client.ReadAsync(again, 4096, 0, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.SequenceEqual(payload, unchanged, "The refused writes changed nothing.");
                    await client.CloseAsync(again, cancellationToken: token).ConfigureAwait(false);
                },
                token).ConfigureAwait(false);
        }

        private static async Task DurableReconnectAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            byte[] payload = Encoding.UTF8.GetBytes("written before the loss");

            await RunServerAsync(
                builder =>
                {
                    builder.WithShareAuthorizer(authorizer);
                    builder.AddShare(ReadWriteShare, share => share.UseInMemoryFileSystem());
                },
                async port =>
                {
                    await using OpenCifsClientConnection client = await ConnectAsync(port, SmbDialect.Smb311, SecurityTestSupport.UserName, SecurityTestSupport.Password, token).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ReadWriteShare, token).ConfigureAwait(false);
                    OpenCifsClientOpenHandle durable = await client.OpenAsync(tree, "durable.txt", desiredAccess: 0xC0010000U, shareAccess: 0x7U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Batch, requestDurableHandle: true).ConfigureAwait(false);
                    TestAssertions.True(durable.IsDurable, "Setup: the server granted a durable handle.");
                    await client.WriteAsync(durable, payload, 0, token).ConfigureAwait(false);
                    await client.FlushAsync(durable, token).ConfigureAwait(false);
                    await client.SimulateTransportDisconnectAsync().ConfigureAwait(false);
                    await Task.Delay(200, token).ConfigureAwait(false);

                    authorizer.Answer(OpenCifsShareAuthorizationResult.ReadOnly);
                    await client.ConnectAndAuthenticateAsync(new OpenCifsClientCredential { UserName = SecurityTestSupport.UserName, UserDomain = SecurityTestSupport.UserDomain, Password = SecurityTestSupport.Password }, token).ConfigureAwait(false);
                    OpenCifsClientTreeHandle readOnly = await client.TreeConnectAsync(ReadWriteShare, token).ConfigureAwait(false);
                    OpenCifsClientOpenHandle reopened = await client.ReconnectDurableOpenAsync(readOnly, durable, token).ConfigureAwait(false);
                    byte[] access = await client.QueryInfoAsync(reopened, FileInformationClass.AccessInformation, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.Equal(0x00120089U, BitConverter.ToUInt32(access, 0), "The reconnected open keeps GENERIC_READ | GENERIC_WRITE | DELETE (0x0013019F) only as far as MaximalAccess 0x001200A9 allows.");
                    byte[] read = await client.ReadAsync(reopened, 4096, 0, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.SequenceEqual(payload, read, "READ through the reconnected open works.");
                    await ExpectAccessDeniedAsync(() => client.WriteAsync(reopened, payload, 0, token), "WRITE through an open reconnected on a read-only tree connect").ConfigureAwait(false);
                    await client.CloseAsync(reopened, cancellationToken: token).ConfigureAwait(false);
                },
                token).ConfigureAwait(false);
        }

        private static async Task GuestPerShareAsync(CancellationToken token)
        {
            OpenCifsServerInMemoryFileSystem store = new OpenCifsServerInMemoryFileSystem();
            byte[] payload = Encoding.UTF8.GetBytes("guest readable");

            await RunServerAsync(
                builder =>
                {
                    builder.WithGuestAccess(allowGuest: true, allowAnonymous: false, mapUnknownUsersToGuest: true);
                    builder.AddShare(ReadWriteShare, share => share.UseFileSystem(store));
                    builder.AddShare(NoGuestShare, share => share.UseFileSystem(store).WithAuthorizer(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous));
                },
                async port =>
                {
                    await using (OpenCifsClientConnection user = await ConnectAsync(port, SmbDialect.Smb311, SecurityTestSupport.UserName, SecurityTestSupport.Password, token).ConfigureAwait(false))
                    {
                        OpenCifsClientTreeHandle tree = await user.TreeConnectAsync(NoGuestShare, token).ConfigureAwait(false);
                        OpenCifsClientOpenHandle put = await user.OpenAsync(tree, "guest.txt", desiredAccess: 0xC0000000U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
                        await user.WriteAsync(put, payload, 0, token).ConfigureAwait(false);
                        await user.CloseAsync(put, cancellationToken: token).ConfigureAwait(false);
                    }

                    await using OpenCifsClientConnection guest = await ConnectAsync(port, SmbDialect.Smb311, "nobody", "anything", token).ConfigureAwait(false);
                    await ExpectAccessDeniedAsync(() => guest.TreeConnectAsync(NoGuestShare, token), "A guest's TREE_CONNECT to the share that denies guests").ConfigureAwait(false);
                    OpenCifsClientTreeHandle shared = await guest.TreeConnectAsync(ReadWriteShare, token).ConfigureAwait(false);
                    OpenCifsClientOpenHandle get = await guest.OpenAsync(shared, "guest.txt", desiredAccess: 0x80000000U, cancellationToken: token).ConfigureAwait(false);
                    byte[] read = await guest.ReadAsync(get, 4096, 0, cancellationToken: token).ConfigureAwait(false);
                    TestAssertions.SequenceEqual(payload, read, "A guest reads under the default policy.");
                    await guest.CloseAsync(get, cancellationToken: token).ConfigureAwait(false);
                    await ExpectAccessDeniedAsync(() => guest.OpenAsync(shared, "guest.txt", desiredAccess: 0x40000000U, cancellationToken: token), "A guest's write open under the default policy").ConfigureAwait(false);
                },
                token).ConfigureAwait(false);
        }
    }
}
