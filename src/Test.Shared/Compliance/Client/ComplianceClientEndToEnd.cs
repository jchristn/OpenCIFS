namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// End-to-end client scenarios that need a second client or a lost transport: oplock and lease breaks
    /// ([MS-SMB2] 3.2.5.19), a change notification completed by another client's change (3.2.4.18, 3.2.5.16), and durable
    /// reconnect (3.2.4.4). Each runs against any server: the in-process OpenCIFS server or Samba in Docker.
    /// </summary>
    internal static class ComplianceClientEndToEnd
    {
        private const uint GenericReadWrite = 0xC0000000U;
        private const uint GenericRead = 0x80000000U;
        private const uint ReadWriteDelete = 0xC0010000U;
        private const uint ShareAll = 0x00000007U;
        private const uint DirectoryAccess = 0x00100081U;
        private static readonly TimeSpan BreakTimeout = TimeSpan.FromSeconds(15);

        /// <summary>
        /// [MS-SMB2] 3.2.5.19.1 and 3.2.5.19.3: a Batch oplock holder that receives SMB2 OPLOCK_BREAK notification
        /// acknowledges it with the new level and FileId, and the other client's conflicting CREATE then completes.
        /// </summary>
        internal static async Task OplockBreakAsync(SmbDialect dialect, int port, string shareName, CancellationToken token)
        {
            string name = Name("oplock");
            await using OpenCifsClientConnection holder = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            await using OpenCifsClientConnection breaker = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle holderTree = await holder.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle breakerTree = await breaker.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle held = await holder.OpenAsync(holderTree, name, desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);
            TestAssertions.Equal(Smb2OplockLevel.Batch, held.OplockLevel, "The first open is granted the Batch oplock it asked for.");
            await holder.WriteAsync(held, new byte[] { 1, 2, 3, 4 }, 0, token).ConfigureAwait(false);

            using CancellationTokenSource breakTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            breakTimeout.CancelAfter(BreakTimeout);
            Task<OpenCifsClientOplockBreakNotification> breakTask = holder.WaitForOplockBreakAsync(breakTimeout.Token);
            await Task.Delay(100, token).ConfigureAwait(false);
            Task<OpenCifsClientOpenHandle> conflicting = breaker.OpenAsync(breakerTree, name, desiredAccess: GenericRead, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.Open, cancellationToken: breakTimeout.Token);
            OpenCifsClientOplockBreakNotification notification = await breakTask.ConfigureAwait(false);
            OpenCifsClientOpenHandle second = await conflicting.ConfigureAwait(false);

            TestAssertions.Equal(held.PersistentFileId, notification.PersistentFileId, "[MS-SMB2] 3.2.5.19.1: the notification names the open by FileId.");
            TestAssertions.Equal(Smb2OplockLevel.Batch, notification.PreviousOplockLevel, "The break starts from the Batch oplock.");
            TestAssertions.True(notification.NewOplockLevel == Smb2OplockLevel.LevelII || notification.NewOplockLevel == Smb2OplockLevel.None, "The break goes to Level II or None; got " + notification.NewOplockLevel + ".");
            TestAssertions.True(notification.WasAcknowledged, "[MS-SMB2] 3.2.5.19.1: the client MUST acknowledge a break from Batch.");
            TestAssertions.Equal(notification.NewOplockLevel, held.OplockLevel, "[MS-SMB2] 3.2.5.19.3: Open.OplockLevel takes the acknowledged level.");

            await breaker.CloseAsync(second, cancellationToken: token).ConfigureAwait(false);
            await holder.CloseAsync(held, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(holder, holderTree, name, token).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.19.2 and 3.2.5.19.4: a lease holder that receives SMB2 Lease Break Notification with
        /// SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED acknowledges with the LeaseKey and the new state; the other
        /// client's write open then completes.
        /// </summary>
        internal static async Task LeaseBreakAsync(SmbDialect dialect, int port, string shareName, CancellationToken token)
        {
            string name = Name("lease");
            Smb2LeaseState full = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching;
            byte[] leaseKey = Guid.NewGuid().ToByteArray();
            await using OpenCifsClientConnection holder = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            await using OpenCifsClientConnection breaker = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle holderTree = await holder.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle breakerTree = await breaker.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle held = await holder.OpenAsync(holderTree, name, desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Lease, requestedLeaseState: full, leaseKey: leaseKey).ConfigureAwait(false);
            TestAssertions.Equal(Smb2OplockLevel.Lease, held.OplockLevel, "[MS-SMB2] 3.2.5.7: the open is granted a lease.");
            TestAssertions.SequenceEqual(leaseKey, held.LeaseKey, "[MS-SMB2] 3.2.5.7.4: the granted lease carries the requested LeaseKey.");
            TestAssertions.True((held.LeaseState & Smb2LeaseState.WriteCaching) != 0, "The first open holds a write-caching lease; got " + held.LeaseState + ".");

            using CancellationTokenSource breakTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            breakTimeout.CancelAfter(BreakTimeout);
            Task<OpenCifsClientLeaseBreakNotification> breakTask = holder.WaitForLeaseBreakAsync(breakTimeout.Token);
            await Task.Delay(100, token).ConfigureAwait(false);
            Task<OpenCifsClientOpenHandle> conflicting = breaker.OpenAsync(breakerTree, name, desiredAccess: GenericReadWrite, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.Open, cancellationToken: breakTimeout.Token);
            OpenCifsClientLeaseBreakNotification notification = await breakTask.ConfigureAwait(false);
            OpenCifsClientOpenHandle second = await conflicting.ConfigureAwait(false);

            TestAssertions.True((notification.PreviousLeaseState & Smb2LeaseState.WriteCaching) != 0, "The break starts from the write-caching lease.");
            TestAssertions.Equal(Smb2LeaseState.None, notification.NewLeaseState & Smb2LeaseState.WriteCaching, "The break removes write caching.");
            TestAssertions.True(notification.WasAcknowledged, "[MS-SMB2] 3.2.5.19.2: a break from a write-caching lease requires an acknowledgment, and the client sends it.");
            TestAssertions.Equal(notification.NewLeaseState, held.LeaseState, "[MS-SMB2] 3.2.5.19.4: the lease takes the acknowledged state.");

            await breaker.CloseAsync(second, cancellationToken: token).ConfigureAwait(false);
            await holder.CloseAsync(held, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(holder, holderTree, name, token).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.18 and 3.2.5.16: CHANGE_NOTIFY goes asynchronous and completes when another client creates
        /// a file in the watched directory, with a FILE_NOTIFY_INFORMATION entry naming it.
        /// </summary>
        internal static async Task ChangeNotifyAsync(SmbDialect dialect, int port, string shareName, CancellationToken token)
        {
            string name = Name("notify");
            await using OpenCifsClientConnection watcher = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            await using OpenCifsClientConnection actor = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle watcherTree = await watcher.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle actorTree = await actor.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle root = await watcher.OpenAsync(watcherTree, string.Empty, desiredAccess: DirectoryAccess, shareAccess: ShareAll, fileAttributes: FileAttributes.Directory, createDisposition: Smb2CreateDisposition.Open, createOptions: Smb2CreateOptions.DirectoryFile, cancellationToken: token).ConfigureAwait(false);

            using CancellationTokenSource notifyTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            notifyTimeout.CancelAfter(BreakTimeout);
            Task<FileNotifyInformation[]> notify = watcher.ChangeNotifyAsync(root, FileNotifyChangeFilter.FileName, cancellationToken: notifyTimeout.Token);
            await Task.Delay(300, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle created = await actor.OpenAsync(actorTree, name, desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.Create, cancellationToken: token).ConfigureAwait(false);
            await actor.CloseAsync(created, cancellationToken: token).ConfigureAwait(false);
            FileNotifyInformation[] changes = await notify.ConfigureAwait(false);

            bool named = false;

            foreach (FileNotifyInformation change in changes)
            {
                named |= string.Equals(change.FileName, name, StringComparison.OrdinalIgnoreCase) && change.Action == FileNotifyAction.Added;
            }

            TestAssertions.True(named, "[MS-SMB2] 3.2.5.16: the notification reports FILE_ACTION_ADDED for " + name + "; got " + changes.Length + " entries.");
            await watcher.CloseAsync(root, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(actor, actorTree, name, token).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.4 and 3.2.4.3.5: after the transport is lost, a new connection and session reopen the
        /// durable handle with SMB2_CREATE_DURABLE_HANDLE_RECONNECT (2.x) or _V2 with the same CreateGuid (3.x), and the
        /// data written before the loss reads back.
        /// </summary>
        internal static async Task DurableReconnectAsync(SmbDialect dialect, int port, string shareName, CancellationToken token)
        {
            string name = Name("durable");
            byte[] data = new byte[] { 0x44, 0x55, 0x52, 0x41, 0x42, 0x4C, 0x45 };
            await using OpenCifsClientConnection client = await ConnectAsync(dialect, port, token).ConfigureAwait(false);
            OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle durable = await client.OpenAsync(tree, name, desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Batch, requestDurableHandle: true).ConfigureAwait(false);
            TestAssertions.True(durable.IsDurable, "[MS-SMB2] 3.2.5.7: the server granted the durable handle.");
            TestAssertions.Equal(dialect >= SmbDialect.Smb30, durable.UsesDurableHandleV2, "[MS-SMB2] 3.2.4.3.5: durable v2 exactly on SMB 3.x.");
            await client.WriteAsync(durable, data, 0, token).ConfigureAwait(false);
            await client.FlushAsync(durable, token).ConfigureAwait(false);

            await client.SimulateTransportDisconnectAsync().ConfigureAwait(false);
            TestAssertions.False(client.IsConnected, "The transport is gone.");
            TestAssertions.True(durable.CanReconnectDurably, "[MS-SMB2] 3.2.7.1: a durable open survives the loss of its connection.");
            await Task.Delay(200, token).ConfigureAwait(false);

            await client.ConnectAndAuthenticateAsync(ComplianceClientSupport.Credential(), token).ConfigureAwait(false);
            TestAssertions.Equal<SmbDialect?>(dialect, client.Session.NegotiatedDialect, "The reconnect negotiates the pinned dialect again.");
            OpenCifsClientTreeHandle secondTree = await client.TreeConnectAsync(shareName, token).ConfigureAwait(false);
            OpenCifsClientOpenHandle reopened = await client.ReconnectDurableOpenAsync(secondTree, durable, token).ConfigureAwait(false);
            TestAssertions.Equal(durable.PersistentFileId, reopened.PersistentFileId, "[MS-SMB2] 3.2.5.7: the reconnected open keeps its persistent FileId.");
            byte[] readBack = await client.ReadAsync(reopened, (uint)data.Length, 0, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.SequenceEqual(data, readBack, "The reconnected open reads the data written before the loss.");
            await client.CloseAsync(reopened, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(client, secondTree, name, token).ConfigureAwait(false);
        }

        private static Task<OpenCifsClientConnection> ConnectAsync(SmbDialect dialect, int port, CancellationToken token)
        {
            return ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, port, requireSigning: true, preferEncryption: false), token);
        }

        private static async Task DeleteAsync(OpenCifsClientConnection client, OpenCifsClientTreeHandle tree, string name, CancellationToken token)
        {
            OpenCifsClientOpenHandle handle = await client.OpenAsync(tree, name, desiredAccess: 0x00010000U | GenericRead, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.Open, cancellationToken: token).ConfigureAwait(false);
            await client.SetDeletePendingAsync(handle, true, token).ConfigureAwait(false);
            await client.CloseAsync(handle, cancellationToken: token).ConfigureAwait(false);
        }

        private static string Name(string kind)
        {
            return "comp-cli-" + kind + "-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".bin";
        }
    }
}
