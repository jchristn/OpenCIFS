namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Which operations wait for a lease break ([MS-FSA] 2.1.4.12): a lease with write caching is exclusive and an
    /// operation that breaks it waits for the acknowledgment; a read-handle lease is shared, and an operation that does
    /// not take handle caching away (an overwriting open) breaks it without waiting, even while the lease is already
    /// breaking (smbtorture smb2.lease.breaking4).
    /// </summary>
    internal static class ComplianceLeaseBreakWaitCases
    {
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private static readonly TimeSpan NoWaitLimit = TimeSpan.FromSeconds(5);

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect == SmbDialect.Smb2002)
            {
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "Lease.OverwriteDoesNotWaitForReadHandleBreak", "An overwriting open of a file with a read-handle lease breaks the lease to none with SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED but completes without waiting for the acknowledgment, and a second one while the break is in progress does too ([MS-FSA] 2.1.4.12 case (READ_CACHING|HANDLE_CACHING), NeedToWait; [MS-SMB2] 3.3.4.7)",
                ComplianceCase.Ids("FEAT.LEASE.BREAK"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    Guid leaseKey = Guid.NewGuid();
                    ComplianceCreateContext request = dialect == SmbDialect.Smb21 ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle) : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle, Guid.Empty, 0, 0);
                    ComplianceMessage created = await tree.CreateAsync("lease-overwrite.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { request }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, created, "CREATE with a read-handle lease");
                    ComplianceCreateResponse first = ComplianceCreateResponse.Parse(created.Body);
                    ComplianceCreateContext? granted = first.FindContext("RqLs");
                    TestAssertions.True(granted != null, "The lease is granted.");
                    TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(granted!.Data, 16, "LeaseState"), "Read-handle caching is granted.");

                    ComplianceCreateResponse overwrite1 = await OverwriteWithoutWaitingAsync(peer, "First overwriting CREATE", token).ConfigureAwait(false);
                    ComplianceMessage notification = await ReceiveUnsolicitedAsync(tree.Connection, token).ConfigureAwait(false);
                    ComplianceAssert.StructureSize(44, notification, "Lease Break Notification");
                    TestAssertions.Equal(leaseKey, new Guid(notification.Body.AsSpan(8, 16)), "LeaseKey names the lease.");
                    TestAssertions.Equal(LeaseRead | LeaseHandle, ComplianceReader.U32(notification.Body, 24, "CurrentLeaseState"), "CurrentLeaseState is read-handle.");
                    TestAssertions.Equal(0U, ComplianceReader.U32(notification.Body, 28, "NewLeaseState"), "An overwrite breaks read and write caching, so the lease breaks to none.");
                    TestAssertions.Equal(1U, ComplianceReader.U32(notification.Body, 4, "Flags") & 0x01U, "The break of handle caching needs an acknowledgment.");

                    // The lease is still breaking: another overwrite neither waits nor sends a second break.
                    ComplianceCreateResponse overwrite2 = await OverwriteWithoutWaitingAsync(peer, "Second overwriting CREATE while the break is in progress", token).ConfigureAwait(false);

                    ComplianceMessage ack = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(leaseKey, 0), 36, "Lease Break Acknowledgment to none", token).ConfigureAwait(false);
                    TestAssertions.Equal(0U, ComplianceReader.U32(ack.Body, 24, "LeaseState"), "The lease is now none.");
                    await peer.CloseAsync(overwrite2, token).ConfigureAwait(false);
                    await peer.CloseAsync(overwrite1, token).ConfigureAwait(false);
                    await tree.CloseAsync(first, token).ConfigureAwait(false);
                }));

            return cases;
        }

        private static async Task<ComplianceCreateResponse> OverwriteWithoutWaitingAsync(ComplianceTreeContext peer, string because, CancellationToken token)
        {
            byte[] body = ComplianceRequests.Create("lease-overwrite.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOverwrite, ComplianceRequests.OptionNonDirectoryFile);
            ulong messageId = await peer.Connection.SendAsync(peer.Request(Smb2Command.Create, body), token).ConfigureAwait(false);

            // Waiting for the acknowledgment would take the whole break timeout; the response must come well before.
            ComplianceMessage response = await peer.Connection.ReceiveResponseAsync(messageId, token, NoWaitLimit).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, because);
            return ComplianceCreateResponse.Parse(response.Body);
        }

        private static async Task<ComplianceMessage> ReceiveUnsolicitedAsync(ComplianceConnection connection, CancellationToken token)
        {
            while (true)
            {
                ComplianceFrame frame = await connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    if (frame.Messages[index].Header.MessageId == UnsolicitedMessageId)
                    {
                        return frame.Messages[index];
                    }
                }
            }
        }
    }
}
