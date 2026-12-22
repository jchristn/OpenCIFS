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
    /// How a CANCEL is matched to the request it targets ([MS-SMB2] 3.3.5.16): a synchronous CANCEL by MessageId, an
    /// asynchronous one by AsyncId. Pins the server side of the smbtorture 4.17 notify hangs below 3.1.1, where the
    /// client sends a synchronous CANCEL with MessageId 0 (docs/conformance.md, "Notify hangs below 3.1.1").
    /// </summary>
    internal static class ComplianceCancelMatchingCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Cancel.SyncUnmatchedMessageIdLeavesNotifyPending", "A synchronous CANCEL whose MessageId matches no request (MessageId 0, as smbtorture 4.17 sends below AES-GMAC signing) gets no response, does not complete the pending CHANGE_NOTIFY and keeps the connection; a CANCEL by the notify's AsyncId then completes it with STATUS_CANCELLED ([MS-SMB2] 3.3.5.16)",
                    ComplianceCase.Ids("CMD.CANCEL", "STATUS.CHANGE_NOTIFY.CANCELLED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("cancel-unmatched", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 1, 1000, 0x00000003U)), token).ConfigureAwait(false);

                        // The smbtorture wire form: SMB2_FLAGS_ASYNC_COMMAND clear, MessageId 0, CreditCharge 0, sent
                        // right behind the CHANGE_NOTIFY and before its interim response.
                        ComplianceRequest unmatched = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        unmatched.MessageId = 0;
                        unmatched.CreditCharge = 0;
                        unmatched.CreditRequest = 0;
                        await tree.Connection.SendAsync(unmatched, token).ConfigureAwait(false);

                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "Interim response of the CHANGE_NOTIFY");

                        bool silent = await IsSilentAsync(tree.Connection, token).ConfigureAwait(false);
                        TestAssertions.True(silent, "Nothing answers the unmatched CANCEL, the CHANGE_NOTIFY stays pending and the connection stays open.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "ECHO after the unmatched CANCEL (the connection is kept)", token).ConfigureAwait(false);

                        ComplianceRequest byAsyncId = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        byAsyncId.AsyncId = interim.Header.AsyncId;
                        byAsyncId.MessageId = 0;
                        byAsyncId.CreditCharge = 0;
                        byAsyncId.CreditRequest = 0;
                        await tree.Connection.SendAsync(byAsyncId, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.Cancelled, await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false), dialect, "The CHANGE_NOTIFY canceled by its AsyncId");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
            };

            return cases;
        }

        private static async Task<bool> IsSilentAsync(ComplianceConnection connection, CancellationToken token)
        {
            try
            {
                // A frame (any response) or null (the server closed the connection) both mean it was not silent.
                await connection.TryReceiveFrameAsync(token, TimeSpan.FromMilliseconds(750)).ConfigureAwait(false);
                return false;
            }
            catch (TimeoutException)
            {
                return true;
            }
        }
    }
}
