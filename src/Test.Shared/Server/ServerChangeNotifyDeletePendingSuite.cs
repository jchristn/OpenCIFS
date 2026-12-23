namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// CHANGE_NOTIFY on a directory that is, or becomes, delete-pending ([MS-FSA] 2.1.5.11, 2.1.5.15.3, 2.1.5.1.2,
    /// 2.1.1.6 ChangeNotifyDirectoryMarkedDeleted), over two connections to one server. smbtorture's
    /// <c>smb2.notify.rmdir3</c> sends the CHANGE_NOTIFY on one connection and, without waiting, sets the disposition
    /// on another; a server that sees the requests in the other order must still complete the CHANGE_NOTIFY with
    /// STATUS_DELETE_PENDING, and must never send that final response before the interim one ([MS-SMB2] 3.3.4.2).
    /// </summary>
    internal static class ServerChangeNotifyDeletePendingSuite
    {
        internal const string SuiteId = "Server-ChangeNotifyDeletePending";

        private const byte InfoTypeFile = 1;

        private const byte FileDispositionInformationClass = 13;

        private const uint FileNotifyChangeName = 0x00000003;

        private const int RaceIterations = 200;

        private static readonly TimeSpan _ResponseLimit = TimeSpan.FromSeconds(10);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "CHANGE_NOTIFY completes with STATUS_DELETE_PENDING on a delete-pending directory, whatever the order of the connections",
                cases: new List<TestCaseDescriptor>
                {
                    Case("AfterDispositionOnAnotherConnection", "A CHANGE_NOTIFY that arrives after another connection set FileDispositionInformation on the directory completes at once with STATUS_DELETE_PENDING ([MS-FSA] 2.1.5.11, 2.1.5.15.3)", AfterDispositionAsync),
                    Case("AfterDeleteOnCloseCloseOnAnotherConnection", "A CHANGE_NOTIFY that arrives after another connection closed a FILE_DELETE_ON_CLOSE open of the directory completes at once with STATUS_DELETE_PENDING ([MS-FSA] 2.1.5.5, 2.1.5.11)", AfterDeleteOnCloseAsync),
                    Case("OnDeleteOnCloseOpen", "A CHANGE_NOTIFY on a directory open created with FILE_DELETE_ON_CLOSE completes at once with STATUS_DELETE_PENDING ([MS-FSA] 2.1.5.1.2, 2.1.5.11)", OnDeleteOnCloseOpenAsync),
                    Case("SetterStaysMarked", "The open that set the disposition stays marked after it clears it again, so its CHANGE_NOTIFY completes with STATUS_DELETE_PENDING; another open's CHANGE_NOTIFY waits, and its CLOSE completes it with STATUS_NOTIFY_CLEANUP ([MS-FSA] 2.1.1.6, 2.1.5.5)", SetterStaysMarkedAsync),
                    Case("RacingDisposition", "A CHANGE_NOTIFY and another connection's FileDispositionInformation sent at the same moment, 200 times: the CHANGE_NOTIFY always completes with STATUS_DELETE_PENDING, and an interim response, when sent, comes first ([MS-SMB2] 3.3.4.2)", RacingDispositionAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> execute)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: execute);
        }

        private static async Task AfterDispositionAsync(CancellationToken token)
        {
            await using ComplianceTreeContext watcher = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb302, token).ConfigureAwait(false);
            await using ComplianceTreeContext deleter = await watcher.OpenPeerAsync(token).ConfigureAwait(false);
            ComplianceCreateResponse watched = await CreateDirectoryAsync(watcher, "rmd", token).ConfigureAwait(false);
            ComplianceCreateResponse deleting = await OpenForDeleteAsync(deleter, "rmd", 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await SetDispositionAsync(deleter, deleting, true, token).ConfigureAwait(false), "SET_INFO FileDispositionInformation TRUE");

            ComplianceMessage first = await NotifyFirstResponseAsync(watcher, watched, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.DeletePending, first, "CHANGE_NOTIFY after the disposition was set, first response");

            ComplianceAssert.Status(NtStatus.Success, await deleter.CloseAsync(deleting, token).ConfigureAwait(false), "CLOSE of the deleting open");
            ComplianceAssert.Status(NtStatus.Success, await watcher.CloseAsync(watched, token).ConfigureAwait(false), "CLOSE of the watched open");
            await ExpectGoneAsync(watcher, "rmd", token).ConfigureAwait(false);
        }

        private static async Task AfterDeleteOnCloseAsync(CancellationToken token)
        {
            await using ComplianceTreeContext watcher = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb302, token).ConfigureAwait(false);
            await using ComplianceTreeContext deleter = await watcher.OpenPeerAsync(token).ConfigureAwait(false);
            ComplianceCreateResponse watched = await CreateDirectoryAsync(watcher, "rmd", token).ConfigureAwait(false);
            ComplianceCreateResponse deleting = await OpenForDeleteAsync(deleter, "rmd", ComplianceRequests.OptionDeleteOnClose, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await deleter.CloseAsync(deleting, token).ConfigureAwait(false), "CLOSE of the FILE_DELETE_ON_CLOSE open");

            ComplianceMessage first = await NotifyFirstResponseAsync(watcher, watched, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.DeletePending, first, "CHANGE_NOTIFY after the delete-on-close open was closed, first response");

            ComplianceAssert.Status(NtStatus.Success, await watcher.CloseAsync(watched, token).ConfigureAwait(false), "CLOSE of the watched open");
            await ExpectGoneAsync(watcher, "rmd", token).ConfigureAwait(false);
        }

        private static async Task OnDeleteOnCloseOpenAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse created = await CreateDirectoryAsync(tree, "doc", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(created, token).ConfigureAwait(false), "CLOSE");
            ComplianceMessage open = await tree.CreateAsync("doc", token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, open, "CREATE with FILE_DELETE_ON_CLOSE");
            ComplianceCreateResponse deleteOnClose = ComplianceCreateResponse.Parse(open.Body);

            ComplianceMessage first = await NotifyFirstResponseAsync(tree, deleteOnClose, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.DeletePending, first, "CHANGE_NOTIFY on the FILE_DELETE_ON_CLOSE open, first response");

            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(deleteOnClose, token).ConfigureAwait(false), "CLOSE");
            await ExpectGoneAsync(tree, "doc", token).ConfigureAwait(false);
        }

        private static async Task SetterStaysMarkedAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
            ComplianceCreateResponse setter = await CreateDirectoryAsync(tree, "undo", token).ConfigureAwait(false);
            ComplianceCreateResponse other = await OpenForDeleteAsync(peer, "undo", 0, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await SetDispositionAsync(tree, setter, true, token).ConfigureAwait(false), "SET_INFO FileDispositionInformation TRUE");
            ComplianceAssert.Status(NtStatus.Success, await SetDispositionAsync(tree, setter, false, token).ConfigureAwait(false), "SET_INFO FileDispositionInformation FALSE");

            ComplianceMessage setterFirst = await NotifyFirstResponseAsync(tree, setter, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.DeletePending, setterFirst, "CHANGE_NOTIFY on the open that set and cleared the disposition");

            ulong otherNotify = await SendNotifyAsync(peer, other, token).ConfigureAwait(false);
            ComplianceMessage interim = await peer.Connection.ReceiveResponseAsync(otherNotify, token, _ResponseLimit, returnInterim: true).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Pending, interim, "CHANGE_NOTIFY on another open once the directory is no longer delete-pending");

            ComplianceRequest close = peer.Request(Smb2Command.Close, ComplianceRequests.Close(other.PersistentFileId, other.VolatileFileId, 0));
            ulong closeId = await peer.Connection.SendAsync(close, token).ConfigureAwait(false);
            ComplianceMessage cleanup = await peer.Connection.ReceiveResponseAsync(otherNotify, token, _ResponseLimit).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.NotifyCleanup, cleanup, "CLOSE completes the pending CHANGE_NOTIFY ([MS-FSA] 2.1.5.5)");
            ComplianceAssert.Status(NtStatus.Success, await peer.Connection.ReceiveResponseAsync(closeId, token, _ResponseLimit).ConfigureAwait(false), "CLOSE");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(setter, token).ConfigureAwait(false), "CLOSE of the setter");

            ComplianceMessage stillThere = await tree.CreateAsync("undo", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, stillThere, "The directory whose disposition was cleared still exists");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(ComplianceCreateResponse.Parse(stillThere.Body), token).ConfigureAwait(false), "CLOSE");
        }

        private static async Task RacingDispositionAsync(CancellationToken token)
        {
            await using ComplianceTreeContext watcher = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb2002, token).ConfigureAwait(false);
            await using ComplianceTreeContext deleter = await watcher.OpenPeerAsync(token).ConfigureAwait(false);
            int interimFirst = 0;
            int finalOnly = 0;

            for (int iteration = 0; iteration < RaceIterations; iteration++)
            {
                token.ThrowIfCancellationRequested();
                string name = "race" + iteration;
                ComplianceCreateResponse watched = await CreateDirectoryAsync(watcher, name, token).ConfigureAwait(false);
                ComplianceCreateResponse deleting = await OpenForDeleteAsync(deleter, name, 0, token).ConfigureAwait(false);

                // Both requests leave at once; the server may handle them in either order.
                Task<ulong> notifySent = SendNotifyAsync(watcher, watched, token);
                Task<ComplianceMessage> dispositionSet = SetDispositionAsync(deleter, deleting, true, token);
                ulong notifyId = await notifySent.ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, await dispositionSet.ConfigureAwait(false), "SET_INFO FileDispositionInformation TRUE, iteration " + iteration);

                ComplianceMessage first = await watcher.Connection.ReceiveResponseAsync(notifyId, token, _ResponseLimit, returnInterim: true).ConfigureAwait(false);
                ComplianceMessage final = first;

                if (first.Status == NtStatus.Pending && first.Header.IsAsync)
                {
                    interimFirst++;
                    final = await watcher.Connection.ReceiveResponseAsync(notifyId, token, _ResponseLimit).ConfigureAwait(false);
                }
                else
                {
                    finalOnly++;
                }

                ComplianceAssert.Status(NtStatus.DeletePending, final, "CHANGE_NOTIFY final response, iteration " + iteration);

                // A final response sent before its interim one would leave that interim response behind it; the CLOSE
                // response comes after anything the server sent for the CHANGE_NOTIFY.
                List<ComplianceMessage> others = new List<ComplianceMessage>();
                ulong closeId = await watcher.Connection.SendAsync(watcher.Request(Smb2Command.Close, ComplianceRequests.Close(watched.PersistentFileId, watched.VolatileFileId, 0)), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, await watcher.Connection.ReceiveResponseAsync(closeId, token, _ResponseLimit, others).ConfigureAwait(false), "CLOSE of the watched open, iteration " + iteration);

                foreach (ComplianceMessage other in others)
                {
                    TestAssertions.False(other.Header.MessageId == notifyId, "No response for the CHANGE_NOTIFY follows its final response, iteration " + iteration + " (status 0x" + ((uint)other.Status).ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + ").");
                }

                ComplianceAssert.Status(NtStatus.Success, await deleter.CloseAsync(deleting, token).ConfigureAwait(false), "CLOSE of the deleting open, iteration " + iteration);
            }

            TestAssertions.Equal(RaceIterations, interimFirst + finalOnly, "Every iteration completed (" + interimFirst + " with an interim response first, " + finalOnly + " completed at once).");
        }

        private static async Task<ComplianceCreateResponse> CreateDirectoryAsync(ComplianceTreeContext tree, string name, CancellationToken token)
        {
            ComplianceMessage response = await tree.CreateAsync(name, token, ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionCreate, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Setup: CREATE directory '" + name + "'");
            return ComplianceCreateResponse.Parse(response.Body);
        }

        private static async Task<ComplianceCreateResponse> OpenForDeleteAsync(ComplianceTreeContext tree, string name, uint extraOptions, CancellationToken token)
        {
            ComplianceMessage response = await tree.CreateAsync(name, token, ComplianceRequests.GenericAll | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile | extraOptions).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Setup: open '" + name + "' for delete");
            return ComplianceCreateResponse.Parse(response.Body);
        }

        private static Task<ComplianceMessage> SetDispositionAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, bool deletePending, CancellationToken token)
        {
            byte[] buffer = new byte[] { deletePending ? (byte)1 : (byte)0 };
            return tree.ExchangeAsync(Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoTypeFile, FileDispositionInformationClass, open.PersistentFileId, open.VolatileFileId, buffer), token);
        }

        private static Task<ulong> SendNotifyAsync(ComplianceTreeContext tree, ComplianceCreateResponse directory, CancellationToken token)
        {
            ComplianceRequest notify = tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(directory.PersistentFileId, directory.VolatileFileId, 0, 1000, FileNotifyChangeName));
            return tree.Connection.SendAsync(notify, token);
        }

        private static async Task<ComplianceMessage> NotifyFirstResponseAsync(ComplianceTreeContext tree, ComplianceCreateResponse directory, CancellationToken token)
        {
            ulong messageId = await SendNotifyAsync(tree, directory, token).ConfigureAwait(false);
            return await tree.Connection.ReceiveResponseAsync(messageId, token, _ResponseLimit, returnInterim: true).ConfigureAwait(false);
        }

        private static async Task ExpectGoneAsync(ComplianceTreeContext tree, string name, CancellationToken token)
        {
            ComplianceMessage response = await tree.CreateAsync(name, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.ObjectNameNotFound, response, "The directory is gone after its last open closed");
        }
    }
}
