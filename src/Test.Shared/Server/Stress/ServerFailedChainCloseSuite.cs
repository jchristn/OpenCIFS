namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// A related CREATE, SET_INFO, CLOSE chain whose SET_INFO fails, as the Linux client sends for rmdir of a non-empty
    /// directory and for link(2). [MS-SMB2] 3.3.5.2.7.2 has the CLOSE take the SET_INFO's error, and the client then
    /// treats the open as closed, so the server must still close it: otherwise the open stays for the life of the
    /// session, and the directory or file can never be deleted (found by fsstress on a mount.cifs mount).
    /// </summary>
    internal static class ServerFailedChainCloseSuite
    {
        internal const string SuiteId = "Stress-FailedChainClose";

        private const ulong WildcardFileId = UInt64.MaxValue;

        private const byte InfoTypeFile = 1;

        private const byte FileLinkInformationClass = 11;

        private const byte FileDispositionInformationClass = 13;

        private static readonly TimeSpan _ReleaseLimit = TimeSpan.FromSeconds(10);

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server closes the open of a related chain whose SET_INFO failed",
                cases: new List<TestCaseDescriptor>
                {
                    Case("FailedRmdirChainClosesTheDirectory", "CREATE, SET_INFO FileDispositionInformation, CLOSE on a non-empty directory fails with STATUS_DIRECTORY_NOT_EMPTY, closes the directory, and it can be removed once emptied", FailedRmdirChainClosesTheDirectoryAsync),
                    Case("FailedLinkChainClosesTheFile", "CREATE, SET_INFO FileLinkInformation, CLOSE that the server declines closes the file, so a later delete removes it", FailedLinkChainClosesTheFileAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> execute)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: execute);
        }

        private static Task<StressServer> StartAsync(CancellationToken token)
        {
            return StressServer.StartAsync(
                options =>
                {
                    options.RequireSigning = false;
                    options.RequireEncryptionForSmb3 = false;
                },
                token);
        }

        private static async Task FailedRmdirChainClosesTheDirectoryAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            await using RawSmbPeer peer = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse folder = await peer.OpenAsync("full", token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(folder, token).ConfigureAwait(false), "CLOSE of the directory");
            ComplianceCreateResponse child = await peer.OpenAsync("full\\child.txt", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(child, token).ConfigureAwait(false), "CLOSE of the child");

            List<ComplianceMessage> responses = await DeleteChainAsync(peer, "full", ComplianceRequests.OptionDirectoryFile, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, responses[0], "CREATE of the directory with DELETE access");
            ComplianceAssert.Error(NtStatus.DirectoryNotEmpty, responses[1], SmbDialect.Smb311, "SET_INFO FileDispositionInformation on a non-empty directory ([MS-FSA] 2.1.5.15.3)");
            ComplianceAssert.Error(NtStatus.DirectoryNotEmpty, responses[2], SmbDialect.Smb311, "The related CLOSE takes the SET_INFO's status ([MS-SMB2] 3.3.5.2.7.2)");
            await AssertNoOpenAsync(server, "After the failed rmdir chain", token).ConfigureAwait(false);

            List<ComplianceMessage> childDelete = await DeleteChainAsync(peer, "full\\child.txt", ComplianceRequests.OptionNonDirectoryFile, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, childDelete[1], "SET_INFO FileDispositionInformation on the child");
            ComplianceAssert.Status(NtStatus.Success, childDelete[2], "CLOSE of the child");
            List<ComplianceMessage> folderDelete = await DeleteChainAsync(peer, "full", ComplianceRequests.OptionDirectoryFile, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, folderDelete[1], "SET_INFO FileDispositionInformation on the now-empty directory");
            ComplianceAssert.Status(NtStatus.Success, folderDelete[2], "CLOSE of the directory deletes it");
            TestAssertions.False(Directory.Exists(Path.Combine(server.SharePath, "full")), "The directory is gone from storage once its last open closed ([MS-FSA] 2.1.5.4).");
            await peer.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the directory was removed", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static async Task FailedLinkChainClosesTheFileAsync(CancellationToken token)
        {
            await using StressServer server = await StartAsync(token).ConfigureAwait(false);
            await using RawSmbPeer peer = await RawSmbPeer.ConnectAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse file = await peer.OpenAsync("source.txt", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(file, token).ConfigureAwait(false), "CLOSE of the file");

            byte[] linkName = Encoding.Unicode.GetBytes("target.txt");
            byte[] linkInformation = new byte[20 + linkName.Length];
            BitConverter.GetBytes((uint)linkName.Length).CopyTo(linkInformation, 16);
            Buffer.BlockCopy(linkName, 0, linkInformation, 20, linkName.Length);

            List<ComplianceRequest> chain = new List<ComplianceRequest>
            {
                peer.Request(Smb2Command.Create, ComplianceRequests.Create("source.txt", ComplianceRequests.FileReadAttributes | ComplianceRequests.FileWriteAttributes, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile)),
                peer.Request(Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoTypeFile, FileLinkInformationClass, WildcardFileId, WildcardFileId, linkInformation)),
                peer.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
            };
            List<ComplianceMessage> responses = await ExchangeChainAsync(peer, chain, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, responses[0], "CREATE of the link source");

            if (responses[1].Status == NtStatus.Success)
            {
                // A storage that supports hard links made the link; the chain then has no failure to test.
                ComplianceAssert.Status(NtStatus.Success, responses[2], "CLOSE after a link that succeeded");
            }
            else
            {
                ComplianceAssert.Error(responses[1].Status, responses[2], SmbDialect.Smb311, "The related CLOSE takes the SET_INFO's status ([MS-SMB2] 3.3.5.2.7.2)");
            }

            await AssertNoOpenAsync(server, "After the link chain", token).ConfigureAwait(false);
            List<ComplianceMessage> delete = await DeleteChainAsync(peer, "source.txt", ComplianceRequests.OptionNonDirectoryFile, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, delete[2], "CLOSE of the deleted file");
            TestAssertions.False(File.Exists(Path.Combine(server.SharePath, "source.txt")), "The file is gone from storage once its last open closed.");
            await peer.DisposeAsync().ConfigureAwait(false);
            await server.AssertReleasedAsync(_ReleaseLimit, "After the file was deleted", token).ConfigureAwait(false);
            server.AssertNoListenerExceptions();
        }

        private static Task<List<ComplianceMessage>> DeleteChainAsync(RawSmbPeer peer, string name, uint options, CancellationToken token)
        {
            List<ComplianceRequest> chain = new List<ComplianceRequest>
            {
                peer.Request(Smb2Command.Create, ComplianceRequests.Create(name, ComplianceRequests.Delete | ComplianceRequests.FileReadAttributes, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, options)),
                peer.Request(Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoTypeFile, FileDispositionInformationClass, WildcardFileId, WildcardFileId, new byte[] { 1 })),
                peer.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
            };

            return ExchangeChainAsync(peer, chain, token);
        }

        private static async Task<List<ComplianceMessage>> ExchangeChainAsync(RawSmbPeer peer, List<ComplianceRequest> chain, CancellationToken token)
        {
            IReadOnlyList<ulong> ids = await peer.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
            Dictionary<ulong, ComplianceMessage> received = new Dictionary<ulong, ComplianceMessage>();

            while (received.Count < ids.Count)
            {
                ComplianceFrame frame = await peer.Connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    ComplianceMessage message = frame.Messages[index];

                    if (!(message.Status == NtStatus.Pending && message.Header.IsAsync))
                    {
                        received[message.Header.MessageId] = message;
                    }
                }
            }

            List<ComplianceMessage> ordered = new List<ComplianceMessage>();

            for (int index = 0; index < ids.Count; index++)
            {
                ordered.Add(received[ids[index]]);
            }

            return ordered;
        }

        private static async Task AssertNoOpenAsync(StressServer server, string because, CancellationToken token)
        {
            DateTime deadline = DateTime.UtcNow + _ReleaseLimit;

            while (server.OpenCount != 0 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, token).ConfigureAwait(false);
            }

            TestAssertions.Equal(0L, server.OpenCount, because + ", the server holds no open ([MS-SMB2] 3.3.5.2.7.2): " + server.Describe());
        }
    }
}
