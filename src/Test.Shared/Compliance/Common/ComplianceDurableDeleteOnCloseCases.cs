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
    /// A durable open created with FILE_DELETE_ON_CLOSE keeps that option while it is detached: a break that releases
    /// the detached open closes it, and so does a CLOSE after a reconnect, and either close deletes the file
    /// ([MS-SMB2] 3.3.4.6, 3.3.5.9.7, 3.3.7.1; [MS-FSA] 2.1.5.5). smbtorture smb2.durable-open.delete_on_close1/2.
    /// </summary>
    internal static class ComplianceDurableDeleteOnCloseCases
    {
        private const uint FileCreated = 2;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Durable.DeleteOnCloseReleasedByBreak", "A detached durable open with FILE_DELETE_ON_CLOSE that a conflicting open's oplock break releases is closed, so the file is deleted and the conflicting open creates a new, empty file ([MS-SMB2] 3.3.4.6, 3.3.7.1; [MS-FSA] 2.1.5.5)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            ComplianceCreateResponse open = await CreateDurableDeleteOnCloseAsync(tree, "durable-doc1.dat", token).ConfigureAwait(false);
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);

                            peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                            ComplianceMessage reopened = await peer.CreateAsync("durable-doc1.dat", token, shareAccess: 0, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose, oplock: ComplianceRequests.OplockBatch).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reopened, "Conflicting CREATE from a new client");
                            ComplianceCreateResponse created = ComplianceCreateResponse.Parse(reopened.Body);
                            TestAssertions.Equal(FileCreated, created.CreateAction, "The released delete-on-close open deleted the file, so it is created anew.");
                            TestAssertions.Equal(0UL, created.EndOfFile, "The new file is empty.");
                            await peer.CloseAsync(created, token).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    }),
                ComplianceCase.Create(dialect, "Durable.DeleteOnCloseAfterReconnect", "A durable open with FILE_DELETE_ON_CLOSE reclaimed with DHnC still deletes the file when it is closed ([MS-SMB2] 3.3.5.9.7 reattaches the existing open; [MS-FSA] 2.1.5.5)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            ComplianceCreateResponse open = await CreateDurableDeleteOnCloseAsync(tree, "durable-doc2.dat", token).ConfigureAwait(false);
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);

                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            ComplianceMessage reconnect = await peer.CreateAsync("durable-doc2.dat", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC reconnect");
                            ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                            TestAssertions.Equal(1UL, reclaimed.EndOfFile, "The reconnect reclaims the open of the one-byte file.");
                            ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(reclaimed, token).ConfigureAwait(false), "CLOSE of the reclaimed delete-on-close open");

                            ComplianceMessage gone = await peer.CreateAsync("durable-doc2.dat", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, gone, dialect, "The file is deleted by the CLOSE");
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    }),
            };

            return cases;
        }

        private static async Task<ComplianceCreateResponse> CreateDurableDeleteOnCloseAsync(ComplianceTreeContext tree, string name, CancellationToken token)
        {
            ComplianceMessage response = await tree.CreateAsync(
                name,
                token,
                shareAccess: 0,
                disposition: ComplianceRequests.DispositionCreate,
                options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose,
                oplock: ComplianceRequests.OplockBatch,
                contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Durable CREATE with FILE_DELETE_ON_CLOSE and a batch oplock");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
            TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
            await tree.WriteAsync(open, 0, new byte[] { 0 }, token).ConfigureAwait(false);
            return open;
        }
    }
}
