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
    /// Operations that need asynchronous processing inside a compounded request ([MS-SMB2] 3.3.5.2.7, 3.3.5.2.7.2,
    /// 3.3.4.2), and the mixing of the two compounding styles: the connection is never dropped.
    /// </summary>
    internal static class ComplianceCompoundAsyncCases
    {
        private const ulong WildcardFileId = UInt64.MaxValue;
        private const uint FilterFileName = 0x00000001U;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "CompoundAsync.RelatedNotifyLastGoesPending", "A CHANGE_NOTIFY last in a related CREATE chain is answered with an interim STATUS_PENDING inside the compounded response and completes later with the change ([MS-SMB2] 3.3.5.2.7.2, 3.3.4.2)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY", "FEAT.COMPOUND.RELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, DirectoryCreate("compound-watch")),
                            tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(WildcardFileId, WildcardFileId, 0, 4096, FilterFileName))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> first = await ReceiveFirstResponsesAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceMessage created = first[0];
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE of the related chain");
                        ComplianceMessage interim = first[1];
                        ComplianceAssert.Status(NtStatus.Pending, interim, "Interim response of the related CHANGE_NOTIFY");
                        TestAssertions.True(interim.Header.IsAsync, "The interim response carries SMB2_FLAGS_ASYNC_COMMAND.");
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse file = await peer.OpenAsync("compound-watch\\new.txt", token).ConfigureAwait(false);
                        await peer.CloseAsync(file, token).ConfigureAwait(false);
                        ComplianceMessage change = await tree.Connection.ReceiveResponseAsync(ids[1], token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, change, "The related CHANGE_NOTIFY completes with the change");
                        await tree.CloseAsync(ComplianceCreateResponse.Parse(created.Body), token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "CompoundAsync.RelatedNotifyInMiddleFails", "A CHANGE_NOTIFY in the middle of a related chain fails with STATUS_INTERNAL_ERROR (3.3.5.2.7 lets the server fail operations that need asynchronous processing), the CLOSE after it takes that status but still closes the directory (3.3.5.2.7.2), and the connection stays up",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY", "FEAT.COMPOUND.RELATED_ERROR"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, DirectoryCreate("compound-middle")),
                            tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(WildcardFileId, WildcardFileId, 0, 4096, FilterFileName)),
                            tree.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveFirstResponsesAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceMessage created = responses[0];
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE");
                        ComplianceAssert.Error(NtStatus.InternalError, responses[1], dialect, "CHANGE_NOTIFY in the middle of the chain");
                        ComplianceAssert.Error(NtStatus.InternalError, responses[2], dialect, "The related CLOSE after it");
                        ComplianceAssert.Status(NtStatus.FileClosed, await tree.CloseAsync(ComplianceCreateResponse.Parse(created.Body), token).ConfigureAwait(false), "The related CLOSE closed the directory even though it failed");
                    }),
                ComplianceCase.Create(dialect, "CompoundAsync.RelatedNotifyAfterFailedCreate", "When the CREATE of a related chain fails, the CHANGE_NOTIFY and CLOSE after it fail with the same status and the connection stays up ([MS-SMB2] 3.3.5.2.7.2)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY", "FEAT.COMPOUND.RELATED_ERROR"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, ComplianceRequests.Create("missing-watch", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile)),
                            tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(WildcardFileId, WildcardFileId, 0, 4096, FilterFileName)),
                            tree.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveFirstResponsesAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, responses[0], dialect, "CREATE of a missing directory");
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, responses[1], dialect, "The related CHANGE_NOTIFY");
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, responses[2], dialect, "The related CLOSE");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "The connection survives", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "CompoundAsync.UnrelatedNotify", "In an unrelated chain a CHANGE_NOTIFY that is not last fails with STATUS_INTERNAL_ERROR while the other requests are handled, and one that is last goes pending ([MS-SMB2] 3.3.5.2.7, 3.3.5.2.7.1)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY", "FEAT.COMPOUND.UNRELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("compound-unrelated", token).ConfigureAwait(false);
                        List<ComplianceRequest> first = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, FilterFileName)),
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4())
                        };
                        IReadOnlyList<ulong> firstIds = await tree.Connection.SendCompoundAsync(first, false, token).ConfigureAwait(false);
                        List<ComplianceMessage> firstResponses = await ReceiveFirstResponsesAsync(tree.Connection, firstIds, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InternalError, firstResponses[0], dialect, "CHANGE_NOTIFY first of two unrelated requests");
                        ComplianceAssert.Status(NtStatus.Success, firstResponses[1], "ECHO after it");
                        List<ComplianceRequest> second = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4()),
                            tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, FilterFileName))
                        };
                        IReadOnlyList<ulong> secondIds = await tree.Connection.SendCompoundAsync(second, false, token).ConfigureAwait(false);
                        List<ComplianceMessage> secondResponses = await ReceiveFirstResponsesAsync(tree.Connection, secondIds, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, secondResponses[0], "ECHO");
                        ComplianceAssert.Status(NtStatus.Pending, secondResponses[1], "CHANGE_NOTIFY last of the unrelated chain");
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        await tree.Connection.SendAsync(tree.Request(Smb2Command.Close, ComplianceRequests.Close(folder.PersistentFileId, folder.VolatileFileId)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.NotifyCleanup, await tree.Connection.ReceiveResponseAsync(secondIds[1], token, others: others).ConfigureAwait(false), "The pending CHANGE_NOTIFY when the directory is closed");
                    }),
                ComplianceCase.Create(dialect, "CompoundAsync.FirstRelatedInvalidParameter", "A chain whose first request carries SMB2_FLAGS_RELATED_OPERATIONS fails with STATUS_INVALID_PARAMETER, as does a lone request with the flag, and the connection stays up ([MS-SMB2] 3.3.5.2.7.2)",
                    ComplianceCase.Ids("FEAT.COMPOUND.RELATED_ERROR"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest first = tree.Request(Smb2Command.Create, DirectoryCreate("first-related"));
                        first.ExtraFlags = ComplianceHeader.FlagRelatedOperations;
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            first,
                            tree.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveFirstResponsesAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, responses[0], dialect, "First request with SMB2_FLAGS_RELATED_OPERATIONS");
                        ComplianceAssert.Error(NtStatus.InvalidParameter, responses[1], dialect, "The related CLOSE after it");
                        ComplianceRequest lone = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        lone.ExtraFlags = ComplianceHeader.FlagRelatedOperations;
                        ComplianceAssert.Error(NtStatus.InvalidParameter, await tree.Connection.ExchangeAsync(lone, token).ConfigureAwait(false), dialect, "A lone request with SMB2_FLAGS_RELATED_OPERATIONS");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "The connection survives", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "CompoundAsync.MixedStylesInvalidParameter", "A transport send that mixes related and unrelated requests fails each of them with STATUS_INVALID_PARAMETER, and the connection stays up ([MS-SMB2] 3.3.5.2.7)",
                    ComplianceCase.Ids("FEAT.COMPOUND.UNRELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest related = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        related.ExtraFlags = ComplianceHeader.FlagRelatedOperations;
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4()),
                            related,
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4())
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, false, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveFirstResponsesAsync(tree.Connection, ids, token).ConfigureAwait(false);

                        for (int index = 0; index < ids.Count; index++)
                        {
                            ComplianceAssert.Error(NtStatus.InvalidParameter, responses[index], dialect, "Entry " + index + " of the mixed chain");
                        }

                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "The connection survives", token).ConfigureAwait(false);
                    })
            };
        }

        /// <summary>
        /// The first response to each MessageId, interim or final, in request order; a compounded response arrives as
        /// one frame.
        /// </summary>
        private static async Task<List<ComplianceMessage>> ReceiveFirstResponsesAsync(ComplianceConnection connection, IReadOnlyList<ulong> ids, CancellationToken token)
        {
            Dictionary<ulong, ComplianceMessage> received = new Dictionary<ulong, ComplianceMessage>();

            while (received.Count < ids.Count)
            {
                ComplianceFrame frame = await connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    ComplianceMessage message = frame.Messages[index];

                    if (!received.ContainsKey(message.Header.MessageId))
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

        private static byte[] DirectoryCreate(string name)
        {
            return ComplianceRequests.Create(
                name,
                ComplianceRequests.GenericRead,
                ComplianceRequests.ShareAll,
                ComplianceRequests.DispositionOpenIf,
                ComplianceRequests.OptionDirectoryFile);
        }
    }
}
