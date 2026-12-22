namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// ECHO, CANCEL, credits and sequence numbers, multi-credit requests, compounding and malformed messages
    /// ([MS-SMB2] 3.3.1.1, 3.3.1.2, 3.3.4.1.2, 3.3.5.2.3, 3.3.5.2.5, 3.3.5.2.6, 3.3.5.2.7, 3.3.5.16, 3.3.5.17).
    /// </summary>
    internal static class ComplianceMessageCases
    {
        private const ulong WildcardFileId = UInt64.MaxValue;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Echo.ResponseFields", "ECHO: StructureSize 4 and Reserved 0 ([MS-SMB2] 2.2.29, 3.3.5.17)",
                    ComplianceCase.Ids("CMD.ECHO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "ECHO", token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(response.Body, 2, "Reserved"), "Reserved is 0.");
                    }),
                ComplianceCase.Create(dialect, "Echo.StructureSize", "ECHO with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.ECHO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(5), NtStatus.InvalidParameter, "StructureSize 5", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Credits.Granted", "The server grants at least one credit on NEGOTIATE and a nonzero number for a nonzero CreditRequest ([MS-SMB2] 3.3.1.2, 3.3.4.1.2)",
                    ComplianceCase.Ids("FEAT.CREDITS"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                        TestAssertions.True(negotiate.Header.Credits >= 1, "NEGOTIATE grants at least one credit.");
                        ComplianceSessionSetupOutcome outcome = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, outcome.Final, "SESSION_SETUP");
                        ComplianceRequest echo = new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditRequest = 32 };
                        ComplianceMessage response = await connection.ExchangeAsync(echo, token).ConfigureAwait(false);
                        TestAssertions.True(response.Header.Credits >= 1, "A CreditRequest of 32 is answered with a nonzero grant.");
                        ComplianceRequest zero = new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditRequest = 0 };
                        ComplianceMessage zeroResponse = await connection.ExchangeAsync(zero, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, zeroResponse, "ECHO with CreditRequest 0");
                        TestAssertions.True(connection.CreditBalance >= 1, "The client is never left without a credit ([MS-SMB2] 3.3.1.2).");
                    }),
                ComplianceCase.Create(dialect, "Credits.OutOfOrder", "Requests may arrive out of sequence within the command window ([MS-SMB2] 3.3.1.1)",
                    ComplianceCase.Ids("FEAT.SEQUENCE_WINDOW"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ulong first = tree.Connection.NextMessageId;
                        ComplianceRequest later = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        later.MessageId = first + 1;
                        ComplianceRequest earlier = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        earlier.MessageId = first;
                        tree.Connection.NextMessageId = first + 2;
                        await tree.Connection.SendAsync(later, token).ConfigureAwait(false);
                        await tree.Connection.SendAsync(earlier, token).ConfigureAwait(false);
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        ComplianceMessage laterResponse = await tree.Connection.ReceiveResponseAsync(first + 1, token, others: others).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, laterResponse, "The higher MessageId sent first");
                        ComplianceMessage? earlierResponse = others.Find(message => message.Header.MessageId == first);

                        if (earlierResponse == null)
                        {
                            earlierResponse = await tree.Connection.ReceiveResponseAsync(first, token).ConfigureAwait(false);
                        }

                        ComplianceAssert.Status(NtStatus.Success, earlierResponse, "The lower MessageId sent second");
                    }),
                ComplianceCase.Create(dialect, "Credits.ReusedMessageIdDisconnects", "A MessageId received twice is outside the command window and the server terminates the connection ([MS-SMB2] 3.3.1.1, 3.3.5.2.3)",
                    ComplianceCase.Ids("STATUS.SEQUENCE.REUSED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ulong used = tree.Connection.NextMessageId - 1;
                        ComplianceRequest reused = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        reused.MessageId = used;
                        await tree.Connection.SendAsync(reused, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The connection is terminated.");
                    }),
                ComplianceCase.Create(dialect, "Credits.BeyondWindowDisconnects", "A MessageId beyond the granted credits is outside the command window and the server terminates the connection ([MS-SMB2] 3.3.5.2.3)",
                    ComplianceCase.Ids("STATUS.SEQUENCE.OUTSIDE_WINDOW"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest far = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        far.MessageId = tree.Connection.NextMessageId + 100000;
                        await tree.Connection.SendAsync(far, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The connection is terminated.");
                    }),
                ComplianceCase.Create(dialect, "Cancel.UnknownRequestNoResponse", "CANCEL for a request the server does not hold gets no response ([MS-SMB2] 3.3.5.16)",
                    ComplianceCase.Ids("CMD.CANCEL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest cancel = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        cancel.MessageId = tree.Connection.NextMessageId + 5;
                        cancel.CreditCharge = 0;
                        cancel.CreditRequest = 0;
                        await tree.Connection.SendAsync(cancel, token).ConfigureAwait(false);
                        bool answered;

                        try
                        {
                            answered = await tree.Connection.TryReceiveFrameAsync(token, TimeSpan.FromMilliseconds(500)).ConfigureAwait(false) != null;
                        }
                        catch (TimeoutException)
                        {
                            answered = false;
                        }

                        TestAssertions.False(answered, "No response is sent for the CANCEL, and the connection stays open.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "ECHO after the CANCEL", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Message.UnknownCommandDisconnects", "A request with an undefined Command code is answered by disconnecting without a response ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.MESSAGE.UNKNOWN_COMMAND"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest unknown = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        unknown.Command = 0x0013;
                        await tree.Connection.SendAsync(unknown, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The connection is terminated without a response.");
                    }),
                ComplianceCase.Create(dialect, "Message.ShortMessageDisconnects", "A message shorter than the 64-byte SMB2 header is answered by disconnecting ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.MESSAGE.SHORT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] shortMessage = new byte[40];
                        BinaryPrimitives.WriteUInt32LittleEndian(shortMessage.AsSpan(0, 4), 0x424D53FE);
                        BinaryPrimitives.WriteUInt16LittleEndian(shortMessage.AsSpan(4, 2), 64);
                        await tree.Connection.SendFrameAsync(shortMessage, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The connection is terminated.");
                    }),
                ComplianceCase.Create(dialect, "Compound.Unrelated", "Compounded unrelated requests are each handled; compounded responses are 8-byte aligned ([MS-SMB2] 3.3.5.2.7.1, 3.3.4.1.3)",
                    ComplianceCase.Ids("FEAT.COMPOUND.UNRELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("unrelated.txt", new byte[] { 1, 2, 3 }, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("unrelated.txt", token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4()),
                            tree.Request(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 3)),
                            tree.Request(Smb2Command.Flush, ComplianceRequests.Flush(open.PersistentFileId, open.VolatileFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, false, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveAllAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, responses[0], "ECHO in the chain");
                        ComplianceAssert.Status(NtStatus.Success, responses[1], "READ in the chain");
                        ComplianceAssert.Status(NtStatus.Success, responses[2], "FLUSH in the chain");
                        TestAssertions.Equal(3U, ComplianceReader.U32(responses[1].Body, 4, "DataLength"), "The READ returns the file.");

                        for (int index = 0; index < responses.Count; index++)
                        {
                            TestAssertions.Equal(0U, responses[index].Header.Flags & ComplianceHeader.FlagRelatedOperations, "Responses to unrelated requests do not set SMB2_FLAGS_RELATED_OPERATIONS.");
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Compound.Related", "A related CREATE, WRITE, READ, CLOSE chain uses the FileId the CREATE generated; responses after the first set SMB2_FLAGS_RELATED_OPERATIONS ([MS-SMB2] 3.3.5.2.7.2)",
                    ComplianceCase.Ids("FEAT.COMPOUND.RELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] data = new byte[] { 9, 8, 7, 6 };
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, ComplianceRequests.Create("related.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOverwriteIf, 0)),
                            Related(tree, Smb2Command.Write, ComplianceRequests.Write(WildcardFileId, WildcardFileId, 0, data)),
                            Related(tree, Smb2Command.Read, ComplianceRequests.Read(WildcardFileId, WildcardFileId, 0, 4)),
                            Related(tree, Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        ComplianceFrame frame = await tree.Connection.ReceiveFrameAsync(token).ConfigureAwait(false);
                        TestAssertions.Equal(4, frame.Messages.Count, "The responses to a related chain are compounded into one frame (SHOULD).");

                        for (int index = 0; index < frame.Messages.Count; index++)
                        {
                            ComplianceAssert.Status(NtStatus.Success, frame.Messages[index], "Entry " + index + " of the related chain");
                            TestAssertions.Equal(ids[index], frame.Messages[index].Header.MessageId, "Responses come in request order.");
                            bool related = (frame.Messages[index].Header.Flags & ComplianceHeader.FlagRelatedOperations) != 0;
                            TestAssertions.Equal(index > 0, related, "SMB2_FLAGS_RELATED_OPERATIONS is set on every response but the first.");

                            if (index < frame.Messages.Count - 1)
                            {
                                TestAssertions.Equal(0U, frame.Messages[index].Header.NextCommand % 8, "NextCommand is 8-byte aligned ([MS-SMB2] 3.3.4.1.3).");
                            }
                        }

                        TestAssertions.True(frame.Messages[2].Body.AsSpan(16, 4).SequenceEqual(data), "The related READ sees the related WRITE.");
                    }),
                ComplianceCase.Create(dialect, "Compound.RelatedErrorPropagates", "In a related chain whose CREATE fails, the operations that need its FileId fail with the same status ([MS-SMB2] 3.3.5.2.7.2)",
                    ComplianceCase.Ids("FEAT.COMPOUND.RELATED_ERROR"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, ComplianceRequests.Create("missing-related.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, 0)),
                            Related(tree, Smb2Command.Read, ComplianceRequests.Read(WildcardFileId, WildcardFileId, 0, 4)),
                            Related(tree, Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveAllAsync(tree.Connection, ids, token).ConfigureAwait(false);

                        for (int index = 0; index < responses.Count; index++)
                        {
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, responses[index], dialect, "Entry " + index + " of the failed chain");
                        }
                    }),
                ComplianceCase.Create(dialect, "Compound.RelatedFirstFileIdFromRequest", "The first operation of a related chain takes its FileId from the request: an IOCTL whose FileId is 0xFFFFFFFFFFFFFFFF names no open and fails with STATUS_FILE_CLOSED, and the operations after it fail with the same status ([MS-SMB2] 3.3.5.2.7.2, 3.3.5.15)",
                    ComplianceCase.Ids("FEAT.COMPOUND.RELATED_ERROR"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(0x00144064U, WildcardFileId, WildcardFileId, Array.Empty<byte>(), 16)),
                            Related(tree, Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveAllAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.FileClosed, responses[0], dialect, "FSCTL_SRV_ENUMERATE_SNAPSHOTS on FileId 0xFFFFFFFFFFFFFFFF first in a related chain");
                        ComplianceAssert.Error(NtStatus.FileClosed, responses[1], dialect, "The related CLOSE after it");
                    }),
                ComplianceCase.Create(dialect, "Compound.RelatedWithoutFileId", "A related operation that needs a FileId after one that neither has nor generates one fails with STATUS_INVALID_HANDLE ([MS-SMB2] 3.3.5.2.7.2)",
                    ComplianceCase.Ids("STATUS.COMPOUND.INVALID_HANDLE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4()),
                            Related(tree, Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveAllAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, responses[0], "ECHO");
                        ComplianceAssert.Error(NtStatus.InvalidHandle, responses[1], dialect, "CLOSE related to an ECHO");
                    })
            };

            if (dialect != SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "MultiCredit.LargeRead", "A 128 KiB READ with CreditCharge 2 succeeds and consumes two MessageIds ([MS-SMB2] 3.3.5.2.3, 3.3.5.2.5)",
                    ComplianceCase.Ids("FEAT.MULTI_CREDIT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("multi.bin", new byte[131072], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("multi.bin", token).ConfigureAwait(false);
                        ComplianceRequest read = tree.Request(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 131072));
                        read.CreditCharge = 2;
                        read.CreditRequest = 2;
                        ulong before = tree.Connection.NextMessageId;
                        ComplianceMessage response = await tree.Connection.ExchangeAsync(read, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "128 KiB READ");
                        TestAssertions.Equal(131072U, ComplianceReader.U32(response.Body, 4, "DataLength"), "All 128 KiB are returned.");
                        TestAssertions.Equal(before + 2, tree.Connection.NextMessageId, "The request consumed two MessageIds.");
                        ComplianceRequest next = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        next.MessageId = before + 1;
                        await tree.Connection.SendAsync(next, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The second MessageId the READ consumed cannot be used again.");
                    }));
                cases.Add(ComplianceCase.Create(dialect, "MultiCredit.InsufficientCharge", "A CreditCharge below the 3.1.5.2 charge, or 0 with more than 64 KiB, fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.5)",
                    ComplianceCase.Ids("STATUS.CREDIT_CHARGE.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("charge.bin", new byte[200000], token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("charge.bin", token).ConfigureAwait(false);
                        ComplianceRequest low = tree.Request(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 196608));
                        low.CreditCharge = 2;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, low, NtStatus.InvalidParameter, dialect, "A 192 KiB READ with CreditCharge 2", token).ConfigureAwait(false);
                        ComplianceRequest zero = tree.Request(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, new byte[65537]));
                        zero.CreditCharge = 0;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, zero, NtStatus.InvalidParameter, dialect, "A 64 KiB + 1 WRITE with CreditCharge 0", token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("charge-dir", token).ConfigureAwait(false);
                        ComplianceRequest listing = tree.Request(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, 1, "*", 65537));
                        listing.CreditCharge = 1;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, listing, NtStatus.InvalidParameter, dialect, "QUERY_DIRECTORY OutputBufferLength 64 KiB + 1 with CreditCharge 1", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "The connection survives", token).ConfigureAwait(false);
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "MultiCredit.Smb2002IgnoresCreditCharge", "On 2.0.2 CreditCharge is reserved and ignored: a request with CreditCharge 5 consumes one MessageId ([MS-SMB2] 2.2.1)",
                    ComplianceCase.Ids("FEAT.MULTI_CREDIT.SMB2002"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest echo = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        echo.CreditCharge = 5;
                        ulong messageId = tree.Connection.NextMessageId;
                        echo.MessageId = messageId;
                        tree.Connection.NextMessageId = messageId + 1;
                        ComplianceAssert.Status(NtStatus.Success, await tree.Connection.ExchangeAsync(echo, token).ConfigureAwait(false), "ECHO with CreditCharge 5");
                        ComplianceRequest next = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        next.MessageId = messageId + 1;
                        tree.Connection.NextMessageId = messageId + 2;
                        ComplianceAssert.Status(NtStatus.Success, await tree.Connection.ExchangeAsync(next, token).ConfigureAwait(false), "The next MessageId is still available");
                    }));
            }

            return cases;
        }

        /// <summary>
        /// A request in a related chain; SMB2_FLAGS_RELATED_OPERATIONS is set by SendCompoundAsync and the FileId is
        /// the wildcard ([MS-SMB2] 3.2.4.1.4). The SessionId and TreeId stay those of the chain.
        /// </summary>
        private static ComplianceRequest Related(ComplianceTreeContext tree, Smb2Command command, byte[] body)
        {
            return tree.Request(command, body);
        }

        private static async Task<List<ComplianceMessage>> ReceiveAllAsync(ComplianceConnection connection, IReadOnlyList<ulong> ids, CancellationToken token)
        {
            Dictionary<ulong, ComplianceMessage> received = new Dictionary<ulong, ComplianceMessage>();

            while (received.Count < ids.Count)
            {
                ComplianceFrame frame = await connection.ReceiveFrameAsync(token).ConfigureAwait(false);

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
    }
}
