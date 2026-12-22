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
    /// Behaviors the smbtorture conformance runs found out of line with [MS-SMB2] and [MS-FSA], each held here at the
    /// wire level so the in-process server keeps them: ECHO after LOGOFF, a zero-length WRITE at the largest offset,
    /// CHANGE_NOTIFY with undefined filter bits and across LOGOFF, the durable reconnect checks, an unsupported FSCTL
    /// in a related chain, and encrypted requests on a session that does not require encryption.
    /// </summary>
    internal static class ComplianceConformanceFixCases
    {
        private const ulong WildcardFileId = UInt64.MaxValue;
        private const uint FsctlCreateOrGetObjectId = 0x000900C0U;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint LeaseWrite = 0x04;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Echo.AfterLogoff", "ECHO on the SessionId of a logged-off session fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.9, 3.3.5.17)",
                    ComplianceCase.Ids("CMD.ECHO", "STATUS.SESSION.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Logoff, ComplianceRequests.Empty4(), 4, "LOGOFF", token).ConfigureAwait(false);
                        ComplianceMessage echo = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { SessionId = tree.Session.SessionId, Sign = false }, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.UserSessionDeleted, echo, dialect, "ECHO on the logged-off SessionId");
                    }),
                ComplianceCase.Create(dialect, "Session.PreviousSessionIdRemovesOld", "A SESSION_SETUP of the same user naming another connection's session as PreviousSessionId removes that session: its requests then fail with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.5.3 step 13, 3.3.7.1, 3.3.5.2.9)",
                    ComplianceCase.Ids("STATUS.SESSION.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "ECHO on the old session", token).ConfigureAwait(false);
                        await using ComplianceConnection second = await ComplianceFixtures.NegotiatedAsync(tree.Server, dialect, token).ConfigureAwait(false);
                        ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(second, token, previousSessionId: tree.Session.SessionId).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, setup.Final, "SESSION_SETUP with PreviousSessionId");
                        TestAssertions.True(setup.Session!.SessionId != tree.Session.SessionId, "The new session has its own SessionId.");
                        ComplianceMessage old = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { SessionId = tree.Session.SessionId, Sign = false }, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.UserSessionDeleted, old, dialect, "ECHO on the session the PreviousSessionId removed");
                    }),
                ComplianceCase.Create(dialect, "Write.ZeroLengthAtMaxOffset", "A WRITE of zero bytes at offset 0x7FFFFFFFFFFFFFFF succeeds with Count 0, and one byte there fails with STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.4, [MS-SMB2] 3.3.5.13)",
                    ComplianceCase.Ids("CMD.WRITE", "STATUS.WRITE.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("zero-write.bin", token).ConfigureAwait(false);
                        ComplianceMessage empty = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, (ulong)Int64.MaxValue, Array.Empty<byte>()), 17, "A zero-length WRITE at 0x7FFFFFFFFFFFFFFF", token).ConfigureAwait(false);
                        TestAssertions.Equal(0U, ComplianceReader.U32(empty.Body, 4, "Count"), "Count is 0.");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, (ulong)Int64.MaxValue, new byte[1]), NtStatus.InvalidParameter, "A one-byte WRITE at 0x7FFFFFFFFFFFFFFF", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.UndefinedFilterBitsIgnored", "CHANGE_NOTIFY with CompletionFilter bits above FILE_NOTIFY_CHANGE_STREAM_WRITE is processed with the valid bits: it goes pending and reports a new file ([MS-SMB2] 3.3.5.19)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("mask-watch", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0xFFFFF001U)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false), "Interim response");
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse created = await peer.OpenAsync("mask-watch\\new.txt", token).ConfigureAwait(false);
                        await peer.CloseAsync(created, token).ConfigureAwait(false);
                        ComplianceMessage change = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, change, "The CHANGE_NOTIFY reports the new file");
                        TestAssertions.True(ComplianceReader.U32(change.Body, 4, "OutputBufferLength") > 0, "The response carries FILE_NOTIFY_INFORMATION.");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.ChangesKeptBetweenRequests", "After the first CHANGE_NOTIFY on an open, a change made while no request is pending is kept, and the next CHANGE_NOTIFY returns it at once ([MS-FSA] 2.1.5.11, 2.1.4.1; [MS-SMB2] 3.3.5.19)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("kept-watch", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000003U)), token).ConfigureAwait(false);
                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "Interim response");
                        ComplianceRequest cancel = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        cancel.AsyncId = interim.Header.AsyncId;
                        cancel.MessageId = 0;
                        cancel.CreditCharge = 0;
                        cancel.CreditRequest = 0;
                        await tree.Connection.SendAsync(cancel, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.Cancelled, await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false), dialect, "The canceled CHANGE_NOTIFY");
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse subdirectory = await peer.OpenDirectoryAsync("kept-watch\\made-while-idle", token).ConfigureAwait(false);
                        await peer.CloseAsync(subdirectory, token).ConfigureAwait(false);
                        ulong secondId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000003U)), token).ConfigureAwait(false);
                        ComplianceMessage change = await tree.Connection.ReceiveResponseAsync(secondId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, change, "The next CHANGE_NOTIFY completes at once with the kept change");
                        TestAssertions.True(ComplianceReader.U32(change.Body, 4, "OutputBufferLength") > 0, "The response carries FILE_NOTIFY_INFORMATION.");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.WatchedDirectoryDeleted", "When the watched directory becomes delete-pending (another open with FILE_DELETE_ON_CLOSE is closed), the pending CHANGE_NOTIFY completes with STATUS_DELETE_PENDING ([MS-FSA] 2.1.5.4, 2.1.5.15.3)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("doomed-watch", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000003U)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false), "Interim response");
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceMessage doomed = await peer.CreateAsync("doomed-watch", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionOpenIf, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, doomed, "Directory open with FILE_DELETE_ON_CLOSE");
                        await peer.CloseAsync(ComplianceCreateResponse.Parse(doomed.Body), token).ConfigureAwait(false);
                        ComplianceMessage completion = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.DeletePending, completion, dialect, "CHANGE_NOTIFY on the delete-pending directory");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.LogoffCleanup", "LOGOFF closes the session's opens, so a pending CHANGE_NOTIFY completes with STATUS_NOTIFY_CLEANUP ([MS-SMB2] 3.3.5.6, 3.3.5.10)",
                    ComplianceCase.Ids("STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("logoff-watch", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000001U)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false), "Interim response");
                        await tree.Connection.SendAsync(tree.Request(Smb2Command.Logoff, ComplianceRequests.Empty4()), token).ConfigureAwait(false);
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        ComplianceMessage cleanup = await tree.Connection.ReceiveResponseAsync(messageId, token, others: others).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.NotifyCleanup, cleanup, "CHANGE_NOTIFY pending when the session logs off");
                    }),
                ComplianceCase.Create(dialect, "Compound.RelatedUnsupportedFsctl", "FSCTL_CREATE_OR_GET_OBJECT_ID related to a CREATE fails with STATUS_INVALID_DEVICE_REQUEST or STATUS_NOT_SUPPORTED, and the related CLOSE after it fails with the same status but still closes the open ([MS-SMB2] 3.3.5.2.7.2, 3.3.5.15; [MS-FSA] 2.1.5.10.1)",
                    ComplianceCase.Ids("STATUS.IOCTL.UNKNOWN_FSCTL", "FEAT.COMPOUND.RELATED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        List<ComplianceRequest> chain = new List<ComplianceRequest>
                        {
                            tree.Request(Smb2Command.Create, ComplianceRequests.Create("objectid.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOverwriteIf, 0)),
                            tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlCreateOrGetObjectId, WildcardFileId, WildcardFileId, Array.Empty<byte>(), 64)),
                            tree.Request(Smb2Command.Close, ComplianceRequests.Close(WildcardFileId, WildcardFileId))
                        };
                        IReadOnlyList<ulong> ids = await tree.Connection.SendCompoundAsync(chain, true, token).ConfigureAwait(false);
                        List<ComplianceMessage> responses = await ReceiveAllAsync(tree.Connection, ids, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, responses[0], "CREATE");
                        TestAssertions.True(
                            responses[1].Status == NtStatus.InvalidDeviceRequest || responses[1].Status == NtStatus.NotSupported,
                            "FSCTL_CREATE_OR_GET_OBJECT_ID fails with STATUS_INVALID_DEVICE_REQUEST or STATUS_NOT_SUPPORTED; got 0x" + ((uint)responses[1].Status).ToString("X8") + ".");
                        ComplianceAssert.Error(responses[1].Status, responses[2], dialect, "The related CLOSE after the failed IOCTL takes its status ([MS-SMB2] 3.3.5.2.7.2)");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(responses[0].Body);
                        ComplianceAssert.Status(NtStatus.FileClosed, await tree.CloseAsync(open, token).ConfigureAwait(false), "The related CLOSE closed the open the CREATE generated even though it failed");
                    }),
                ComplianceCase.Create(dialect, "Durable.ReconnectKeepsFilePosition", "A durable reconnect reattaches the existing open, so FilePositionInformation set before the connection was lost reads back the same afterward ([MS-SMB2] 3.3.5.9.7; [MS-FSA] 2.1.5.15.10)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("position.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false)).Body);
                            TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
                            byte[] position = BitConverter.GetBytes(0x1000L);
                            await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(1, 14, open.PersistentFileId, open.VolatileFileId, position), 2, "SET_INFO FilePositionInformation 0x1000", token).ConfigureAwait(false);
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);
                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            ComplianceMessage reconnect = await peer.CreateAsync("position.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC reconnect");
                            ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                            ComplianceMessage query = await ComplianceFixtures.ExpectSuccessAsync(peer, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(1, 14, reclaimed.PersistentFileId, reclaimed.VolatileFileId, 4096), 9, "QUERY_INFO FilePositionInformation", token).ConfigureAwait(false);
                            TestAssertions.Equal(0x1000UL, ComplianceReader.U64(query.Body, 8, "CurrentByteOffset"), "CurrentByteOffset survives the reconnect.");
                            await peer.CloseAsync(reclaimed, token).ConfigureAwait(false);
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
                ComplianceCase.Create(dialect, "Durable.ReconnectSkipsCreateChecks", "A durable reconnect does no Path Name Validation or Open Execution: an undefined ImpersonationLevel and DesiredAccess 0 do not fail it ([MS-SMB2] 3.3.5.9.7)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            ComplianceCreateResponse open = ComplianceCreateResponse.Parse((await tree.CreateAsync("reopen2.txt", token, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Request() }).ConfigureAwait(false)).Body);
                            TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);
                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            byte[] body = ComplianceRequests.Create(
                                "reopen2.txt",
                                0,
                                ComplianceRequests.ShareAll,
                                ComplianceRequests.DispositionOpenIf,
                                ComplianceRequests.OptionNonDirectoryFile,
                                ComplianceRequests.AttributeNormal,
                                ComplianceRequests.OplockBatch,
                                0x12345678U,
                                new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) });
                            ComplianceMessage reconnect = await peer.ExchangeAsync(Smb2Command.Create, body, token).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC reconnect with ImpersonationLevel 0x12345678");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(reconnect.Body), token).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    })
            };

            if (dialect != SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "Durable.LeasedReconnectWithoutLease", "A durable reconnect of a leased open without a lease context fails with STATUS_OBJECT_NAME_NOT_FOUND, and the open can still be reclaimed with its lease ([MS-SMB2] 3.3.5.9.7 step 6)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    async token =>
                    {
                        ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceTreeContext? peer = null;

                        try
                        {
                            Guid clientGuid = tree.Connection.ClientGuid;
                            Guid leaseKey = Guid.NewGuid();
                            ComplianceCreateContext lease = dialect == SmbDialect.Smb21
                                ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle | LeaseWrite)
                                : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle | LeaseWrite, Guid.Empty, 0, 0);
                            ComplianceMessage created = await tree.CreateAsync("leased-durable.txt", token, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, created, "CREATE with a lease and DHnQ");
                            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                            TestAssertions.True(open.FindContext("DHnQ") != null, "Durable handle granted.");
                            await tree.Connection.DisposeAsync().ConfigureAwait(false);
                            await Task.Delay(200, token).ConfigureAwait(false);
                            peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                            ComplianceMessage withoutLease = await peer.CreateAsync("leased-durable.txt", token, desiredAccess: 0, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, withoutLease, dialect, "DHnC of a leased open without a lease context");
                            ComplianceMessage withLease = await peer.CreateAsync("leased-durable.txt", token, desiredAccess: 0, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, withLease, "DHnC with the lease");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(withLease.Body), token).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (peer != null)
                            {
                                await peer.DisposeAsync().ConfigureAwait(false);
                            }

                            await tree.Server.DisposeAsync().ConfigureAwait(false);
                        }
                    }));
            }

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "Encryption.ClientEncryptsUnrequired", "On a session that does not require encryption the server still derives the keys, decrypts an encrypted request and encrypts its response; an unencrypted request is answered unencrypted ([MS-SMB2] 3.3.5.5.3, 3.3.5.2.1.1, 3.3.4.1.4)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = false).ConfigureAwait(false);
                        TestAssertions.True(tree.Session.ClientToServerKey != null, "The connection negotiated a cipher, so the harness holds encryption keys.");
                        ComplianceRequest encrypted = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        encrypted.Encrypt = true;
                        ComplianceMessage response = await tree.Connection.ExchangeAsync(encrypted, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "Encrypted ECHO on an unencrypted session");
                        TestAssertions.True(response.WasEncrypted, "The response to an encrypted request is encrypted.");
                        ComplianceRequest plain = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        plain.Encrypt = false;
                        ComplianceMessage plainResponse = await tree.Connection.ExchangeAsync(plain, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, plainResponse, "Unencrypted ECHO afterward");
                        TestAssertions.False(plainResponse.WasEncrypted, "The response to an unencrypted request is not encrypted.");
                    }));
            }

            return cases;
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
