namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Response dispatch on the client ([MS-SMB2] 3.2.5.1): server-initiated break notifications that arrive while a
    /// request is in flight are kept for the break waiters, messages that answer no outstanding request are discarded,
    /// and an interim STATUS_PENDING response keeps its request pending until the final response.
    /// </summary>
    internal static class ComplianceClientDispatchScenarios
    {
        private const string ShareName = "share";
        private const uint ReadWriteDelete = 0xC0010000U;
        private const uint ShareAll = 0x00000007U;

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.2 and 3.2.5.19.1: an OPLOCK_BREAK notification (MessageId 0xFFFFFFFFFFFFFFFF) that arrives
        /// before the response of the request in flight is not taken for that response; the request completes with its
        /// own response and the notification is processed (and acknowledged) afterwards.
        /// </summary>
        internal static async Task BreakDuringRequestAsync(SmbDialect dialect, CancellationToken token)
        {
            const ulong fileId = 0x11;
            Smb2OplockLevel acknowledged = Smb2OplockLevel.None;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, fileId, Smb2OplockLevel.Batch, null, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendOplockBreakAsync(connection, fileId, Smb2OplockLevel.LevelII, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    acknowledged = await ComplianceClientScriptSteps.AcknowledgeOplockBreakAsync(connection, scriptToken).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle open = await client.OpenAsync(tree, "break.txt", desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: clientToken, requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);
                    await client.EchoAsync(clientToken).ConfigureAwait(false);
                    OpenCifsClientOplockBreakNotification notification = await client.WaitForOplockBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.Equal(open.PersistentFileId, notification.PersistentFileId, "[MS-SMB2] 3.2.5.19.1: the deferred notification names the open.");
                    TestAssertions.Equal(Smb2OplockLevel.LevelII, notification.NewOplockLevel, "The deferred notification breaks to Level II.");
                    TestAssertions.True(notification.WasAcknowledged, "[MS-SMB2] 3.2.5.19.1: a break from Batch is acknowledged.");
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal(Smb2OplockLevel.LevelII, acknowledged, "[MS-SMB2] 3.2.5.19.1: the acknowledgment carries the new level.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.2 and 3.2.5.19: a break notification that arrives while the client consumes the late
        /// response of a request whose caller was cancelled is kept as a notification; it is never handed to the next
        /// request as that request's response.
        /// </summary>
        internal static async Task BreakDuringAbandonedDrainAsync(SmbDialect dialect, CancellationToken token)
        {
            const ulong fileId = 0x12;
            Smb2OplockLevel acknowledged = Smb2OplockLevel.None;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, fileId, Smb2OplockLevel.Batch, null, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage late = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);

                    // The client gives up on this ECHO after 500 ms; its response and a break arrive afterwards.
                    await Task.Delay(1500, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendOplockBreakAsync(connection, fileId, Smb2OplockLevel.LevelII, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(late, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    ComplianceClientWireMessage next = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(next, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    acknowledged = await ComplianceClientScriptSteps.AcknowledgeOplockBreakAsync(connection, scriptToken).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle open = await client.OpenAsync(tree, "drain.txt", desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: clientToken, requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);

                    using (CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(clientToken))
                    {
                        giveUp.CancelAfter(500);
                        bool cancelled = false;

                        try
                        {
                            await client.EchoAsync(giveUp.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            cancelled = true;
                        }

                        TestAssertions.True(cancelled, "The first ECHO is cancelled before its response arrives.");
                    }

                    OpenCifsClientResult next = await client.TryEchoAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.True(next.IsSuccess, "[MS-SMB2] 3.2.5.1.2: the next request completes with its own response, not with the break notification; got " + next.Exception?.Message + ".");
                    OpenCifsClientOplockBreakNotification notification = await client.WaitForOplockBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.Equal(open.PersistentFileId, notification.PersistentFileId, "[MS-SMB2] 3.2.5.19.1: the notification is still delivered to the break waiter.");
                    TestAssertions.True(notification.WasAcknowledged, "[MS-SMB2] 3.2.5.19.1: a break from Batch is acknowledged.");
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal(Smb2OplockLevel.LevelII, acknowledged, "[MS-SMB2] 3.2.5.19.1: the acknowledgment carries the new level.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.19.1 and 3.2.5.19.2: an oplock break and a lease break that are both pending reach the waiter
        /// for their kind, whichever arrived first; neither is consumed (or rejected) by the other waiter.
        /// </summary>
        internal static async Task BreakRoutingAsync(SmbDialect dialect, CancellationToken token)
        {
            const ulong oplockFileId = 0x21;
            const ulong leaseFileId = 0x22;
            byte[] leaseKey = Guid.NewGuid().ToByteArray();
            Smb2LeaseState rwh = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
            Smb2LeaseState rh = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching;
            Smb2LeaseState leaseAck = Smb2LeaseState.None;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, oplockFileId, Smb2OplockLevel.Batch, null, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, leaseFileId, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.Lease(dialect, leaseKey, rwh, 1) }, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, rwh, rh, 2, ackRequired: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendOplockBreakAsync(connection, oplockFileId, Smb2OplockLevel.LevelII, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.AcknowledgeOplockBreakAsync(connection, scriptToken).ConfigureAwait(false);
                    leaseAck = await ComplianceClientScriptSteps.AcknowledgeLeaseBreakAsync(connection, scriptToken).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle oplocked = await client.OpenAsync(tree, "oplock.txt", desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: clientToken, requestedOplockLevel: Smb2OplockLevel.Batch).ConfigureAwait(false);
                    OpenCifsClientOpenHandle leased = await client.OpenAsync(tree, "lease.txt", desiredAccess: ReadWriteDelete, shareAccess: ShareAll, createDisposition: Smb2CreateDisposition.OpenIf, cancellationToken: clientToken, requestedOplockLevel: Smb2OplockLevel.Lease, requestedLeaseState: rwh, leaseKey: leaseKey).ConfigureAwait(false);
                    OpenCifsClientOplockBreakNotification oplockBreak = await client.WaitForOplockBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.Equal(oplocked.PersistentFileId, oplockBreak.PersistentFileId, "[MS-SMB2] 3.2.5.19.1: the oplock waiter receives the oplock break although the lease break arrived first.");
                    OpenCifsClientLeaseBreakNotification leaseBreak = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.Equal(leased.PersistentFileId, leaseBreak.PersistentFileId, "[MS-SMB2] 3.2.5.19.2: the lease waiter receives the lease break that was kept for it.");
                    TestAssertions.Equal(rh, leaseBreak.NewLeaseState, "The lease break goes to RH.");
                    TestAssertions.True(leaseBreak.WasAcknowledged, "[MS-SMB2] 3.2.5.19.2: SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED is honored.");
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal(rh, leaseAck, "[MS-SMB2] 3.2.5.19.2: the Lease Break Acknowledgment carries File.LeaseState.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.2: a message with MessageId 0xFFFFFFFFFFFFFFFF that is not an OPLOCK_BREAK, and a response
        /// whose MessageId is not outstanding, are discarded; the request in flight completes with its own response.
        /// </summary>
        internal static async Task DiscardUnmatchedAsync(SmbDialect dialect, CancellationToken token)
        {
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: false, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.SendMessageAsync(ComplianceClientScriptSteps.NotificationHeader(Smb2Command.Echo), ComplianceClientResponses.Echo(), scriptToken).ConfigureAwait(false);
                    ComplianceHeader unknown = new ComplianceHeader
                    {
                        CreditCharge = echo.Header.CreditCharge,
                        Command = (ushort)Smb2Command.Echo,
                        Credits = 1,
                        Flags = ComplianceHeader.FlagServerToRedirector,
                        MessageId = echo.Header.MessageId + 500,
                        SessionId = ComplianceClientScriptSteps.SessionId
                    };
                    await connection.SendMessageAsync(unknown, ComplianceClientResponses.Echo(), scriptToken, sign: true).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    ComplianceClientWireMessage second = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(second, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientResult first = await client.TryEchoAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.True(first.IsSuccess, "[MS-SMB2] 3.2.5.1.2: unmatched messages are discarded and the ECHO completes with its own response; got " + first.Exception?.Message + ".");
                    OpenCifsClientResult second = await client.TryEchoAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.True(second.IsSuccess, "The connection stays usable after the discarded messages; got " + second.Exception?.Message + ".");
                },
                token).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.5: when one member of a compound request gets an interim STATUS_PENDING response, the
        /// request stays pending (with its AsyncId) and completes with the final asynchronous response.
        /// </summary>
        internal static async Task CompoundInterimAsync(SmbDialect dialect, CancellationToken token)
        {
            byte[] data = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 };
            const ulong fileId = 0x31;
            const ulong asyncId = 0x0000000000000993UL;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    IReadOnlyList<ComplianceClientWireMessage>? frame = await connection.ReceiveFrameAsync(scriptToken).ConfigureAwait(false);

                    if (frame == null || frame.Count != 4)
                    {
                        throw new ComplianceWireException("Expected the CREATE, WRITE, FLUSH, CLOSE compound.");
                    }

                    byte[] closeBody = new Smb2CloseResponse().ToByteArray();
                    await ComplianceClientScriptSteps.SendCompoundAsync(
                        connection,
                        new List<ComplianceClientCompoundReply>
                        {
                            new ComplianceClientCompoundReply(frame[0], 0, ComplianceClientScriptSteps.CreateBody(fileId, Smb2OplockLevel.None, null), credits: 2),
                            new ComplianceClientCompoundReply(frame[1], 0, new Smb2WriteResponse { Count = (uint)data.Length }.ToByteArray(), credits: 2),
                            new ComplianceClientCompoundReply(frame[2], 0, new Smb2FlushResponse().ToByteArray(), credits: 2),
                            new ComplianceClientCompoundReply(frame[3], (uint)NtStatus.Pending, ComplianceClientResponses.Error(), credits: 1, asyncId: asyncId)
                        },
                        scriptToken).ConfigureAwait(false);
                    await Task.Delay(200, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(frame[3], 0, closeBody, scriptToken, credits: 1, sign: true, sessionId: ComplianceClientScriptSteps.SessionId, asyncId: asyncId).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientResult<uint> written = await client.TryCompoundCreateWriteFlushCloseAsync(tree, "compound.txt", data, cancellationToken: clientToken).ConfigureAwait(false);
                    TestAssertions.True(written.IsSuccess, "[MS-SMB2] 3.2.5.1.5: the compound completes once the pending CLOSE gets its final response; got " + written.Exception?.Message + ".");
                    TestAssertions.Equal((uint)data.Length, written.Value, "The WRITE in the compound reports its count.");
                    await client.EchoAsync(clientToken).ConfigureAwait(false);
                },
                token).ConfigureAwait(false);
        }
    }
}
