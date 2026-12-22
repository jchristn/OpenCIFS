namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// File.LeaseEpoch on SMB 3.x ([MS-SMB2] 3.2.1.5): taken from SMB2_CREATE_RESPONSE_LEASE_V2 (3.2.5.7.5) and from
    /// Lease Break Notifications (3.2.5.19.2) only when the epoch advances, and sent back in
    /// SMB2_CREATE_REQUEST_LEASE_V2 when an open is reestablished (3.2.4.4).
    /// </summary>
    internal static class ComplianceClientLeaseEpochScenarios
    {
        private const string ShareName = "share";
        private const uint ReadWriteDelete = 0xC0010000U;
        private const uint ShareAll = 0x00000007U;
        private const Smb2LeaseState Rwh = Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
        private const Smb2LeaseState Rh = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching;
        private const Smb2LeaseState R = Smb2LeaseState.ReadCaching;

        /// <summary>
        /// [MS-SMB2] 3.2.4.3.8 and 3.2.5.7.5: a new lease is requested with Epoch 0; the granted Epoch becomes
        /// File.LeaseEpoch; a later grant with the same epoch changes nothing and one with an older epoch is not applied.
        /// </summary>
        internal static async Task CreateEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            byte[] leaseKey = Guid.NewGuid().ToByteArray();
            ushort? firstRequestEpoch = null;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage first = await ComplianceClientScriptSteps.CreateAsync(connection, 0x41, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, Rwh, 1) }, scriptToken).ConfigureAwait(false);
                    firstRequestEpoch = ComplianceClientScriptSteps.RequestLeaseEpoch(first);
                    await ComplianceClientScriptSteps.CreateAsync(connection, 0x42, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, Rwh, 1) }, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, 0x43, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, R, 0) }, scriptToken).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle first = await OpenLeasedAsync(client, tree, "epoch-a.txt", leaseKey, false, clientToken).ConfigureAwait(false);
                    TestAssertions.Equal((ushort)1, first.LeaseEpoch, "[MS-SMB2] 3.2.5.7.5: File.LeaseEpoch takes the Epoch of the SMB2_CREATE_RESPONSE_LEASE_V2.");
                    TestAssertions.True(client.Session.TryGetLeaseEpoch(leaseKey, out ushort tracked) && tracked == 1, "The session tracks the epoch per lease key.");

                    OpenCifsClientOpenHandle second = await OpenLeasedAsync(client, tree, "epoch-a.txt", leaseKey, false, clientToken).ConfigureAwait(false);
                    TestAssertions.Equal((ushort)1, second.LeaseEpoch, "[MS-SMB2] 3.2.5.7.5: a grant with the same epoch is no change.");
                    TestAssertions.Equal(Rwh, second.LeaseState, "The lease state is unchanged.");

                    OpenCifsClientOpenHandle third = await OpenLeasedAsync(client, tree, "epoch-a.txt", leaseKey, false, clientToken).ConfigureAwait(false);
                    TestAssertions.Equal((ushort)1, third.LeaseEpoch, "[MS-SMB2] 3.2.5.7.5: an epoch behind File.LeaseEpoch is not applied.");
                    TestAssertions.Equal(Rwh, third.LeaseState, "[MS-SMB2] 3.2.5.7.5: the open reports File.LeaseState, not the stale grant.");
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal<ushort?>(0, firstRequestEpoch, "[MS-SMB2] 3.2.4.3.8: a new lease request carries Epoch 0.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.19.2: a lease break whose NewEpoch advances File.LeaseEpoch is applied (state, epoch,
        /// acknowledgment); one whose NewEpoch equals File.LeaseEpoch is stale and ignored (no state change, no
        /// acknowledgment); a break that keeps the state but skips an epoch tells the application to purge its cache.
        /// </summary>
        internal static async Task BreakEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            byte[] leaseKey = Guid.NewGuid().ToByteArray();
            Smb2LeaseState firstAck = Smb2LeaseState.None;
            Smb2LeaseState secondAck = Smb2LeaseState.None;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.CreateAsync(connection, 0x51, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, Rwh, 1) }, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, Rwh, Rh, 2, ackRequired: true, scriptToken).ConfigureAwait(false);
                    firstAck = await ComplianceClientScriptSteps.AcknowledgeLeaseBreakAsync(connection, scriptToken).ConfigureAwait(false);

                    // Stale: NewEpoch equals File.LeaseEpoch. Then a real break two epochs ahead.
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, Rh, R, 2, ackRequired: true, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, Rh, R, 4, ackRequired: true, scriptToken).ConfigureAwait(false);
                    secondAck = await ComplianceClientScriptSteps.AcknowledgeLeaseBreakAsync(connection, scriptToken).ConfigureAwait(false);

                    // Same state, epoch skipped: purge.
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, R, R, 6, ackRequired: false, scriptToken).ConfigureAwait(false);

                    // The ECHO proves no acknowledgment was sent for the stale break.
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: ComplianceClientScriptSteps.SessionId).ConfigureAwait(false);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle open = await OpenLeasedAsync(client, tree, "epoch-b.txt", leaseKey, false, clientToken).ConfigureAwait(false);

                    OpenCifsClientLeaseBreakNotification applied = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.False(applied.IsStale, "[MS-SMB2] 3.2.5.19.2: NewEpoch 2 advances File.LeaseEpoch 1.");
                    TestAssertions.Equal((ushort)1, applied.PreviousEpoch, "The break starts from epoch 1.");
                    TestAssertions.Equal((ushort)2, applied.NewEpoch, "[MS-SMB2] 3.2.5.19.2: File.LeaseEpoch is set to NewEpoch.");
                    TestAssertions.True(applied.WasAcknowledged, "The applied break is acknowledged.");

                    OpenCifsClientLeaseBreakNotification stale = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.True(stale.IsStale, "[MS-SMB2] 3.2.5.19.2: NewEpoch equal to File.LeaseEpoch is not applied.");
                    TestAssertions.False(stale.WasAcknowledged, "A stale break is not acknowledged.");
                    TestAssertions.Equal(Rh, stale.NewLeaseState, "A stale break leaves File.LeaseState as it was.");
                    TestAssertions.Equal(Rh, open.LeaseState, "The open keeps RH after the stale break.");

                    OpenCifsClientLeaseBreakNotification jumped = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.False(jumped.IsStale, "[MS-SMB2] 3.2.5.19.2: NewEpoch 4 advances File.LeaseEpoch 2.");
                    TestAssertions.Equal(R, jumped.NewLeaseState, "The break goes to R.");
                    TestAssertions.Equal((ushort)4, jumped.NewEpoch, "File.LeaseEpoch is 4.");
                    TestAssertions.True(jumped.WasAcknowledged, "The applied break is acknowledged.");

                    OpenCifsClientLeaseBreakNotification purge = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.False(purge.IsStale, "NewEpoch 6 advances File.LeaseEpoch 4.");
                    TestAssertions.True(purge.RequiresCachePurge, "[MS-SMB2] 3.2.5.19.2: an unchanged state with (NewEpoch - File.LeaseEpoch) > 1 means purge the cache.");
                    TestAssertions.False(purge.WasAcknowledged, "No acknowledgment was requested.");
                    TestAssertions.Equal((ushort)6, open.LeaseEpoch, "The open reports File.LeaseEpoch 6.");
                    TestAssertions.True(client.Session.TryGetLeaseEpoch(leaseKey, out ushort tracked) && tracked == 6, "The session tracks File.LeaseEpoch 6.");
                    await client.EchoAsync(clientToken).ConfigureAwait(false);
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal(Rh, firstAck, "[MS-SMB2] 3.2.5.19.2: the acknowledgment carries File.LeaseState RH.");
            TestAssertions.Equal(R, secondAck, "[MS-SMB2] 3.2.5.19.2: the acknowledgment after the stale break carries R; the stale break was not acknowledged.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.4: a durable open that used a lease is reestablished with SMB2_CREATE_REQUEST_LEASE_V2 whose
        /// LeaseState is File.LeaseState and whose Epoch is File.LeaseEpoch.
        /// </summary>
        internal static async Task ReconnectEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            byte[] leaseKey = Guid.NewGuid().ToByteArray();
            ushort? reconnectEpoch = null;
            Smb2LeaseState? reconnectState = null;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: true, scriptToken).ConfigureAwait(false);
                    Smb2CreateContext durable = new Smb2DurableHandleResponseV2Context { Timeout = 60000 }.ToCreateContext();
                    await ComplianceClientScriptSteps.CreateAsync(connection, 0x61, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, Rwh, 3), durable }, scriptToken).ConfigureAwait(false);
                    await ComplianceClientScriptSteps.SendLeaseBreakAsync(connection, leaseKey, Rwh, Rh, 4, ackRequired: false, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage reconnect = await ComplianceClientScriptSteps.CreateAsync(connection, 0x61, Smb2OplockLevel.Lease, new[] { ComplianceClientScriptSteps.LeaseV2(leaseKey, Rh, 4), durable }, scriptToken).ConfigureAwait(false);
                    reconnectEpoch = ComplianceClientScriptSteps.RequestLeaseEpoch(reconnect);
                    reconnectState = ComplianceClientScriptSteps.RequestLeaseState(reconnect);
                    await connection.DrainAsync(ComplianceClientScriptSteps.SessionId, scriptToken, ComplianceClientScriptRunner.CloseTimeout).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientScriptRunner.Options(dialect, port), clientToken).ConfigureAwait(false);
                    OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ShareName, clientToken).ConfigureAwait(false);
                    OpenCifsClientOpenHandle open = await OpenLeasedAsync(client, tree, "epoch-c.txt", leaseKey, true, clientToken).ConfigureAwait(false);
                    TestAssertions.True(open.CanReconnectDurably, "The open is durable.");
                    OpenCifsClientLeaseBreakNotification broken = await client.WaitForLeaseBreakAsync(clientToken).ConfigureAwait(false);
                    TestAssertions.Equal((ushort)4, broken.NewEpoch, "File.LeaseEpoch is 4 after the break.");
                    OpenCifsClientOpenHandle reopened = await client.ReconnectDurableOpenAsync(tree, open, clientToken).ConfigureAwait(false);
                    TestAssertions.Equal((ushort)4, reopened.LeaseEpoch, "The reestablished open keeps File.LeaseEpoch.");
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal<ushort?>(4, reconnectEpoch, "[MS-SMB2] 3.2.4.4: the reestablishment's lease context carries Epoch = File.LeaseEpoch.");
            TestAssertions.Equal<Smb2LeaseState?>(Rh, reconnectState, "[MS-SMB2] 3.2.4.4: the reestablishment's lease context carries LeaseState = File.LeaseState.");
        }

        private static Task<OpenCifsClientOpenHandle> OpenLeasedAsync(OpenCifsClientConnection client, OpenCifsClientTreeHandle tree, string path, byte[] leaseKey, bool durable, CancellationToken token)
        {
            return client.OpenAsync(
                tree,
                path,
                desiredAccess: ReadWriteDelete,
                shareAccess: ShareAll,
                createDisposition: Smb2CreateDisposition.OpenIf,
                cancellationToken: token,
                requestedOplockLevel: Smb2OplockLevel.Lease,
                requestDurableHandle: durable,
                requestedLeaseState: Rwh,
                leaseKey: leaseKey);
        }
    }
}
