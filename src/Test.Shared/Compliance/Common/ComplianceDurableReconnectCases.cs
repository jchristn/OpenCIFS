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
    /// The reconnect validation of [MS-SMB2] 3.3.5.9.7 (SMB2_CREATE_DURABLE_HANDLE_RECONNECT) and 3.3.5.9.12
    /// (SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2): which name checks apply, which extra durable contexts fail the
    /// reconnect, and with which status.
    /// </summary>
    internal static class ComplianceDurableReconnectCases
    {
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint LeaseWrite = 0x04;
        private const uint DurableFlagPersistent = 0x00000002;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "DurableReconnect.V1OplockAnyName", "A DHnC reconnect of an open without a lease is not checked against the file name: another name reclaims the open ([MS-SMB2] 3.3.5.9.7)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    token => RunAfterDisconnectAsync(dialect, "v1-any-name.txt", oplock: ComplianceRequests.OplockBatch, lease: null, ComplianceRequests.DurableV1Request(), token, async (peer, open, innerToken) =>
                    {
                        ComplianceMessage reconnect = await peer.CreateAsync("__non_existing_fname__", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC under another name");
                        ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                        TestAssertions.Equal(open.PersistentFileId, reclaimed.PersistentFileId, "The reconnect returns the durable FileId.Persistent.");
                        ComplianceMessage again = await peer.CreateAsync("v1-any-name.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, again, dialect, "A second DHnC while the open has a session (3.3.5.9.7 step 6)");
                        await peer.CloseAsync(reclaimed, innerToken).ConfigureAwait(false);
                    }))
            };

            if (dialect != SmbDialect.Smb2002)
            {
                cases.Add(ComplianceCase.Create(dialect, "DurableReconnect.V1LeasedNameMismatch", "A DHnC reconnect of a leased open naming another file fails with STATUS_INVALID_PARAMETER, and the open stays reclaimable ([MS-SMB2] 3.3.5.9.7 step 5)",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    token =>
                    {
                        Guid leaseKey = Guid.NewGuid();
                        ComplianceCreateContext lease = LeaseFor(dialect, leaseKey);
                        return RunAfterDisconnectAsync(dialect, "v1-leased.txt", ComplianceRequests.OplockLease, lease, ComplianceRequests.DurableV1Request(), token, async (peer, open, innerToken) =>
                        {
                            ComplianceMessage wrong = await peer.CreateAsync("v1-leased-other.txt", innerToken, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.InvalidParameter, wrong, dialect, "DHnC of a leased open under another name");
                            ComplianceMessage right = await peer.CreateAsync("v1-leased.txt", innerToken, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, right, "DHnC under the open's name");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(right.Body), innerToken).ConfigureAwait(false);
                        });
                    }));
            }

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "DurableReconnect.V2WithOtherDurableContext", "A DH2C reconnect that also carries SMB2_CREATE_DURABLE_HANDLE_REQUEST or SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 fails with STATUS_OBJECT_NAME_NOT_FOUND; DHnC with a V2 context fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9.12 step 2.14, 3.3.5.9.7 step 2)",
                    ComplianceCase.Ids("FEAT.DURABLE.V2_RECONNECT"),
                    token =>
                    {
                        Guid createGuid = Guid.NewGuid();
                        return RunAfterDisconnectAsync(dialect, "v2-blob.txt", ComplianceRequests.OplockBatch, null, ComplianceRequests.DurableV2Request(createGuid, 60000, 0), token, async (peer, open, innerToken) =>
                        {
                            ComplianceCreateContext reconnect = ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0);
                            ComplianceMessage withV1 = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { reconnect, ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, withV1, dialect, "DH2C with DHnQ");
                            ComplianceMessage withV2 = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { reconnect, ComplianceRequests.DurableV2Request(Guid.NewGuid(), 60000, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, withV2, dialect, "DH2C with DH2Q");
                            ComplianceMessage v1WithV2 = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId), ComplianceRequests.DurableV2Request(Guid.NewGuid(), 60000, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.InvalidParameter, v1WithV2, dialect, "DHnC with DH2Q");
                            ComplianceMessage zeroGuid = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, Guid.Empty, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, zeroGuid, dialect, "DH2C with a zero CreateGuid matches no open (3.3.5.9.12 step 2.1)");
                            ComplianceMessage persistent = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, DurableFlagPersistent) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.InvalidParameter, persistent, dialect, "DH2C with SMB2_DHANDLE_FLAG_PERSISTENT for an open that is not persistent (3.3.5.9.12 step 2.16)");
                            ComplianceMessage clean = await peer.CreateAsync("v2-blob.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { reconnect }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, clean, "The failed reconnects leave the open reclaimable");
                            TestAssertions.True(ComplianceCreateResponse.Parse(clean.Body).FindContext("DH2Q") == null, "A DH2C reconnect response carries no SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2 ([MS-SMB2] 3.3.5.9.12 \"Response Construction\").");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(clean.Body), innerToken).ConfigureAwait(false);
                        });
                    }));
                cases.Add(ComplianceCase.Create(dialect, "DurableReconnect.V1ReclaimsV2Open", "A DHnC reconnect reclaims an open made durable with SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, since 3.3.5.9.7 does not check how the open was made durable",
                    ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                    token =>
                    {
                        return RunAfterDisconnectAsync(dialect, "v2-by-v1.txt", ComplianceRequests.OplockBatch, null, ComplianceRequests.DurableV2Request(Guid.NewGuid(), 60000, 0), token, async (peer, open, innerToken) =>
                        {
                            ComplianceMessage reclaimed = await peer.CreateAsync("v2-by-v1.txt", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, reclaimed, "DHnC of a DH2Q open");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(reclaimed.Body), innerToken).ConfigureAwait(false);
                        });
                    }));
                cases.Add(ComplianceCase.Create(dialect, "DurableReconnect.V2NameRules", "A DH2C reconnect of an open without a lease reclaims it under any name; a leased open under another name fails with STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.12 step 2.15)",
                    ComplianceCase.Ids("FEAT.DURABLE.V2_RECONNECT"),
                    async token =>
                    {
                        Guid oplockGuid = Guid.NewGuid();
                        await RunAfterDisconnectAsync(dialect, "v2-any-name.txt", ComplianceRequests.OplockBatch, null, ComplianceRequests.DurableV2Request(oplockGuid, 60000, 0), token, async (peer, open, innerToken) =>
                        {
                            ComplianceMessage other = await peer.CreateAsync("__non_existing_fname__", innerToken, oplock: ComplianceRequests.OplockBatch, contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, oplockGuid, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, other, "DH2C of an oplock open under another name");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(other.Body), innerToken).ConfigureAwait(false);
                        }).ConfigureAwait(false);

                        Guid leaseGuid = Guid.NewGuid();
                        ComplianceCreateContext lease = LeaseFor(dialect, Guid.NewGuid());
                        await RunAfterDisconnectAsync(dialect, "v2-leased.txt", ComplianceRequests.OplockLease, lease, ComplianceRequests.DurableV2Request(leaseGuid, 60000, 0), token, async (peer, open, innerToken) =>
                        {
                            ComplianceMessage wrong = await peer.CreateAsync("v2-leased-other.txt", innerToken, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, leaseGuid, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, wrong, dialect, "DH2C of a leased open under another name");
                            ComplianceMessage right = await peer.CreateAsync("v2-leased.txt", innerToken, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, leaseGuid, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, right, "DH2C under the open's name");
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(right.Body), innerToken).ConfigureAwait(false);
                        }).ConfigureAwait(false);
                    }));
            }

            return cases;
        }

        private static ComplianceCreateContext LeaseFor(SmbDialect dialect, Guid leaseKey)
        {
            return dialect == SmbDialect.Smb21
                ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle | LeaseWrite)
                : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle | LeaseWrite, Guid.Empty, 0, 0);
        }

        /// <summary>
        /// Create a durable open, drop the connection, and run <paramref name="afterDisconnect" /> on a new connection
        /// with the same ClientGuid.
        /// </summary>
        private static async Task RunAfterDisconnectAsync(
            SmbDialect dialect,
            string name,
            byte oplock,
            ComplianceCreateContext? lease,
            ComplianceCreateContext durable,
            CancellationToken token,
            Func<ComplianceTreeContext, ComplianceCreateResponse, CancellationToken, Task> afterDisconnect)
        {
            ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
            ComplianceTreeContext? peer = null;

            try
            {
                Guid clientGuid = tree.Connection.ClientGuid;
                ComplianceCreateContext[] contexts = lease == null ? new ComplianceCreateContext[] { durable } : new ComplianceCreateContext[] { lease, durable };
                ComplianceMessage created = await tree.CreateAsync(name, token, oplock: oplock, contexts: contexts).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.True(open.FindContext("DHnQ") != null || open.FindContext("DH2Q") != null, "Durable handle granted.");
                await tree.Connection.DisposeAsync().ConfigureAwait(false);
                await Task.Delay(200, token).ConfigureAwait(false);
                peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                await afterDisconnect(peer, open, token).ConfigureAwait(false);
            }
            finally
            {
                if (peer != null)
                {
                    await peer.DisposeAsync().ConfigureAwait(false);
                }

                await tree.Server.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}
