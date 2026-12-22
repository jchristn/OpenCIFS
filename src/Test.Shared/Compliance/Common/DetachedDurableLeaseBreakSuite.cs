namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// A durable open holding an RHW lease loses its connection, and another client then opens the file with an RHW
    /// lease of its own. The write break (RHW to RH) cannot be sent: no open of the lease has a connection and no
    /// connection of the lease's ClientGuid is left, so [MS-SMB2] 3.3.4.7 sets Lease.Held to FALSE and completes the
    /// break with NONE. The new open is granted RHW, and the old open, a leased open without handle caching, can no
    /// longer be reconnected (3.3.5.9.7: STATUS_OBJECT_NAME_NOT_FOUND). The second CREATE is sent 0 to 400 ms after
    /// the holder's connection closes, so it lands before, during and after the server detaches the durable open.
    /// smbtorture smb2.durable-open.lease, which failed intermittently (RH granted) when the break reached the open
    /// while or after it was detached.
    /// </summary>
    internal static class DetachedDurableLeaseBreakSuite
    {
        internal const string SuiteId = "Durable-DetachedLeaseBreak";

        private const uint ReadCaching = 0x01;

        private const uint HandleCaching = 0x02;

        private const uint WriteCaching = 0x04;

        private const uint FullCaching = ReadCaching | HandleCaching | WriteCaching;

        private static readonly int[] _DelaysMs = new int[] { 0, 0, 0, 1, 2, 5, 10, 20, 50, 100, 200, 400 };

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            SmbDialect[] dialects = new SmbDialect[] { SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

            foreach (SmbDialect dialect in dialects)
            {
                SmbDialect captured = dialect;
                cases.Add(new TestCaseDescriptor(
                    suiteId: SuiteId,
                    caseId: "WriteBreakWithoutConnectionGrantsFullLease-" + ComplianceDialects.Name(dialect).Replace(".", "-", StringComparison.Ordinal),
                    displayName: "At " + ComplianceDialects.Name(dialect) + ", a second client's RHW lease request on a file whose durable RHW-lease open lost its connection is granted RHW, and the old open cannot be reconnected ([MS-SMB2] 3.3.4.7, 3.3.5.9.7)",
                    executeAsync: token => WriteBreakWithoutConnectionGrantsFullLeaseAsync(captured, token)));
            }

            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Lease break of a durable open without a connection",
                cases: cases);
        }

        private static async Task WriteBreakWithoutConnectionGrantsFullLeaseAsync(SmbDialect dialect, CancellationToken token)
        {
            ComplianceTreeContext first = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
            ComplianceTreeContext? peer = null;
            ComplianceTreeContext? holder = null;
            ComplianceTreeContext? reclaimer = null;

            try
            {
                peer = await first.OpenPeerAsync(token).ConfigureAwait(false);

                for (int round = 0; round < _DelaysMs.Length; round++)
                {
                    string roundText = round.ToString(CultureInfo.InvariantCulture);
                    string name = "detached-lease-" + roundText + ".dat";
                    holder = await first.OpenPeerAsync(token).ConfigureAwait(false);
                    Guid holderClientGuid = holder.Connection.ClientGuid;
                    Guid holderLeaseKey = Guid.NewGuid();
                    ComplianceMessage response = await holder.CreateAsync(
                        name,
                        token,
                        disposition: ComplianceRequests.DispositionCreate,
                        oplock: ComplianceRequests.OplockLease,
                        contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(holderLeaseKey, FullCaching), ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, response, "Durable CREATE with an RHW lease, round " + roundText);
                    ComplianceCreateResponse held = ComplianceCreateResponse.Parse(response.Body);
                    TestAssertions.True(held.FindContext("DHnQ") != null, "Durable handle granted, round " + roundText + ".");
                    TestAssertions.Equal(FullCaching, LeaseState(held), "The holder is granted RHW, round " + roundText + ".");

                    // The holder's connection goes away without a LOGOFF, then the second client opens the file.
                    await holder.DisposeAsync().ConfigureAwait(false);
                    holder = null;
                    await Task.Delay(_DelaysMs[round], token).ConfigureAwait(false);

                    ComplianceMessage second = await peer.CreateAsync(
                        name,
                        token,
                        disposition: ComplianceRequests.DispositionOpen,
                        oplock: ComplianceRequests.OplockLease,
                        contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(Guid.NewGuid(), FullCaching), ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, second, "Second client's CREATE " + _DelaysMs[round] + " ms after the holder's connection closed, round " + roundText);
                    ComplianceCreateResponse opened = ComplianceCreateResponse.Parse(second.Body);
                    TestAssertions.Equal(
                        FullCaching,
                        LeaseState(opened),
                        "[MS-SMB2] 3.3.4.7: the write break of the disconnected lease cannot be sent, so the lease is completed with NONE and the second client is granted RHW (round " + roundText + ", CREATE " + _DelaysMs[round] + " ms after the disconnect).");

                    // The old client comes back: its open lost handle caching and cannot be reclaimed.
                    reclaimer = await first.OpenPeerAsync(token, holderClientGuid).ConfigureAwait(false);
                    ComplianceMessage reclaim = await reclaimer.CreateAsync(
                        name,
                        token,
                        oplock: ComplianceRequests.OplockLease,
                        contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV1Reconnect(held.PersistentFileId, held.VolatileFileId), ComplianceRequests.LeaseV1(holderLeaseKey, FullCaching) }).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.ObjectNameNotFound, reclaim, "[MS-SMB2] 3.3.5.9.7: the durable reconnect of the open whose lease was lost fails, round " + roundText);
                    await reclaimer.DisposeAsync().ConfigureAwait(false);
                    reclaimer = null;
                    ComplianceAssert.Status(NtStatus.Success, await peer.CloseAsync(opened, token).ConfigureAwait(false), "CLOSE of the second open, round " + roundText);
                }
            }
            finally
            {
                if (reclaimer != null)
                {
                    await reclaimer.DisposeAsync().ConfigureAwait(false);
                }

                if (holder != null)
                {
                    await holder.DisposeAsync().ConfigureAwait(false);
                }

                if (peer != null)
                {
                    await peer.DisposeAsync().ConfigureAwait(false);
                }

                await first.Server.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static uint LeaseState(ComplianceCreateResponse response)
        {
            ComplianceCreateContext? lease = response.FindContext("RqLs");

            if (lease == null || lease.Data.Length < 20)
            {
                throw new InvalidOperationException("The CREATE response carries no SMB2_CREATE_RESPONSE_LEASE context.");
            }

            return BinaryPrimitives.ReadUInt32LittleEndian(lease.Data.AsSpan(16, 4));
        }
    }
}
