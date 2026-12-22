namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// A durable open with a read-handle lease and no sharing, whose connection is lost while another client's open
    /// conflicts with it: the handle break finds no connection, so the open is closed ([MS-SMB2] 3.3.4.7) and the
    /// conflicting open succeeds ([MS-FSA] 2.1.5.1.2). The holder's connection closes 0 to 190 ms after the
    /// conflicting CREATE is sent, so the loss lands before, during and after the handle break; the holder never
    /// acknowledges. smbtorture smb2.durable-open.open2-lease.
    /// </summary>
    internal static class ComplianceDurableLeaseBreakOnDisconnectCases
    {
        private const int Rounds = 20;

        private const uint ReadHandleCaching = 0x01 | 0x02;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (dialect == SmbDialect.Smb2002)
            {
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "Durable.LeaseHandleBreakRacingDisconnectClosesOpen", "A conflicting open that breaks the handle caching of a durable RH-lease open while that open's connection is being lost succeeds: with no connection left the durable open is closed ([MS-SMB2] 3.3.4.7; [MS-FSA] 2.1.5.1.2)",
                ComplianceCase.Ids("FEAT.DURABLE.V1_RECONNECT"),
                async token =>
                {
                    ComplianceTreeContext first = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    ComplianceTreeContext? peer = null;
                    ComplianceTreeContext? holder = null;

                    try
                    {
                        peer = await first.OpenPeerAsync(token).ConfigureAwait(false);

                        for (int round = 0; round < Rounds; round++)
                        {
                            string name = "durable-lease-race-" + round.ToString(CultureInfo.InvariantCulture) + ".dat";
                            holder = await first.OpenPeerAsync(token).ConfigureAwait(false);
                            ComplianceMessage response = await holder.CreateAsync(
                                name,
                                token,
                                shareAccess: 0,
                                disposition: ComplianceRequests.DispositionCreate,
                                oplock: ComplianceRequests.OplockLease,
                                contexts: new ComplianceCreateContext[] { ComplianceRequests.LeaseV1(Guid.NewGuid(), ReadHandleCaching), ComplianceRequests.DurableV1Request() }).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, response, "Durable CREATE with an RH lease and no sharing, round " + round);
                            TestAssertions.True(ComplianceCreateResponse.Parse(response.Body).FindContext("DHnQ") != null, "Durable handle granted, round " + round + ".");

                            Task<ComplianceMessage> pending = peer.CreateAsync(name, token, disposition: ComplianceRequests.DispositionOpen);
                            await Task.Delay(round * 10, token).ConfigureAwait(false);
                            await holder.DisposeAsync().ConfigureAwait(false);
                            holder = null;
                            ComplianceMessage conflicting = await pending.ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, conflicting, "Conflicting CREATE as the durable open's connection is lost, round " + round);
                            await peer.CloseAsync(ComplianceCreateResponse.Parse(conflicting.Body), token).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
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
                }));

            return cases;
        }
    }
}
