namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Client cases against a scripted server for response dispatch ([MS-SMB2] 3.2.5.1, 3.2.5.19), lease epochs
    /// (3.2.4.3.8, 3.2.4.4, 3.2.5.7.5, 3.2.5.19.2) and the bounded end of a session (3.2.4.22, 3.2.4.23, 3.2.6.1).
    /// </summary>
    internal static class ComplianceClientDispatchCaseSet
    {
        internal static void AddCases(List<TestCaseDescriptor> cases, SmbDialect dialect)
        {
            cases.Add(ComplianceCase.Create(dialect, "ClientDefersBreakDuringRequest", "client keeps an oplock break that arrives before the response of the request in flight", ComplianceCase.Ids("CLIENT.DISPATCH.BREAK_DEFERRED"), token => ComplianceClientDispatchScenarios.BreakDuringRequestAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDefersBreakDuringAbandonedDrain", "client keeps an oplock break that arrives while it drains an abandoned response", ComplianceCase.Ids("CLIENT.DISPATCH.BREAK_DEFERRED"), token => ComplianceClientDispatchScenarios.BreakDuringAbandonedDrainAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDiscardsUnmatchedMessages", "client discards a non-break MessageId 0xFFFFFFFFFFFFFFFF message and a response to no outstanding request", ComplianceCase.Ids("CLIENT.DISPATCH.DISCARD_UNMATCHED"), token => ComplianceClientDispatchScenarios.DiscardUnmatchedAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientKeepsCompoundMemberPending", "client keeps a compound member pending after STATUS_PENDING until its final response", ComplianceCase.Ids("CLIENT.DISPATCH.COMPOUND_PENDING"), token => ComplianceClientDispatchScenarios.CompoundInterimAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientLogoffUnansweredIsBounded", "client DisposeAsync completes within DisconnectTimeoutMs when LOGOFF is not answered", ComplianceCase.Ids("CLIENT.LOGOFF.BOUNDED"), token => ComplianceClientLogoffScenarios.UnansweredAsync(dialect, tree: false, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientTreeDisconnectUnansweredIsBounded", "client DisposeAsync completes within DisconnectTimeoutMs when TREE_DISCONNECT is not answered", ComplianceCase.Ids("CLIENT.LOGOFF.BOUNDED"), token => ComplianceClientLogoffScenarios.UnansweredAsync(dialect, tree: true, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDisposeAfterPeerClose", "client DisposeAsync returns at once when the server already closed the connection", ComplianceCase.Ids("CLIENT.LOGOFF.BOUNDED"), token => ComplianceClientLogoffScenarios.PeerClosedAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDisconnectHonorsCancellation", "client DisconnectAsync stops waiting for LOGOFF when cancelled", ComplianceCase.Ids("CLIENT.LOGOFF.BOUNDED"), token => ComplianceClientLogoffScenarios.DisconnectCancelledAsync(dialect, token)));

            if (dialect >= SmbDialect.Smb21)
            {
                cases.Add(ComplianceCase.Create(dialect, "ClientRoutesOplockAndLeaseBreaks", "client delivers pending oplock and lease breaks to the waiter for their kind", ComplianceCase.Ids("CLIENT.DISPATCH.BREAK_ROUTING"), token => ComplianceClientDispatchScenarios.BreakRoutingAsync(dialect, token)));
            }

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "ClientTracksCreateLeaseEpoch", "client takes File.LeaseEpoch from SMB2_CREATE_RESPONSE_LEASE_V2 only when it advances", ComplianceCase.Ids("CLIENT.LEASE.EPOCH_CREATE"), token => ComplianceClientLeaseEpochScenarios.CreateEpochAsync(dialect, token)));
                cases.Add(ComplianceCase.Create(dialect, "ClientAppliesLeaseBreakEpochRule", "client applies lease breaks whose NewEpoch advances and ignores stale ones", ComplianceCase.Ids("CLIENT.LEASE.EPOCH_BREAK"), token => ComplianceClientLeaseEpochScenarios.BreakEpochAsync(dialect, token)));
                cases.Add(ComplianceCase.Create(dialect, "ClientSendsLeaseEpochOnReconnect", "client sends File.LeaseEpoch and File.LeaseState when it reestablishes a leased durable open", ComplianceCase.Ids("CLIENT.LEASE.EPOCH_RECONNECT"), token => ComplianceClientLeaseEpochScenarios.ReconnectEpochAsync(dialect, token)));
            }
        }
    }
}
