namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;
    using static OpenCIFS.Server.Tests.Shared.ServerTestSupport;

    /// <summary>
    /// SMB2_CREATE_REQUEST_LEASE_V2 handling ([MS-SMB2] 3.3.5.9.11): V1 and V2 selection by dialect and by request,
    /// lease epochs on grants, promotions and breaks ([MS-SMB2] 3.3.4.7, 2.2.23.2), parent lease keys, the "RqLs" size
    /// check of 3.3.5.9, lease keys reused for another file, directory lease requests without
    /// SMB2_GLOBAL_CAP_DIRECTORY_LEASING, and a break between two instances sharing one state store. Each case runs per
    /// dialect.
    /// </summary>
    internal static class ServerLeaseV2Suite
    {
        internal const string SuiteId = "Server-LeaseV2";

        private const uint GenericRead = 0x80000000U;

        private const uint GenericReadWrite = 0xC0000000U;

        private const uint ShareAll = 0x00000007U;

        private const string FileName = "lease.txt";

        private const string OtherFileName = "other.txt";

        private const string DirectoryName = "leasedir";

        private const ushort InitialEpoch = 0x4711;

        private static readonly Smb2LeaseState _ReadHandleWrite = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching;

        private static readonly Smb2LeaseState _ReadHandle = Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching;

        private static readonly SmbDialect[] _Smb3Dialects = new[] { SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

        private static readonly SmbDialect[] _LeaseDialects = new[] { SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            for (int index = 0; index < _Smb3Dialects.Length; index++)
            {
                SmbDialect dialect = _Smb3Dialects[index];
                string tag = DialectTag(dialect);
                cases.Add(Case("V2GrantIncrementsEpoch" + tag, "A new V2 lease is granted with a V2 response whose epoch is the request epoch plus one (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2GrantIncrementsEpochAsync(dialect, token)));
                cases.Add(Case("V2ParentLeaseKeyEchoed" + tag, "A V2 request with SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET gets the flag and the parent lease key back (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2ParentLeaseKeyEchoedAsync(dialect, token)));
                cases.Add(Case("V2PromotionIncrementsEpoch" + tag, "Promoting a V2 lease increments its epoch once and a request for the same state does not (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2PromotionIncrementsEpochAsync(dialect, token)));
                cases.Add(Case("V1RequestGetsV1Response" + tag, "A V1 lease request on an SMB 3.x connection gets a V1 response (" + tag + ", [MS-SMB2] 3.3.5.9.8)", token => V1RequestGetsV1ResponseAsync(dialect, token)));
                cases.Add(Case("V2LeaseKeyForOtherFileIsInvalidParameter" + tag, "A V2 lease key already used for another file fails the CREATE with STATUS_INVALID_PARAMETER (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2LeaseKeyForOtherFileIsInvalidParameterAsync(dialect, token)));
                cases.Add(Case("V2LeaseKeyReusableAfterDeleteOnClose" + tag, "A V2 lease key whose file was opened delete-on-close may be used for another file (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2LeaseKeyReusableAfterDeleteOnCloseAsync(dialect, token)));
                cases.Add(Case("V2BreakCarriesNewEpoch" + tag, "A V2 lease break carries NewEpoch as the lease epoch plus one, and the next break adds one more (" + tag + ", [MS-SMB2] 3.3.4.7, 2.2.23.2)", token => V2BreakCarriesNewEpochAsync(dialect, token)));
                cases.Add(Case("V2DirectoryRequestGetsNoLease" + tag, "When the client does not set SMB2_GLOBAL_CAP_DIRECTORY_LEASING a V2 lease request on a directory is granted no lease (" + tag + ", [MS-SMB2] 3.3.5.9.11)", token => V2DirectoryRequestGetsNoLeaseAsync(dialect, token)));
                cases.Add(Case("V2BreakAcrossInstancesCarriesNewEpoch" + tag, "A V2 lease held on one instance is broken by an open on another instance sharing the store, with NewEpoch set (" + tag + ", [MS-SMB2] 3.3.4.7)", token => V2BreakAcrossInstancesCarriesNewEpochAsync(dialect, token)));
            }

            for (int index = 0; index < _LeaseDialects.Length; index++)
            {
                SmbDialect dialect = _LeaseDialects[index];
                string tag = DialectTag(dialect);
                cases.Add(Case("V1ReservedFieldsIgnored" + tag, "A V1 lease request with nonzero LeaseFlags and LeaseDuration and unknown lease-state bits is granted, with the unknown bits ignored (" + tag + ", [MS-SMB2] 2.2.13.2.8)", token => V1ReservedFieldsIgnoredAsync(dialect, token)));
                cases.Add(Case("InvalidLeaseContextSizeIsInvalidParameter" + tag, "An \"RqLs\" context neither 0x20 nor 0x34 bytes with a lease request fails with STATUS_INVALID_PARAMETER (" + tag + ", [MS-SMB2] 3.3.5.9)", token => InvalidLeaseContextSizeIsInvalidParameterAsync(dialect, token)));
            }

            cases.Add(Case("V2RequestIgnoredOnSmb21", "A V2 lease request on an SMB 2.1 connection is ignored and no lease is granted ([MS-SMB2] 3.3.5.9.11)", V2RequestIgnoredOnSmb21Async));
            cases.Add(Case("V1BreakCarriesZeroEpochOnSmb21", "An SMB 2.1 lease break carries NewEpoch zero ([MS-SMB2] 2.2.23.2, 3.3.4.7)", V1BreakCarriesZeroEpochOnSmb21Async));
            cases.Add(Case("V1BreakCarriesZeroEpochOnSmb3", "A V1 lease on an SMB 3.x connection breaks with NewEpoch zero ([MS-SMB2] 3.3.4.7)", V1BreakCarriesZeroEpochOnSmb3Async));
            cases.Add(Case("DirectoryLeasingNotAdvertised", "The server does not advertise SMB2_GLOBAL_CAP_DIRECTORY_LEASING to a client that does not set it and does advertise SMB2_GLOBAL_CAP_LEASING ([MS-SMB2] 3.3.5.4)", DirectoryLeasingNotAdvertisedAsync));
            return new TestSuiteDescriptor(suiteId: SuiteId, displayName: "Server SMB2 lease V2 and lease epochs", cases: cases);
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> execute)
        {
            return new TestCaseDescriptor(suiteId: SuiteId, caseId: caseId, displayName: displayName, executeAsync: execute);
        }

        private static string DialectTag(SmbDialect dialect)
        {
            return dialect switch
            {
                SmbDialect.Smb21 => "Smb21",
                SmbDialect.Smb30 => "Smb30",
                SmbDialect.Smb302 => "Smb302",
                _ => "Smb311"
            };
        }

        private static async Task V2GrantIncrementsEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandleWrite, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The V2 lease open succeeds.");
                TestAssertions.Equal(Smb2OplockLevel.Lease, create.Response.OplockLevel, "The open is granted a lease.");
                Smb2CreateResponseLeaseV2Context lease = GetV2Response(create.Response);
                TestAssertions.SequenceEqual(leaseKey, lease.LeaseKey, "The response carries the lease key.");
                TestAssertions.Equal(_ReadHandleWrite, lease.LeaseState, "The new lease is granted read-handle-write caching.");
                TestAssertions.Equal((ushort)(InitialEpoch + 1), lease.Epoch, "Granting the new lease changes its state, so its epoch is the request epoch plus one.");
                TestAssertions.Equal(Smb2LeaseFlags.None, lease.LeaseFlags, "No parent lease key was set and no break is in progress.");
                TestAssertions.Equal(0UL, lease.LeaseDuration, "LeaseDuration is reserved and zero.");
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);

                // [MS-SMB2] 3.3.4.18: the lease goes with its last open, so the same key starts again from the request epoch.
                OpenCifsServerOperationResult<Smb2CreateResponse> again = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandleWrite, 0x0007), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, again.Status, "The second V2 lease open succeeds.");
                TestAssertions.Equal((ushort)0x0008, GetV2Response(again.Response).Epoch, "A lease created after the last open closed takes the new request's epoch.");
                await CloseAsync(host, context, again.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2ParentLeaseKeyEchoedAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                byte[] parentKey = NewKey();
                Smb2CreateRequestLeaseV2Context request = V2Context(leaseKey, _ReadHandle, 1);
                request.LeaseFlags = Smb2LeaseFlags.ParentLeaseKeySet;
                request.ParentLeaseKey = parentKey;
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithLeaseAsync(host, context, FileName, request, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The V2 lease open with a parent lease key succeeds.");
                Smb2CreateResponseLeaseV2Context lease = GetV2Response(create.Response);
                TestAssertions.Equal(Smb2LeaseFlags.ParentLeaseKeySet, lease.LeaseFlags, "The response sets SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET for a lease with a parent lease key.");
                TestAssertions.SequenceEqual(parentKey, lease.ParentLeaseKey, "The response carries the parent lease key.");

                // A request without the flag for the same lease still reports the lease's parent lease key.
                OpenCifsServerOperationResult<Smb2CreateResponse> second = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, second.Status, "The second open of the lease succeeds.");
                Smb2CreateResponseLeaseV2Context secondLease = GetV2Response(second.Response);
                TestAssertions.Equal(Smb2LeaseFlags.ParentLeaseKeySet, secondLease.LeaseFlags, "Lease.ParentLeaseKey stays set for later opens of the lease.");
                TestAssertions.SequenceEqual(parentKey, secondLease.ParentLeaseKey, "Later opens of the lease report its parent lease key.");
                await CloseAsync(host, context, second.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);

                // A parent lease key in the request without the flag is not the lease's parent lease key.
                Smb2CreateRequestLeaseV2Context unflagged = V2Context(NewKey(), _ReadHandle, 1);
                unflagged.ParentLeaseKey = parentKey;
                OpenCifsServerOperationResult<Smb2CreateResponse> third = await CreateWithLeaseAsync(host, context, OtherFileName, unflagged, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, third.Status, "The V2 lease open with an unflagged parent lease key succeeds.");
                Smb2CreateResponseLeaseV2Context thirdLease = GetV2Response(third.Response);
                TestAssertions.Equal(Smb2LeaseFlags.None, thirdLease.LeaseFlags, "Without the flag the request's ParentLeaseKey is ignored.");
                TestAssertions.SequenceEqual(new byte[16], thirdLease.ParentLeaseKey, "The response carries no parent lease key.");
                await CloseAsync(host, context, third.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2PromotionIncrementsEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                OpenCifsServerOperationResult<Smb2CreateResponse> first = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, Smb2LeaseState.ReadCaching, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, first.Status, "The read lease open succeeds.");
                Smb2CreateResponseLeaseV2Context firstLease = GetV2Response(first.Response);
                TestAssertions.Equal(Smb2LeaseState.ReadCaching, firstLease.LeaseState, "The first open is granted read caching.");
                TestAssertions.Equal((ushort)(InitialEpoch + 1), firstLease.Epoch, "The new lease's epoch is the request epoch plus one.");

                OpenCifsServerOperationResult<Smb2CreateResponse> promoted = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandleWrite, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, promoted.Status, "The promoting open succeeds.");
                Smb2CreateResponseLeaseV2Context promotedLease = GetV2Response(promoted.Response);
                TestAssertions.Equal(_ReadHandleWrite, promotedLease.LeaseState, "A superset request promotes the lease.");
                TestAssertions.Equal((ushort)(InitialEpoch + 2), promotedLease.Epoch, "The promotion increments the epoch by one; the request epoch does not reset it.");

                OpenCifsServerOperationResult<Smb2CreateResponse> same = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandleWrite, 0x0001), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, same.Status, "The same-state open succeeds.");
                Smb2CreateResponseLeaseV2Context sameLease = GetV2Response(same.Response);
                TestAssertions.Equal(_ReadHandleWrite, sameLease.LeaseState, "The lease keeps its state.");
                TestAssertions.Equal((ushort)(InitialEpoch + 2), sameLease.Epoch, "A request that does not change the lease state does not change its epoch.");

                OpenCifsServerOperationResult<Smb2CreateResponse> subset = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, Smb2LeaseState.ReadCaching, 0x0001), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, subset.Status, "The subset open succeeds.");
                Smb2CreateResponseLeaseV2Context subsetLease = GetV2Response(subset.Response);
                TestAssertions.Equal(_ReadHandleWrite, subsetLease.LeaseState, "A request that is not a superset does not change the lease.");
                TestAssertions.Equal((ushort)(InitialEpoch + 2), subsetLease.Epoch, "A request that is not a superset does not change the epoch.");

                await CloseAsync(host, context, subset.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, same.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, promoted.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, first.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V1RequestGetsV1ResponseAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                Smb2CreateRequestLeaseContext request = new Smb2CreateRequestLeaseContext
                {
                    LeaseKey = leaseKey,
                    LeaseState = _ReadHandleWrite
                };
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithContextAsync(host, context, FileName, request.ToCreateContext(), Smb2OplockLevel.Lease, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The V1 lease open succeeds.");
                TestAssertions.Equal(Smb2OplockLevel.Lease, create.Response.OplockLevel, "The open is granted a lease.");
                Smb2CreateContext[] contexts = Smb2CreateContextCodec.Decode(create.Response.CreateContexts);
                TestAssertions.Equal(1, contexts.Length, "The response carries one create context.");
                TestAssertions.True(Smb2CreateResponseLeaseContext.IsMatch(contexts[0]), "A V1 lease request gets an SMB2_CREATE_RESPONSE_LEASE.");
                TestAssertions.Equal(32, contexts[0].Data.Length, "The V1 lease response is 32 bytes.");
                Smb2CreateResponseLeaseContext lease = Smb2CreateResponseLeaseContext.ReadFrom(contexts[0]);
                TestAssertions.Equal(_ReadHandleWrite, lease.LeaseState, "The V1 lease is granted read-handle-write caching.");
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2LeaseKeyForOtherFileIsInvalidParameterAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                OpenCifsServerOperationResult<Smb2CreateResponse> first = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, first.Status, "The first V2 lease open succeeds.");

                OpenCifsServerOperationResult<Smb2CreateResponse> other = await CreateWithLeaseAsync(host, context, OtherFileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.InvalidParameter, other.Status, "The same lease key for another file fails with STATUS_INVALID_PARAMETER.");

                await CloseAsync(host, context, first.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2LeaseKeyReusableAfterDeleteOnCloseAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                Smb2CreateRequest deleteRequest = CreateFileCreateRequest(
                    "doomed.txt",
                    Smb2CreateDisposition.Create,
                    desiredAccess: GenericReadWrite | 0x00010000U,
                    shareAccess: ShareAll,
                    createOptions: Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose);
                deleteRequest.RequestedOplockLevel = Smb2OplockLevel.Lease;
                deleteRequest.CreateContexts = Smb2CreateContextCodec.Encode(new[] { V2Context(leaseKey, _ReadHandle, 1).ToCreateContext() });
                OpenCifsServerOperationResult<Smb2CreateResponse> doomed = await host.HandleCreateAsync(context.SessionId, context.TreeId, deleteRequest, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, doomed.Status, "The delete-on-close V2 lease open succeeds.");

                OpenCifsServerOperationResult<Smb2CreateResponse> other = await CreateWithLeaseAsync(host, context, OtherFileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, other.Status, "With Lease.FileDeleteOnClose set the lease key may name another file.");

                await CloseAsync(host, context, other.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, doomed.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2BreakCarriesNewEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                OpenCifsServerOperationResult<Smb2CreateResponse> leased = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandleWrite, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, leased.Status, "The V2 lease open succeeds.");
                ushort epoch = GetV2Response(leased.Response).Epoch;

                AuthenticatedTreeContext second = AuthenticateAndConnectTree(host);
                Task<OpenCifsServerOperationResult<Smb2CreateResponse>> conflicting = host.HandleCreateAsync(
                    second.SessionId,
                    second.TreeId,
                    CreateFileCreateRequest(FileName, Smb2CreateDisposition.Open, desiredAccess: GenericRead, shareAccess: ShareAll),
                    token);
                Smb2LeaseBreakNotification notification = ReadLeaseBreak(host.WaitForQueuedAsyncResponse());
                TestAssertions.SequenceEqual(leaseKey, notification.LeaseKey, "The break names the lease.");
                TestAssertions.Equal(_ReadHandleWrite, notification.CurrentLeaseState, "The break starts from read-handle-write.");
                TestAssertions.Equal(_ReadHandle, notification.NewLeaseState, "Another open breaks write caching.");
                TestAssertions.Equal(Smb2LeaseBreakNotificationFlags.AcknowledgmentRequired, notification.Flags, "Breaking write caching needs an acknowledgment.");
                TestAssertions.Equal((ushort)(epoch + 1), notification.NewEpoch, "NewEpoch is the lease epoch plus one.");

                OpenCifsServerOperationResult<Smb2LeaseBreakResponse> acknowledged = host.HandleLeaseBreakAcknowledgment(
                    context.SessionId,
                    context.TreeId,
                    new Smb2LeaseBreakAcknowledgment { LeaseKey = leaseKey, LeaseState = _ReadHandle });
                TestAssertions.Equal(NtStatus.Success, acknowledged.Status, "The break acknowledgment succeeds.");
                OpenCifsServerOperationResult<Smb2CreateResponse> conflictResult = await conflicting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, conflictResult.Status, "The conflicting open completes after the acknowledgment.");

                // A request for the same lease now reports the epoch the break set.
                OpenCifsServerOperationResult<Smb2CreateResponse> again = await CreateWithLeaseAsync(host, context, FileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, again.Status, "A later open of the lease succeeds.");
                Smb2CreateResponseLeaseV2Context againLease = GetV2Response(again.Response);
                TestAssertions.Equal(_ReadHandle, againLease.LeaseState, "The lease keeps the acknowledged state.");
                TestAssertions.Equal((ushort)(epoch + 1), againLease.Epoch, "Lease.Epoch is the NewEpoch of the break.");
                await CloseAsync(host, context, again.Response, token).ConfigureAwait(false);

                // Writing through the other open breaks read caching; the second break adds one more.
                Smb2CreateRequest writeRequest = CreateFileCreateRequest(FileName, Smb2CreateDisposition.Overwrite, desiredAccess: GenericReadWrite, shareAccess: ShareAll);
                Task<OpenCifsServerOperationResult<Smb2CreateResponse>> overwrite = host.HandleCreateAsync(second.SessionId, second.TreeId, writeRequest, token);
                Smb2LeaseBreakNotification secondBreak = ReadLeaseBreak(host.WaitForQueuedAsyncResponse());
                TestAssertions.Equal((ushort)(epoch + 2), secondBreak.NewEpoch, "Each break increments the epoch.");

                if ((secondBreak.Flags & Smb2LeaseBreakNotificationFlags.AcknowledgmentRequired) != 0)
                {
                    host.HandleLeaseBreakAcknowledgment(
                        context.SessionId,
                        context.TreeId,
                        new Smb2LeaseBreakAcknowledgment { LeaseKey = leaseKey, LeaseState = secondBreak.NewLeaseState });
                }

                OpenCifsServerOperationResult<Smb2CreateResponse> overwriteResult = await overwrite.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, overwriteResult.Status, "The overwriting open completes.");

                await CloseAsync(host, second, overwriteResult.Response, token).ConfigureAwait(false);
                await CloseAsync(host, second, conflictResult.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, leased.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2DirectoryRequestGetsNoLeaseAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                Smb2CreateRequest request = CreateFileCreateRequest(
                    DirectoryName,
                    Smb2CreateDisposition.Open,
                    desiredAccess: GenericRead,
                    shareAccess: ShareAll,
                    createOptions: Smb2CreateOptions.DirectoryFile);
                request.RequestedOplockLevel = Smb2OplockLevel.Lease;
                request.CreateContexts = Smb2CreateContextCodec.Encode(new[] { V2Context(NewKey(), _ReadHandleWrite, 1).ToCreateContext() });
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await host.HandleCreateAsync(context.SessionId, context.TreeId, request, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The directory open succeeds.");
                TestAssertions.Equal(Smb2OplockLevel.None, create.Response.OplockLevel, "A directory gets no lease and no oplock without directory leasing.");
                TestAssertions.Equal(0, Smb2CreateContextCodec.Decode(create.Response.CreateContexts).Length, "No lease response context is returned for a directory.");
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task V2BreakAcrossInstancesCarriesNewEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            string sharePath = CreateLeaseShare();

            try
            {
                IOpenCifsFileSystem fileSystem = ServerTestBackend.CreateFileSystem(sharePath);
                OpenCifsInMemorySharedStateStore store = new OpenCifsInMemorySharedStateStore();
                OpenCifsServerSharedState first = new OpenCifsServerSharedState(new OpenCifsServerOptions
                {
                    SharedStateStore = store,
                    InstanceId = "lease-v2-a"
                });
                OpenCifsServerSharedState second = new OpenCifsServerSharedState(new OpenCifsServerOptions
                {
                    SharedStateStore = store,
                    InstanceId = "lease-v2-b"
                });
                OpenCifsServerHost firstHost = CreateClusterHost(first, fileSystem);
                OpenCifsServerHost secondHost = CreateClusterHost(second, fileSystem);
                Negotiate(firstHost, dialect);
                Negotiate(secondHost, dialect);
                AuthenticatedTreeContext firstTree = AuthenticateAndConnectTree(firstHost);
                AuthenticatedTreeContext secondTree = AuthenticateAndConnectTree(secondHost);

                byte[] leaseKey = NewKey();
                OpenCifsServerOperationResult<Smb2CreateResponse> leased = await CreateWithLeaseAsync(firstHost, firstTree, FileName, V2Context(leaseKey, _ReadHandleWrite, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, leased.Status, "The V2 lease open on the first instance succeeds.");
                ushort epoch = GetV2Response(leased.Response).Epoch;
                TestAssertions.Equal((ushort)(InitialEpoch + 1), epoch, "The first instance grants the lease with the incremented epoch.");

                Task<OpenCifsServerOperationResult<Smb2CreateResponse>> conflicting = secondHost.HandleCreateAsync(
                    secondTree.SessionId,
                    secondTree.TreeId,
                    CreateFileCreateRequest(FileName, Smb2CreateDisposition.Open, desiredAccess: GenericRead, shareAccess: ShareAll),
                    token);
                Smb2LeaseBreakNotification notification = ReadLeaseBreak(firstHost.WaitForQueuedAsyncResponse());
                TestAssertions.SequenceEqual(leaseKey, notification.LeaseKey, "The owning instance sends the break for its lease.");
                TestAssertions.Equal(_ReadHandle, notification.NewLeaseState, "The other instance's open breaks write caching.");
                TestAssertions.Equal((ushort)(epoch + 1), notification.NewEpoch, "The owning instance sets NewEpoch from its lease epoch.");

                OpenCifsServerOperationResult<Smb2LeaseBreakResponse> acknowledged = firstHost.HandleLeaseBreakAcknowledgment(
                    firstTree.SessionId,
                    firstTree.TreeId,
                    new Smb2LeaseBreakAcknowledgment { LeaseKey = leaseKey, LeaseState = _ReadHandle });
                TestAssertions.Equal(NtStatus.Success, acknowledged.Status, "The break acknowledgment on the owning instance succeeds.");
                OpenCifsServerOperationResult<Smb2CreateResponse> conflictResult = await conflicting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, conflictResult.Status, "The open on the other instance completes after the acknowledgment.");

                OpenCifsServerOperationResult<Smb2CreateResponse> again = await CreateWithLeaseAsync(firstHost, firstTree, FileName, V2Context(leaseKey, _ReadHandle, 1), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, again.Status, "A later open of the lease on the owning instance succeeds.");
                TestAssertions.Equal((ushort)(epoch + 1), GetV2Response(again.Response).Epoch, "The owning instance keeps the epoch the break set.");

                await CloseAsync(firstHost, firstTree, again.Response, token).ConfigureAwait(false);
                await CloseAsync(secondHost, secondTree, conflictResult.Response, token).ConfigureAwait(false);
                await CloseAsync(firstHost, firstTree, leased.Response, token).ConfigureAwait(false);
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }

        private static async Task V1ReservedFieldsIgnoredAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                byte[] data = new byte[32];
                Buffer.BlockCopy(leaseKey, 0, data, 0, 16);
                BitConverter.TryWriteBytes(new Span<byte>(data, 16, 4), (uint)_ReadHandle | 0x00000100U);
                BitConverter.TryWriteBytes(new Span<byte>(data, 20, 4), 0xFFFFFFFFU);
                BitConverter.TryWriteBytes(new Span<byte>(data, 24, 8), 0x0123456789ABCDEFUL);
                Smb2CreateContext raw = new Smb2CreateContext
                {
                    Name = Smb2CreateRequestLeaseContext.ContextName.ToArray(),
                    Data = data
                };
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithContextAsync(host, context, FileName, raw, Smb2OplockLevel.Lease, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "Reserved V1 lease fields do not fail the CREATE.");
                TestAssertions.Equal(Smb2OplockLevel.Lease, create.Response.OplockLevel, "The open is granted a lease.");
                Smb2CreateContext[] contexts = Smb2CreateContextCodec.Decode(create.Response.CreateContexts);
                TestAssertions.Equal(1, contexts.Length, "The response carries one create context.");
                Smb2CreateResponseLeaseContext lease = Smb2CreateResponseLeaseContext.ReadFrom(contexts[0]);
                TestAssertions.Equal(_ReadHandle, lease.LeaseState, "The unknown lease-state bit is ignored.");
                TestAssertions.Equal(Smb2LeaseFlags.None, lease.LeaseFlags, "The response flags do not echo the request's reserved flags.");
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static async Task InvalidLeaseContextSizeIsInvalidParameterAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                Smb2CreateContext odd = new Smb2CreateContext
                {
                    Name = Smb2CreateRequestLeaseContext.ContextName.ToArray(),
                    Data = new byte[40]
                };
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithContextAsync(host, context, FileName, odd, Smb2OplockLevel.Lease, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.InvalidParameter, create.Status, "An \"RqLs\" context of 40 bytes fails a lease request with STATUS_INVALID_PARAMETER.");
            }, token).ConfigureAwait(false);
        }

        private static async Task V2RequestIgnoredOnSmb21Async(CancellationToken token)
        {
            await RunWithHostAsync(SmbDialect.Smb21, async (host, context) =>
            {
                OpenCifsServerOperationResult<Smb2CreateResponse> create = await CreateWithLeaseAsync(host, context, FileName, V2Context(NewKey(), _ReadHandleWrite, InitialEpoch), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, create.Status, "The open succeeds with the V2 context ignored.");
                TestAssertions.Equal(Smb2OplockLevel.None, create.Response.OplockLevel, "No lease is granted for an ignored V2 request.");
                TestAssertions.Equal(0, Smb2CreateContextCodec.Decode(create.Response.CreateContexts).Length, "No lease response context is returned.");
                await CloseAsync(host, context, create.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static Task V1BreakCarriesZeroEpochOnSmb21Async(CancellationToken token)
        {
            return V1BreakCarriesZeroEpochAsync(SmbDialect.Smb21, token);
        }

        private static Task V1BreakCarriesZeroEpochOnSmb3Async(CancellationToken token)
        {
            return V1BreakCarriesZeroEpochAsync(SmbDialect.Smb302, token);
        }

        private static async Task V1BreakCarriesZeroEpochAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunWithHostAsync(dialect, async (host, context) =>
            {
                byte[] leaseKey = NewKey();
                Smb2CreateRequestLeaseContext request = new Smb2CreateRequestLeaseContext
                {
                    LeaseKey = leaseKey,
                    LeaseState = _ReadHandleWrite
                };
                OpenCifsServerOperationResult<Smb2CreateResponse> leased = await CreateWithContextAsync(host, context, FileName, request.ToCreateContext(), Smb2OplockLevel.Lease, token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, leased.Status, "The V1 lease open succeeds.");

                AuthenticatedTreeContext second = AuthenticateAndConnectTree(host);
                Task<OpenCifsServerOperationResult<Smb2CreateResponse>> conflicting = host.HandleCreateAsync(
                    second.SessionId,
                    second.TreeId,
                    CreateFileCreateRequest(FileName, Smb2CreateDisposition.Open, desiredAccess: GenericRead, shareAccess: ShareAll),
                    token);
                Smb2LeaseBreakNotification notification = ReadLeaseBreak(host.WaitForQueuedAsyncResponse());
                TestAssertions.Equal((ushort)0, notification.NewEpoch, "A version 1 lease breaks with NewEpoch zero.");

                host.HandleLeaseBreakAcknowledgment(
                    context.SessionId,
                    context.TreeId,
                    new Smb2LeaseBreakAcknowledgment { LeaseKey = leaseKey, LeaseState = notification.NewLeaseState });
                OpenCifsServerOperationResult<Smb2CreateResponse> conflictResult = await conflicting.WaitAsync(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                TestAssertions.Equal(NtStatus.Success, conflictResult.Status, "The conflicting open completes after the acknowledgment.");
                await CloseAsync(host, second, conflictResult.Response, token).ConfigureAwait(false);
                await CloseAsync(host, context, leased.Response, token).ConfigureAwait(false);
            }, token).ConfigureAwait(false);
        }

        private static Task DirectoryLeasingNotAdvertisedAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();

            for (int index = 0; index < _LeaseDialects.Length; index++)
            {
                OpenCifsServerHost host = CreateServerHost(requireEncryptionForSmb3: false);
                Smb2NegotiateResponse response = Negotiate(host, _LeaseDialects[index]);
                TestAssertions.True((response.Capabilities & Smb2GlobalCapabilities.Leasing) != 0, "The server advertises SMB2_GLOBAL_CAP_LEASING for " + _LeaseDialects[index] + ".");
                TestAssertions.True((response.Capabilities & Smb2GlobalCapabilities.DirectoryLeasing) == 0, "The server does not advertise SMB2_GLOBAL_CAP_DIRECTORY_LEASING for " + _LeaseDialects[index] + " when the client does not set it.");
            }

            return Task.CompletedTask;
        }

        private static Smb2CreateRequestLeaseV2Context V2Context(byte[] leaseKey, Smb2LeaseState state, ushort epoch)
        {
            return new Smb2CreateRequestLeaseV2Context
            {
                LeaseKey = leaseKey,
                LeaseState = state,
                Epoch = epoch
            };
        }

        private static byte[] NewKey()
        {
            return Guid.NewGuid().ToByteArray();
        }

        private static Task<OpenCifsServerOperationResult<Smb2CreateResponse>> CreateWithLeaseAsync(
            OpenCifsServerHost host,
            AuthenticatedTreeContext context,
            string path,
            Smb2CreateRequestLeaseV2Context lease,
            CancellationToken token)
        {
            return CreateWithContextAsync(host, context, path, lease.ToCreateContext(), Smb2OplockLevel.Lease, token);
        }

        private static Task<OpenCifsServerOperationResult<Smb2CreateResponse>> CreateWithContextAsync(
            OpenCifsServerHost host,
            AuthenticatedTreeContext context,
            string path,
            Smb2CreateContext createContext,
            Smb2OplockLevel oplockLevel,
            CancellationToken token)
        {
            Smb2CreateRequest request = CreateFileCreateRequest(path, Smb2CreateDisposition.OpenIf, desiredAccess: GenericReadWrite, shareAccess: ShareAll);
            request.RequestedOplockLevel = oplockLevel;
            request.CreateContexts = Smb2CreateContextCodec.Encode(new[] { createContext });
            return host.HandleCreateAsync(context.SessionId, context.TreeId, request, token);
        }

        private static Smb2CreateResponseLeaseV2Context GetV2Response(Smb2CreateResponse response)
        {
            Smb2CreateContext[] contexts = Smb2CreateContextCodec.Decode(response.CreateContexts);

            for (int index = 0; index < contexts.Length; index++)
            {
                if (Smb2CreateResponseLeaseV2Context.IsMatch(contexts[index]))
                {
                    return Smb2CreateResponseLeaseV2Context.ReadFrom(contexts[index]);
                }
            }

            throw new InvalidOperationException("The CREATE response carries no 52-byte SMB2_CREATE_RESPONSE_LEASE_V2 context.");
        }

        private static Smb2LeaseBreakNotification ReadLeaseBreak(OpenCifsServerAsyncResponse response)
        {
            TestAssertions.Equal(Smb2Command.OplockBreak, response.Header.Command, "The queued response is an SMB2 OPLOCK_BREAK.");
            return Smb2LeaseBreakNotification.ReadFrom(response.Payload);
        }

        private static async Task CloseAsync(OpenCifsServerHost host, AuthenticatedTreeContext context, Smb2CreateResponse response, CancellationToken token)
        {
            OpenCifsServerOperationResult<Smb2CloseResponse> closed = await host.HandleCloseAsync(
                context.SessionId,
                context.TreeId,
                new Smb2CloseRequest
                {
                    PersistentFileId = response.PersistentFileId,
                    VolatileFileId = response.VolatileFileId
                },
                token).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.Success, closed.Status, "The close succeeds.");
        }

        private static Smb2NegotiateResponse Negotiate(OpenCifsServerHost host, SmbDialect dialect)
        {
            Smb2NegotiateRequest request = new Smb2NegotiateRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                Capabilities = Smb2GlobalCapabilities.Leasing,
                ClientGuid = Guid.NewGuid(),
                Dialects = new[] { dialect }
            };

            if (dialect == SmbDialect.Smb311)
            {
                byte[] salt = new byte[32];
                new Random(1).NextBytes(salt);
                request.SetNegotiateContextEntries(new[]
                {
                    new Smb2NegotiateContextEntry
                    {
                        ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities,
                        Payload = new PreauthIntegrityCapabilities
                        {
                            HashAlgorithms = new[] { HashAlgorithmId.Sha512 },
                            Salt = salt
                        }.ToByteArray()
                    }
                });
            }

            Smb2NegotiateResponse response = host.HandleNegotiate(request);
            TestAssertions.Equal(dialect, response.Dialect, "The negotiated dialect is the one requested.");
            return response;
        }

        private static OpenCifsServerHost CreateClusterHost(OpenCifsServerSharedState sharedState, IOpenCifsFileSystem fileSystem)
        {
            OpenCifsServerHost host = new OpenCifsServerHost(new OpenCifsServerOptions
            {
                ServerName = TestEnvironmentDefaults.DefaultServerName,
                RequireEncryptionForSmb3 = false
            }, sharedState);
            host.RegisterShare(new OpenCifsServerShare(TestEnvironmentDefaults.DefaultShareName, fileSystem));
            host.RegisterAccount(new OpenCifsServerAccount
            {
                UserName = TestEnvironmentDefaults.DefaultUserName,
                UserDomain = TestEnvironmentDefaults.DefaultUserDomain,
                Password = TestEnvironmentDefaults.DefaultPassword
            });
            return host;
        }

        private static string CreateLeaseShare()
        {
            string sharePath = ServerConcurrencySuite.CreateShareDirectory();
            File.WriteAllText(Path.Combine(sharePath, FileName), "seed-data-for-lease-v2");
            File.WriteAllText(Path.Combine(sharePath, OtherFileName), "other-seed-data");
            Directory.CreateDirectory(Path.Combine(sharePath, DirectoryName));
            return sharePath;
        }

        private static async Task RunWithHostAsync(SmbDialect dialect, Func<OpenCifsServerHost, AuthenticatedTreeContext, Task> body, CancellationToken token)
        {
            string sharePath = CreateLeaseShare();

            try
            {
                token.ThrowIfCancellationRequested();
                OpenCifsServerHost host = CreateServerHost(sharePath, requireEncryptionForSmb3: false);
                Negotiate(host, dialect);
                AuthenticatedTreeContext context = AuthenticateAndConnectTree(host);
                await body(host, context).ConfigureAwait(false);
            }
            finally
            {
                ServerConcurrencySuite.DeleteShareDirectory(sharePath);
            }
        }
    }
}
