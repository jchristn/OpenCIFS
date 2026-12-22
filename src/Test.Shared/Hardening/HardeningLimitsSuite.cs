namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Every resource bound of the server, each a documented <see cref="OpenCifsServerOptions" /> setting: the limit is
    /// set low, reached, and the request past it must fail with the status the specification names (or the connection
    /// must close, where the specification says to disconnect), while requests within it still succeed.
    /// </summary>
    internal static class HardeningLimitsSuite
    {
        internal const string SuiteId = "Hardening-Limits";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Server resource limits and DoS resistance",
                cases: new List<TestCaseDescriptor>
                {
                    Case("Options.DefaultsAndRanges", "Every limit setting has its documented default and rejects values outside its range", OptionsAsync),
                    Case("Connections.Maximum", "MaximumConnections: a connection beyond it is closed at once; one slot freed admits a new connection", ConnectionsAsync),
                    Case("Sessions.PerConnection", "MaximumSessionsPerConnection: a SESSION_SETUP for another session fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.5)", SessionsAsync),
                    Case("TreeConnects.PerSession", "MaximumTreeConnectsPerSession: another TREE_CONNECT fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.7)", TreeConnectsAsync),
                    Case("Opens.PerSession", "MaximumOpensPerSession: another CREATE fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.9); a CLOSE frees a slot", OpensPerSessionAsync),
                    Case("Opens.PerTreeConnect", "MaximumOpensPerTreeConnect: another CREATE on the tree fails with STATUS_INSUFFICIENT_RESOURCES while another tree still opens", OpensPerTreeAsync),
                    Case("Async.ChangeNotify", "MaximumAsyncOperationsPerConnection: a CHANGE_NOTIFY beyond the pending ones fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.4.2)", AsyncChangeNotifyAsync),
                    Case("Async.BlockingLock", "MaximumAsyncOperationsPerConnection: a blocking LOCK that would go asynchronous fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.4.2)", AsyncBlockingLockAsync),
                    Case("Locks.PerOpen", "MaximumLocksPerOpen: a LOCK that would exceed it fails with STATUS_INSUFFICIENT_RESOURCES and takes none of its locks; an unlock frees a slot", LocksAsync),
                    Case("Compound.MaximumRequests", "MaximumCompoundRequests: a chain longer than it disconnects; one of that length is answered", CompoundAsync),
                    Case("Size.PreNegotiateFrame", "Before a session exists a frame above 70 KiB disconnects without being buffered", PreNegotiateFrameAsync),
                    Case("Size.PreNegotiateRequest", "[MS-SMB2] 3.3.5.2: a NEGOTIATE longer than 68 KiB (SupportsMultiCredit FALSE) disconnects", PreNegotiateRequestAsync),
                    Case("Size.NonMultiCreditCommand", "[MS-SMB2] 3.3.5.2: an ECHO longer than 68 KiB on a multi-credit connection disconnects", NonMultiCreditCommandAsync),
                    Case("Size.Smb2002Write", "[MS-SMB2] 3.3.5.2: a WRITE longer than 68 KiB on SMB 2.0.2 (SupportsMultiCredit FALSE) disconnects", Smb2002WriteAsync),
                    Case("Size.LargeWriteAccepted", "[MS-SMB2] 3.3.5.2: a WRITE of MaxWriteSize with its credit charge succeeds after authentication", LargeWriteAsync),
                    Case("Size.WriteAboveMaximum", "[MS-SMB2] 3.3.5.2: a WRITE longer than MaxWriteSize plus 256 bytes disconnects", WriteAboveMaximumAsync),
                    Case("Size.ReadAboveMaxReadSize", "[MS-SMB2] 3.3.5.12: a READ longer than MaxReadSize fails with STATUS_INVALID_PARAMETER", ReadAboveMaxAsync),
                    Case("Size.IoctlAboveMaxTransactSize", "[MS-SMB2] 3.3.5.15: an IOCTL with MaxOutputResponse above MaxTransactSize fails with STATUS_INVALID_PARAMETER", IoctlAboveMaxAsync),
                    Case("Size.QueryInfoAboveMaxTransactSize", "[MS-SMB2] 3.3.5.20: a QUERY_INFO with OutputBufferLength above MaxTransactSize fails with STATUS_INVALID_PARAMETER", QueryInfoAboveMaxAsync),
                    Case("Timeouts.PartialFrame", "FrameReceiveTimeout: a frame started and never finished disconnects within the timeout (slowloris)", PartialFrameAsync),
                    Case("Timeouts.Unauthenticated", "UnauthenticatedConnectionTimeout: a connection that negotiates but never authenticates is closed; an authenticated one is not", UnauthenticatedAsync),
                    Case("Credits.GrantsBounded", "[MS-SMB2] 3.3.1.2: however many credits a client asks for, the outstanding grant never exceeds MaximumCredits", CreditsBoundedAsync),
                    Case("Credits.MessageIdOutsideWindow", "[MS-SMB2] 3.3.5.2.3: a MessageId beyond the granted window disconnects", CreditsOutsideWindowAsync),
                    Case("Credits.MessageIdReused", "[MS-SMB2] 3.3.5.2.3: a MessageId used before disconnects", CreditsReusedAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "hardening", "limits" });
        }

        private static Task OptionsAsync(CancellationToken token)
        {
            OpenCifsServerOptions options = new OpenCifsServerOptions();
            TestAssertions.True(options.MaximumConnections == 1024, "MaximumConnections defaults to 1024.");
            TestAssertions.True(options.MaximumSessionsPerConnection == 64, "MaximumSessionsPerConnection defaults to 64.");
            TestAssertions.True(options.MaximumTreeConnectsPerSession == 1024, "MaximumTreeConnectsPerSession defaults to 1024.");
            TestAssertions.True(options.MaximumOpensPerSession == 16384, "MaximumOpensPerSession defaults to 16384.");
            TestAssertions.True(options.MaximumOpensPerTreeConnect == 16384, "MaximumOpensPerTreeConnect defaults to 16384.");
            TestAssertions.True(options.MaximumAsyncOperationsPerConnection == 512, "MaximumAsyncOperationsPerConnection defaults to 512.");
            TestAssertions.True(options.MaximumLocksPerOpen == 65536, "MaximumLocksPerOpen defaults to 65536.");
            TestAssertions.True(options.MaximumCompoundRequests == 256, "MaximumCompoundRequests defaults to 256.");
            TestAssertions.True(options.FrameReceiveTimeout == TimeSpan.FromSeconds(60), "FrameReceiveTimeout defaults to 60 seconds.");
            TestAssertions.True(options.UnauthenticatedConnectionTimeout == TimeSpan.FromMinutes(2), "UnauthenticatedConnectionTimeout defaults to 2 minutes.");
            TestAssertions.True(options.MaximumCredits == 64, "MaximumCredits defaults to 64.");

            List<Action> invalid = new List<Action>
            {
                () => options.MaximumConnections = 0,
                () => options.MaximumConnections = 1_000_001,
                () => options.MaximumSessionsPerConnection = 0,
                () => options.MaximumSessionsPerConnection = 65_536,
                () => options.MaximumTreeConnectsPerSession = 0,
                () => options.MaximumOpensPerSession = 0,
                () => options.MaximumOpensPerTreeConnect = 1_000_001,
                () => options.MaximumAsyncOperationsPerConnection = 0,
                () => options.MaximumLocksPerOpen = 0,
                () => options.MaximumCompoundRequests = 0,
                () => options.FrameReceiveTimeout = TimeSpan.FromMilliseconds(99),
                () => options.FrameReceiveTimeout = TimeSpan.FromDays(2),
                () => options.UnauthenticatedConnectionTimeout = TimeSpan.Zero
            };

            for (int index = 0; index < invalid.Count; index++)
            {
                bool threw = false;

                try
                {
                    invalid[index]();
                }
                catch (ArgumentOutOfRangeException)
                {
                    threw = true;
                }

                TestAssertions.True(threw, "Out-of-range assignment " + index + " throws ArgumentOutOfRangeException.");
            }

            options.FrameReceiveTimeout = Timeout.InfiniteTimeSpan;
            options.UnauthenticatedConnectionTimeout = Timeout.InfiniteTimeSpan;
            TestAssertions.True(options.FrameReceiveTimeout == Timeout.InfiniteTimeSpan && options.UnauthenticatedConnectionTimeout == Timeout.InfiniteTimeSpan, "The timeouts accept InfiniteTimeSpan.");
            return Task.CompletedTask;
        }

        private static async Task ConnectionsAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumConnections = 2, token).ConfigureAwait(false);
            ComplianceConnection first = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);

            await using (ComplianceConnection second = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false))
            {
                await using ComplianceConnection third = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);
                TestAssertions.True(await third.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "The third connection is closed.");
                TestAssertions.True(await HardeningWireFuzzer.ProbeAsync(second, token).ConfigureAwait(false) == HardeningProbeOutcome.Answered, "The admitted connections keep working.");
            }

            await first.DisposeAsync().ConfigureAwait(false);
            await WaitUntilAsync(() => server.Server.ActiveConnectionCount == 0, TimeSpan.FromSeconds(10), "The closed connections are released.", token).ConfigureAwait(false);
            await using ComplianceConnection later = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            TestAssertions.True(await HardeningWireFuzzer.ProbeAsync(later, token).ConfigureAwait(false) == HardeningProbeOutcome.Answered, "A connection within the limit is admitted again.");
        }

        private static async Task SessionsAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumSessionsPerConnection = 2, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "First session");
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "Second session");
            ComplianceSessionSetupOutcome third = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InsufficientResources, third.First, "Third session, first leg");
            await using ComplianceConnection other = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(other, token).ConfigureAwait(false)).Final, "The limit is per connection");
        }

        private static async Task TreeConnectsAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumTreeConnectsPerSession = 2, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false), "First tree connect");
            ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false), "Second tree connect");
            ComplianceAssert.Status(NtStatus.InsufficientResources, await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false), "Third tree connect");
        }

        private static async Task OpensPerSessionAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumOpensPerSession = 3, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            uint treeA = (await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false)).Header.TreeId;
            uint treeB = (await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false)).Header.TreeId;
            ComplianceMessage first = await CreateFileAsync(connection, treeA, "a1.txt", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, first, "Open 1");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeA, "a2.txt", token).ConfigureAwait(false), "Open 2");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeB, "b1.txt", token).ConfigureAwait(false), "Open 3, on the other tree");
            ComplianceAssert.Status(NtStatus.InsufficientResources, await CreateFileAsync(connection, treeB, "b2.txt", token).ConfigureAwait(false), "Open 4");
            ComplianceCreateResponse open = ComplianceCreateResponse.Parse(first.Body);
            ComplianceAssert.Status(NtStatus.Success, await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId)) { TreeId = treeA }, token).ConfigureAwait(false), "CLOSE");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeB, "b2.txt", token).ConfigureAwait(false), "Open after a CLOSE");
        }

        private static async Task OpensPerTreeAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumOpensPerTreeConnect = 2, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            uint treeA = (await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false)).Header.TreeId;
            uint treeB = (await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, token).ConfigureAwait(false)).Header.TreeId;
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeA, "a1.txt", token).ConfigureAwait(false), "Tree A open 1");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeA, "a2.txt", token).ConfigureAwait(false), "Tree A open 2");
            ComplianceAssert.Status(NtStatus.InsufficientResources, await CreateFileAsync(connection, treeA, "a3.txt", token).ConfigureAwait(false), "Tree A open 3");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeB, "b1.txt", token).ConfigureAwait(false), "Tree B open 1");
            ComplianceAssert.Status(NtStatus.Success, await CreateFileAsync(connection, treeB, "b2.txt", token).ConfigureAwait(false), "Tree B open 2");
        }

        private static async Task AsyncChangeNotifyAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumAsyncOperationsPerConnection = 2, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "notify.bin", token).ConfigureAwait(false);

            for (int index = 0; index < 2; index++)
            {
                ulong id = await session.Connection.SendAsync(NotifyRequest(session), token).ConfigureAwait(false);
                ComplianceMessage interim = await session.Connection.ReceiveResponseAsync(id, token, returnInterim: true).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Pending, interim, "CHANGE_NOTIFY " + (index + 1) + " goes asynchronous");
            }

            ComplianceAssert.Status(NtStatus.InsufficientResources, await session.Connection.ExchangeAsync(NotifyRequest(session), token).ConfigureAwait(false), "CHANGE_NOTIFY 3");
            TestAssertions.True(await HardeningWireFuzzer.ProbeAsync(session.Connection, token).ConfigureAwait(false) == HardeningProbeOutcome.Answered, "The connection stays usable.");
        }

        private static async Task AsyncBlockingLockAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumAsyncOperationsPerConnection = 1, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "lock.bin", token).ConfigureAwait(false);
            ComplianceMessage second = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create("fuzz\\lock.bin", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile)) { TreeId = session.TreeId }, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, second, "Second open of the file");
            ComplianceCreateResponse other = ComplianceCreateResponse.Parse(second.Body);
            ComplianceAssert.Status(NtStatus.Success, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately)), token).ConfigureAwait(false), "Exclusive lock on the first open");

            ulong notifyId = await session.Connection.SendAsync(NotifyRequest(session), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Pending, await session.Connection.ReceiveResponseAsync(notifyId, token, returnInterim: true).ConfigureAwait(false), "The CHANGE_NOTIFY takes the one asynchronous slot");
            ComplianceMessage blocked = await session.Connection.ExchangeAsync(LockRequest(session, other, new ComplianceLockElement(0, 10, ComplianceLockElement.Exclusive)), token, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InsufficientResources, blocked, "A blocking LOCK that would wait");
        }

        private static async Task LocksAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumLocksPerOpen = 3, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "locks.bin", token).ConfigureAwait(false);
            uint flags = ComplianceLockElement.Shared | ComplianceLockElement.FailImmediately;
            ComplianceAssert.Status(NtStatus.Success, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(0, 1, flags), new ComplianceLockElement(10, 1, flags)), token).ConfigureAwait(false), "Two locks");
            ComplianceAssert.Status(NtStatus.InsufficientResources, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(20, 1, flags), new ComplianceLockElement(30, 1, flags)), token).ConfigureAwait(false), "Two more, past the limit of three");
            ComplianceAssert.Status(NtStatus.Success, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(20, 1, flags)), token).ConfigureAwait(false), "A third lock: the refused request took none");
            ComplianceAssert.Status(NtStatus.InsufficientResources, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(30, 1, flags)), token).ConfigureAwait(false), "A fourth lock");
            ComplianceAssert.Status(NtStatus.Success, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(0, 1, ComplianceLockElement.Unlock)), token).ConfigureAwait(false), "Unlock one");
            ComplianceAssert.Status(NtStatus.Success, await session.Connection.ExchangeAsync(LockRequest(session, session.File, new ComplianceLockElement(30, 1, flags)), token).ConfigureAwait(false), "A lock after the unlock");
        }

        private static async Task CompoundAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCompoundRequests = 4, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            IReadOnlyList<ulong> ids = await connection.SendCompoundAsync(Echoes(4), related: false, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(ids[3], token).ConfigureAwait(false), "A chain of four ECHO requests");
            await connection.SendCompoundAsync(Echoes(5), related: false, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A chain of five disconnects.");
        }

        private static async Task PreNegotiateFrameAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);

            // Only the 4-byte header of a 512 KiB frame is sent: the server must reject the length, not wait for it.
            int length = 512 * 1024;
            await connection.SendRawAsync(new byte[] { 0, (byte)(length >> 16), (byte)(length >> 8), (byte)length }, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "The oversized frame disconnects.");
        }

        private static async Task PreNegotiateRequestAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);
            byte[] negotiate = HardeningWireFuzzSuite.Concat(new ComplianceHeader { Command = (ushort)Smb2Command.Negotiate, CreditCharge = 0, Credits = 1 }.ToBytes(), HardeningSeeds.NegotiateLegacy());
            byte[] padded = new byte[69 * 1024];
            Buffer.BlockCopy(negotiate, 0, padded, 0, negotiate.Length);
            await connection.SendFrameAsync(padded, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A 69 KiB NEGOTIATE disconnects.");
        }

        private static async Task NonMultiCreditCommandAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "echo.bin", token).ConfigureAwait(false);
            byte[] echo = HardeningWireFuzzSuite.Concat(session.NextHeader(Smb2Command.Echo), ComplianceRequests.Empty4());
            byte[] padded = new byte[69 * 1024];
            Buffer.BlockCopy(echo, 0, padded, 0, echo.Length);
            await session.Connection.SendFrameAsync(padded, token).ConfigureAwait(false);
            TestAssertions.True(await session.Connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A 69 KiB ECHO disconnects.");
        }

        private static async Task Smb2002WriteAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb2002, "w2002.bin", token).ConfigureAwait(false);
            await session.Connection.SendAsync(new ComplianceRequest(Smb2Command.Write, ComplianceRequests.Write(session.File.PersistentFileId, session.File.VolatileFileId, 0, new byte[69 * 1024])) { TreeId = session.TreeId, CreditCharge = 0 }, token).ConfigureAwait(false);
            TestAssertions.True(await session.Connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A 69 KiB WRITE on 2.0.2 disconnects.");
        }

        private static async Task LargeWriteAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCredits = 256, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "large.bin", token).ConfigureAwait(false);
            await GatherCreditsAsync(session.Connection, 20, token).ConfigureAwait(false);
            byte[] data = new byte[(int)Smb2CreditChargeHelper.ImplementedLargeReadWriteSize];
            ComplianceMessage write = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Write, ComplianceRequests.Write(session.File.PersistentFileId, session.File.VolatileFileId, 0, data)) { TreeId = session.TreeId, CreditCharge = 16 }, token, TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, write, "WRITE of MaxWriteSize");
        }

        private static async Task WriteAboveMaximumAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCredits = 256, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "over.bin", token).ConfigureAwait(false);
            await GatherCreditsAsync(session.Connection, 20, token).ConfigureAwait(false);
            byte[] data = new byte[(int)Smb2CreditChargeHelper.ImplementedLargeReadWriteSize + 1024];
            await session.Connection.SendAsync(new ComplianceRequest(Smb2Command.Write, ComplianceRequests.Write(session.File.PersistentFileId, session.File.VolatileFileId, 0, data)) { TreeId = session.TreeId, CreditCharge = 17 }, token).ConfigureAwait(false);
            TestAssertions.True(await session.Connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A WRITE of MaxWriteSize plus 1 KiB disconnects.");
        }

        private static async Task ReadAboveMaxAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCredits = 256, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "read.bin", token).ConfigureAwait(false);
            await GatherCreditsAsync(session.Connection, 20, token).ConfigureAwait(false);
            uint length = Smb2CreditChargeHelper.ImplementedLargeReadWriteSize + 1;
            ComplianceMessage read = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Read, ComplianceRequests.Read(session.File.PersistentFileId, session.File.VolatileFileId, 0, length)) { TreeId = session.TreeId, CreditCharge = 17 }, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InvalidParameter, read, "READ of MaxReadSize + 1");
        }

        private static async Task IoctlAboveMaxAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "ioctl.bin", token).ConfigureAwait(false);
            ComplianceMessage ioctl = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Ioctl, ComplianceRequests.Ioctl(HardeningSeeds.FsctlSrvRequestResumeKey, session.File.PersistentFileId, session.File.VolatileFileId, Array.Empty<byte>(), 65537)) { TreeId = session.TreeId, CreditCharge = 2 }, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InvalidParameter, ioctl, "IOCTL with MaxOutputResponse 65537");
        }

        private static async Task QueryInfoAboveMaxAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "query.bin", token).ConfigureAwait(false);
            ComplianceMessage query = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(1, 18, session.File.PersistentFileId, session.File.VolatileFileId, 65537)) { TreeId = session.TreeId, CreditCharge = 2 }, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InvalidParameter, query, "QUERY_INFO with OutputBufferLength 65537");
        }

        private static async Task PartialFrameAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.FrameReceiveTimeout = TimeSpan.FromMilliseconds(500), token).ConfigureAwait(false);
            await using ComplianceConnection connection = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            Stopwatch watch = Stopwatch.StartNew();
            await connection.SendRawAsync(new byte[] { 0, 0, 0, 100, 0xFE, 0x53, 0x4D, 0x42 }, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "The unfinished frame disconnects.");
            TestAssertions.True(watch.Elapsed < TimeSpan.FromSeconds(5), "The disconnect comes from the 500 ms timeout; it took " + watch.Elapsed + ".");
            await WaitUntilAsync(() => server.Server.ActiveConnectionCount == 0, TimeSpan.FromSeconds(10), "The connection is released.", token).ConfigureAwait(false);

            // Idle time between frames is not limited.
            await using ComplianceConnection idle = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromMilliseconds(1200), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(idle, token).ConfigureAwait(false)).Final, "An idle connection between frames stays usable");
        }

        private static async Task UnauthenticatedAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.UnauthenticatedConnectionTimeout = TimeSpan.FromMilliseconds(700), token).ConfigureAwait(false);
            await using ComplianceConnection idle = await NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            await using ComplianceConnection authenticated = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            TestAssertions.True(await idle.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "The unauthenticated connection is closed.");
            await Task.Delay(TimeSpan.FromMilliseconds(800), token).ConfigureAwait(false);
            TestAssertions.True(await HardeningWireFuzzer.ProbeAsync(authenticated, token).ConfigureAwait(false) == HardeningProbeOutcome.Answered, "The authenticated connection stays open past the timeout.");
        }

        private static async Task CreditsBoundedAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCredits = 8, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);

            for (int index = 0; index < 40; index++)
            {
                ComplianceMessage echo = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditRequest = 1000 }, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, echo, "ECHO " + index);
                TestAssertions.True(connection.CreditBalance <= 8, "The client holds " + connection.CreditBalance + " credits, more than MaximumCredits 8, after ECHO " + index + ".");
                TestAssertions.True(connection.CreditBalance >= 1, "The server always leaves the client a credit ([MS-SMB2] 3.3.1.2).");
            }
        }

        private static async Task CreditsOutsideWindowAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(options => options.MaximumCredits = 8, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            await connection.SendAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { MessageId = connection.NextMessageId + 1000 }, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A MessageId 1000 past the window disconnects.");
        }

        private static async Task CreditsReusedAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ulong used = connection.NextMessageId;
            ComplianceAssert.Status(NtStatus.Success, await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()), token).ConfigureAwait(false), "ECHO");
            await connection.SendAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { MessageId = used }, token).ConfigureAwait(false);
            TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "A reused MessageId disconnects.");
        }

        private static async Task<ComplianceConnection> NegotiatedAsync(HardeningServer server, SmbDialect dialect, CancellationToken token)
        {
            ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false), "NEGOTIATE");
            return connection;
        }

        private static async Task<ComplianceConnection> AuthenticatedAsync(HardeningServer server, SmbDialect dialect, CancellationToken token)
        {
            ComplianceConnection connection = await NegotiatedAsync(server, dialect, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "SESSION_SETUP");
            return connection;
        }

        private static Task<ComplianceMessage> CreateFileAsync(ComplianceConnection connection, uint treeId, string name, CancellationToken token)
        {
            return connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create(name, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile)) { TreeId = treeId }, token);
        }

        private static ComplianceRequest NotifyRequest(HardeningWireSession session)
        {
            return new ComplianceRequest(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(session.Directory.PersistentFileId, session.Directory.VolatileFileId, 0, 4096, 0x17)) { TreeId = session.TreeId };
        }

        private static ComplianceRequest LockRequest(HardeningWireSession session, ComplianceCreateResponse open, params ComplianceLockElement[] locks)
        {
            return new ComplianceRequest(Smb2Command.Lock, ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, locks)) { TreeId = session.TreeId };
        }

        private static List<ComplianceRequest> Echoes(int count)
        {
            List<ComplianceRequest> requests = new List<ComplianceRequest>();

            for (int index = 0; index < count; index++)
            {
                requests.Add(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()));
            }

            return requests;
        }

        private static async Task GatherCreditsAsync(ComplianceConnection connection, int wanted, CancellationToken token)
        {
            for (int attempt = 0; attempt < 16 && connection.CreditBalance < wanted; attempt++)
            {
                await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditRequest = 64 }, token).ConfigureAwait(false);
            }

            TestAssertions.True(connection.CreditBalance >= wanted, "The client gathered " + connection.CreditBalance + " of " + wanted + " credits.");
        }

        private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string message, CancellationToken token)
        {
            Stopwatch watch = Stopwatch.StartNew();

            while (!condition())
            {
                TestAssertions.True(watch.Elapsed < timeout, message);
                await Task.Delay(20, token).ConfigureAwait(false);
            }
        }
    }
}
