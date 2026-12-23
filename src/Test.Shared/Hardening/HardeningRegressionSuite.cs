namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// One deterministic case for every server defect the hardening fuzz suites found, so each stays fixed even when
    /// the fuzzers' seeds or mutations change.
    /// </summary>
    internal static class HardeningRegressionSuite
    {
        internal const string SuiteId = "Hardening-Regressions";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Regression cases for defects the hardening fuzzers found",
                cases: new List<TestCaseDescriptor>
                {
                    Case("Transform.OtherSessionDisconnects", "[MS-SMB2] 3.3.5.2.1.1: a request encrypted with one session's key that names another session of the connection disconnects", TransformOtherSessionAsync),
                    Case("Transform.RelatedFirstDisconnects", "[MS-SMB2] 3.3.5.2.1.1: a decrypted message whose first request has SMB2_FLAGS_RELATED_OPERATIONS set disconnects", TransformRelatedFirstAsync),
                    Case("Transform.LaterUnrelatedOtherSessionDisconnects", "[MS-SMB2] 3.3.5.2.1.1: a later unrelated request in a decrypted compound that names another session disconnects", TransformLaterUnrelatedAsync),
                    Case("Transform.MatchingSessionAnswered", "[MS-SMB2] 3.3.5.2.1.1: the control case, a request encrypted for the session it names, is answered", TransformMatchingAsync),
                    Case("Credits.ReadLengthNear4GiB", "[MS-SMB2] 3.3.5.2.5, 3.1.5.2: a READ of 0xFFFFFFFF bytes with CreditCharge 1 fails with STATUS_INVALID_PARAMETER and the connection stays usable", ReadLengthNear4GiBAsync),
                    Case("Compound.CancelInChain", "[MS-SMB2] 3.3.5.2.3, 3.3.5.2.7: a CANCEL in a chain that mixes related and unrelated requests consumes no credit and does not end the connection", CancelInChainAsync),
                    Case("DirectTcp.ConnectionTasksReleased", "A closed connection's task is released by the listener, not kept until the listener stops", ConnectionTasksReleasedAsync),
                    Case("DirectTcp.CloseMidFrameIsADisconnect", "[MS-SMB2] 3.3.5.2: a peer that closes the transport partway through a frame is disconnected, and the listener reports no server exception", CloseMidFrameAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "hardening" });
        }

        private static async Task<ComplianceConnection> TwoSessionsAsync(HardeningServer server, CancellationToken token)
        {
            ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false), "NEGOTIATE");
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "SESSION_SETUP A");
            ComplianceAssert.Status(NtStatus.Success, (await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false)).Final, "SESSION_SETUP B");
            return connection;
        }

        private static byte[] PlainRequest(ComplianceConnection connection, Smb2Command command, byte[] body, ulong sessionId, uint flags, uint nextCommand = 0)
        {
            ulong messageId = connection.NextMessageId;
            connection.NextMessageId = messageId + 1;
            ComplianceHeader header = new ComplianceHeader
            {
                Command = (ushort)command,
                CreditCharge = 1,
                Credits = 8,
                Flags = flags,
                NextCommand = nextCommand,
                MessageId = messageId,
                SessionId = sessionId
            };
            int length = 64 + body.Length;
            int padded = nextCommand != 0 ? (int)nextCommand : length;
            byte[] message = new byte[Math.Max(length, padded)];
            header.WriteTo(message);
            Buffer.BlockCopy(body, 0, message, 64, body.Length);
            return message;
        }

        private static async Task ExpectEncryptedOutcomeAsync(Func<ComplianceConnection, ComplianceSession, ComplianceSession, byte[]> buildPlain, bool expectDisconnect, CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using ComplianceConnection connection = await TwoSessionsAsync(server, token).ConfigureAwait(false);
            List<ComplianceSession> sessions = new List<ComplianceSession>(connection.Sessions);
            TestAssertions.True(sessions.Count == 2, "Two sessions were established on the connection.");
            ComplianceSession sessionA = sessions[0];
            ComplianceSession sessionB = sessions[1];
            byte[] plain = buildPlain(connection, sessionA, sessionB);
            byte[] encrypted = Smb3MessageTransform.EncryptPacket(plain, sessionA.SessionId, sessionA.ClientToServerKey!, sessionA.Cipher);
            await connection.SendFrameAsync(encrypted, token).ConfigureAwait(false);

            if (expectDisconnect)
            {
                TestAssertions.True(await connection.WaitForDisconnectAsync(token, TimeSpan.FromSeconds(10)).ConfigureAwait(false), "The server disconnects ([MS-SMB2] 3.3.5.2.1.1).");
            }
            else
            {
                HardeningProbeOutcome outcome = await HardeningWireFuzzer.ProbeAsync(connection, token).ConfigureAwait(false);
                TestAssertions.True(outcome == HardeningProbeOutcome.Answered, "The connection stays usable; outcome " + outcome + ".");
            }

            List<string> unexpected = server.DrainUnexpected();
            TestAssertions.True(unexpected.Count == 0, "No unexpected server exception: " + string.Join("; ", unexpected));
        }

        private static Task TransformOtherSessionAsync(CancellationToken token)
        {
            // Encrypted with session A's key, the header names session B: a LOGOFF of B, which would otherwise succeed
            // without B's signature because signatures are not checked on encrypted requests.
            return ExpectEncryptedOutcomeAsync((connection, a, b) => PlainRequest(connection, Smb2Command.Logoff, ComplianceRequests.Empty4(), b.SessionId, 0), expectDisconnect: true, token);
        }

        private static Task TransformRelatedFirstAsync(CancellationToken token)
        {
            return ExpectEncryptedOutcomeAsync((connection, a, b) => PlainRequest(connection, Smb2Command.Echo, ComplianceRequests.Empty4(), a.SessionId, ComplianceHeader.FlagRelatedOperations), expectDisconnect: true, token);
        }

        private static Task TransformLaterUnrelatedAsync(CancellationToken token)
        {
            return ExpectEncryptedOutcomeAsync((connection, a, b) =>
            {
                byte[] first = PlainRequest(connection, Smb2Command.Echo, ComplianceRequests.Empty4(), a.SessionId, 0, nextCommand: 72);
                byte[] second = PlainRequest(connection, Smb2Command.Logoff, ComplianceRequests.Empty4(), b.SessionId, 0);
                return HardeningWireFuzzSuite.Concat(first, second);
            }, expectDisconnect: true, token);
        }

        private static Task TransformMatchingAsync(CancellationToken token)
        {
            return ExpectEncryptedOutcomeAsync((connection, a, b) => PlainRequest(connection, Smb2Command.Echo, ComplianceRequests.Empty4(), a.SessionId, 0), expectDisconnect: false, token);
        }

        private static async Task ReadLengthNear4GiBAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "read.bin", token).ConfigureAwait(false);
            ComplianceMessage response = await session.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Read, ComplianceRequests.Read(session.File.PersistentFileId, session.File.VolatileFileId, 0, 0xFFFFFFFFU)) { TreeId = session.TreeId, CreditCharge = 1 }, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.InvalidParameter, response, "READ of 0xFFFFFFFF bytes with CreditCharge 1");
            TestAssertions.True(await HardeningWireFuzzer.ProbeAsync(session.Connection, token).ConfigureAwait(false) == HardeningProbeOutcome.Answered, "The connection stays usable.");
            List<string> unexpected = server.DrainUnexpected();
            TestAssertions.True(unexpected.Count == 0, "No unexpected server exception: " + string.Join("; ", unexpected));
        }

        private static async Task CancelInChainAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);
            await using HardeningWireSession session = await HardeningWireSession.OpenAsync(server.Port, SmbDialect.Smb311, "cancel.bin", token).ConfigureAwait(false);

            // ECHO, a related ECHO and an unrelated CANCEL: related and unrelated requests mixed in one chain fail each
            // request with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.7), which accepts every header to answer it;
            // accepting the CANCEL must consume no credit ([MS-SMB2] 3.3.5.2.3).
            byte[] first = Pad(HardeningWireFuzzSuite.Concat(session.NextHeader(Smb2Command.Echo, 0, 72), ComplianceRequests.Empty4()), 72);
            byte[] second = Pad(HardeningWireFuzzSuite.Concat(session.NextHeader(Smb2Command.Echo, ComplianceHeader.FlagRelatedOperations, 72), ComplianceRequests.Empty4()), 72);
            byte[] cancel = HardeningWireFuzzSuite.Concat(session.NextHeader(Smb2Command.Cancel), ComplianceRequests.Empty4());
            await session.Connection.SendFrameAsync(HardeningWireFuzzSuite.Concat(HardeningWireFuzzSuite.Concat(first, second), cancel), token).ConfigureAwait(false);
            HardeningProbeOutcome outcome = await HardeningWireFuzzer.ProbeAsync(session.Connection, token).ConfigureAwait(false);
            List<string> unexpected = server.DrainUnexpected();
            TestAssertions.True(unexpected.Count == 0, "No unexpected server exception: " + string.Join("; ", unexpected));
            TestAssertions.True(outcome == HardeningProbeOutcome.Answered, "The chain is answered and the connection stays usable; outcome " + outcome + ".");
        }

        private static byte[] Pad(byte[] message, int length)
        {
            byte[] padded = new byte[length];
            Buffer.BlockCopy(message, 0, padded, 0, Math.Min(length, message.Length));
            return padded;
        }

        private static async Task ConnectionTasksReleasedAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);

            for (int index = 0; index < 64; index++)
            {
                await using ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false), "NEGOTIATE");
            }

            TestAssertions.True(await server.WaitForQuiescenceAsync(TimeSpan.FromSeconds(10), token).ConfigureAwait(false), "Every connection closed.");

            // The next accepted connection prunes the finished tasks.
            await using (ComplianceConnection last = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false))
            {
                ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(last, SmbDialect.Smb311, token).ConfigureAwait(false), "NEGOTIATE");
                int tracked = server.Server.TrackedConnectionTaskCount;
                TestAssertions.True(tracked <= 2, "The listener tracks only live connection tasks; it tracks " + tracked + " after 65 connections.");
            }
        }

        private static async Task CloseMidFrameAsync(CancellationToken token)
        {
            await using HardeningServer server = await HardeningServer.StartAsync(null, token).ConfigureAwait(false);

            for (int index = 0; index < 8; index++)
            {
                using TcpClient client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, server.Port, token).ConfigureAwait(false);
                NetworkStream stream = client.GetStream();

                // A direct-TCP header announcing 100 bytes ([MS-SMB2] 2.1), then only 10 of them and an orderly close.
                byte[] partial = new byte[14];
                partial[3] = 100;
                await stream.WriteAsync(partial, token).ConfigureAwait(false);
                await stream.FlushAsync(token).ConfigureAwait(false);
                client.Client.Shutdown(SocketShutdown.Send);

                byte[] buffer = new byte[64];
                using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                int read;

                try
                {
                    read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
                }
                catch (IOException)
                {
                    read = 0;
                }

                TestAssertions.Equal(0, read, "The server closes the connection without a response.");
            }

            TestAssertions.True(await server.WaitForQuiescenceAsync(TimeSpan.FromSeconds(10), token).ConfigureAwait(false), "Every connection closed.");
            Exception[] reported = server.ReportedExceptions();
            TestAssertions.Equal(0, reported.Length, "The listener reported no exception: " + (reported.Length == 0 ? string.Empty : reported[0].ToString()));
        }
    }
}
