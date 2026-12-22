namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Direct TCP transport ([MS-SMB2] 2.1) and the multi-protocol SMB_COM_NEGOTIATE ([MS-SMB2] 3.3.5.3).
    /// </summary>
    internal static class ComplianceTransportSuite
    {
        private const string SuiteId = ComplianceTestSuites.TransportSuiteId;
        private const string NtLm012 = "NT LM 0.12";
        private const string Smb2002 = "SMB 2.002";
        private const string Smb2Wildcard = "SMB 2.???";

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(SuiteId, "DirectTcp.Framing", "Transport: every response frame starts with a zero byte and a 3-byte big-endian length that matches the SMB2 message ([MS-SMB2] 2.1)",
                    ComplianceCase.Ids("TRANSPORT.DIRECT_TCP.FRAMING"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, negotiate, "NEGOTIATE over direct TCP");
                        TestAssertions.Equal(0x424D53FEU, BitConverter.ToUInt32(negotiate.Raw, 0), "The frame payload is an SMB2 message.");
                    }),
                ComplianceCase.Create(SuiteId, "DirectTcp.SplitAndCoalescedFrames", "Transport: a frame written in pieces is reassembled, and two frames in one write are both answered ([MS-SMB2] 2.1)",
                    ComplianceCase.Ids("TRANSPORT.DIRECT_TCP.STREAM"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.AuthenticatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
                        byte[] first = await EchoFrameAsync(connection, token).ConfigureAwait(false);
                        await connection.SendRawAsync(first.AsSpan(0, 3).ToArray(), token).ConfigureAwait(false);
                        await Task.Delay(50, token).ConfigureAwait(false);
                        await connection.SendRawAsync(first.AsSpan(3, 40).ToArray(), token).ConfigureAwait(false);
                        await Task.Delay(50, token).ConfigureAwait(false);
                        await connection.SendRawAsync(first.AsSpan(43).ToArray(), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(connection.NextMessageId - 1, token).ConfigureAwait(false), "ECHO sent in three writes");
                        byte[] second = await EchoFrameAsync(connection, token).ConfigureAwait(false);
                        ulong secondId = connection.NextMessageId - 1;
                        byte[] third = await EchoFrameAsync(connection, token).ConfigureAwait(false);
                        ulong thirdId = connection.NextMessageId - 1;
                        byte[] both = new byte[second.Length + third.Length];
                        Buffer.BlockCopy(second, 0, both, 0, second.Length);
                        Buffer.BlockCopy(third, 0, both, second.Length, third.Length);
                        await connection.SendRawAsync(both, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(secondId, token).ConfigureAwait(false), "First of two coalesced frames");
                        ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(thirdId, token).ConfigureAwait(false), "Second of two coalesced frames");
                    }),
                ComplianceCase.Create(SuiteId, "DirectTcp.NonZeroTypeDisconnects", "Transport: a frame whose first byte is not zero (a NetBIOS session request, 0x81) is answered by disconnecting ([MS-SMB2] 2.1)",
                    ComplianceCase.Ids("TRANSPORT.DIRECT_TCP.ZERO_BYTE", "TRANSPORT.NETBIOS"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        byte[] sessionRequest = new byte[4 + 68];
                        sessionRequest[0] = 0x81;
                        sessionRequest[3] = 68;
                        await connection.SendRawAsync(sessionRequest, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }),
                ComplianceCase.Create(SuiteId, "DirectTcp.OversizedFrameDisconnects", "Transport: a frame longer than the server accepts is answered by disconnecting ([MS-SMB2] 2.1, 3.3.5.2)",
                    ComplianceCase.Ids("TRANSPORT.DIRECT_TCP.MAX_LENGTH"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendRawAsync(new byte[] { 0x00, 0xFF, 0xFF, 0xFF, 0xFE, 0x53, 0x4D, 0x42 }, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }),
                ComplianceCase.Create(SuiteId, "Smb1.WildcardNegotiate", "Multi-protocol negotiate: an SMB_COM_NEGOTIATE offering \"SMB 2.???\" is answered with an SMB2 NEGOTIATE response, MessageId 0, DialectRevision 0x02FF and no negotiate contexts; the SMB2 NEGOTIATE that follows selects a dialect ([MS-SMB2] 3.3.5.3.1)",
                    ComplianceCase.Ids("TRANSPORT.SMB1.WILDCARD"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendFrameAsync(Smb1Negotiate(NtLm012, Smb2002, Smb2Wildcard), token).ConfigureAwait(false);
                        ComplianceMessage response = await connection.ReceiveResponseAsync(0, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "SMB_COM_NEGOTIATE with the wildcard");
                        TestAssertions.Equal((ushort)Smb2Command.Negotiate, response.Header.Command, "The response is an SMB2 NEGOTIATE.");
                        TestAssertions.Equal(0UL, response.Header.MessageId, "MessageId is 0.");
                        ComplianceNegotiateResponse negotiate = ComplianceNegotiateResponse.Parse(response.Body);
                        TestAssertions.Equal((ushort)0x02FF, negotiate.DialectRevision, "DialectRevision is the 0x02FF wildcard.");
                        TestAssertions.Equal((ushort)0, negotiate.NegotiateContextCount, "No negotiate contexts.");
                        connection.NextMessageId = 1;
                        ComplianceMessage smb2 = await ComplianceSteps.NegotiateAsync(connection, SmbDialect.Smb311, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, smb2, "The SMB2 NEGOTIATE after the wildcard");
                        TestAssertions.Equal((ushort)0x0311, ComplianceNegotiateResponse.Parse(smb2.Body).DialectRevision, "The second NEGOTIATE selects 3.1.1.");
                    }),
                ComplianceCase.Create(SuiteId, "Smb1.Smb2002Negotiate", "Multi-protocol negotiate: an SMB_COM_NEGOTIATE offering only \"SMB 2.002\" negotiates SMB 2.0.2 directly: DialectRevision 0x0202 ([MS-SMB2] 3.3.5.3.2)",
                    ComplianceCase.Ids("TRANSPORT.SMB1.SMB2002"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendFrameAsync(Smb1Negotiate(NtLm012, Smb2002), token).ConfigureAwait(false);
                        ComplianceMessage response = await connection.ReceiveResponseAsync(0, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "SMB_COM_NEGOTIATE with \"SMB 2.002\"");
                        TestAssertions.Equal((ushort)0x0202, ComplianceNegotiateResponse.Parse(response.Body).DialectRevision, "DialectRevision is 0x0202.");
                        connection.NextMessageId = 1;
                        ComplianceRequest second = new ComplianceRequest(Smb2Command.Negotiate, ComplianceRequests.Negotiate(new ushort[] { 0x0202 }, ComplianceSteps.SigningEnabled, 0, Guid.NewGuid(), null)) { CreditCharge = 0, SessionId = 0, Sign = false, Encrypt = false };
                        await connection.SendAsync(second, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "A NEGOTIATE after the dialect is fixed disconnects ([MS-SMB2] 3.3.5.4).");
                    }),
                ComplianceCase.Create(SuiteId, "Smb1.NoSmb2DialectDisconnects", "Multi-protocol negotiate: an SMB_COM_NEGOTIATE without an SMB2 dialect string is answered by disconnecting, as the server does not implement SMB1 ([MS-SMB2] 3.3.5.3)",
                    ComplianceCase.Ids("TRANSPORT.SMB1.NO_SMB2"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendFrameAsync(Smb1Negotiate("PC NETWORK PROGRAM 1.0", NtLm012), token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }),
                ComplianceCase.Create(SuiteId, "Smb1.AfterSmb2NegotiateDisconnects", "Multi-protocol negotiate: an SMB_COM_NEGOTIATE after the SMB2 NEGOTIATE is answered by disconnecting ([MS-SMB2] 3.3.5.3)",
                    ComplianceCase.Ids("TRANSPORT.SMB1.AFTER_NEGOTIATE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.NegotiatedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
                        await connection.SendFrameAsync(Smb1Negotiate(NtLm012, Smb2002, Smb2Wildcard), token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }),
                ComplianceCase.Create(SuiteId, "Smb1.WildcardThenOtherCommandDisconnects", "Multi-protocol negotiate: after the 0x02FF response, a request other than NEGOTIATE is answered by disconnecting ([MS-SMB2] 3.3.5.2.2)",
                    ComplianceCase.Ids("TRANSPORT.SMB1.WILDCARD_STATE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendFrameAsync(Smb1Negotiate(Smb2002, Smb2Wildcard), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(0, token).ConfigureAwait(false), "Wildcard SMB_COM_NEGOTIATE");
                        connection.NextMessageId = 1;
                        ComplianceRequest echo = new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditCharge = 0, SessionId = 0, Sign = false, Encrypt = false };
                        await connection.SendAsync(echo, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "Connection.NegotiateDialect is 0x02FF, so the server disconnects.");
                    })
            };
        }

        /// <summary>
        /// An SMB_COM_NEGOTIATE ([MS-CIFS] 2.2.4.52.1): the 32-byte SMB header, WordCount 0, ByteCount, then each
        /// dialect as 0x02, the ASCII string and a terminating NUL.
        /// </summary>
        private static byte[] Smb1Negotiate(params string[] dialects)
        {
            ComplianceWriter dialectBytes = new ComplianceWriter();

            for (int index = 0; index < dialects.Length; index++)
            {
                dialectBytes.U8(0x02).Bytes(Encoding.ASCII.GetBytes(dialects[index])).U8(0);
            }

            byte[] dialectArray = dialectBytes.ToArray();
            ComplianceWriter writer = new ComplianceWriter();
            writer.Bytes(new byte[] { 0xFF, 0x53, 0x4D, 0x42 }).U8(0x72).U32(0).U8(0x18).U16(0xC853).U16(0).U64(0).U16(0).U16(0xFFFF).U16(0xFEFF).U16(0).U16(0);
            writer.U8(0).U16((ushort)dialectArray.Length).Bytes(dialectArray);
            return writer.ToArray();
        }

        /// <summary>
        /// A framed, unsigned ECHO at the next MessageId, ready to write to the socket.
        /// </summary>
        private static async Task<byte[]> EchoFrameAsync(ComplianceConnection connection, CancellationToken token)
        {
            ComplianceRequest probe = new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { Sign = false, Encrypt = false };
            ulong probeId = await connection.SendAsync(probe, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await connection.ReceiveResponseAsync(probeId, token).ConfigureAwait(false), "Setup: ECHO");
            byte[] message = (byte[])connection.LastSentMessages[0].Clone();
            ulong messageId = connection.NextMessageId;
            connection.NextMessageId = messageId + 1;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(message.AsSpan(24, 8), messageId);
            byte[] frame = new byte[message.Length + 4];
            frame[1] = (byte)(message.Length >> 16);
            frame[2] = (byte)(message.Length >> 8);
            frame[3] = (byte)message.Length;
            Buffer.BlockCopy(message, 0, frame, 4, message.Length);
            return frame;
        }
    }
}
