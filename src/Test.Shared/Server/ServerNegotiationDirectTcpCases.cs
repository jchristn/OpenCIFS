namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Formats.Asn1;
    using System.IO;
    using System.Linq;
    using System.Net;
    using System.Net.Sockets;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;
    using Sample.OpenCifsServer;
    using Touchstone.Core;
    using static OpenCIFS.Server.Tests.Shared.ServerTestSupport;
    internal static class ServerNegotiationDirectTcpCases
    {
        internal static List<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                    new TestCaseDescriptor(
                        suiteId: "Server-Negotiate",
                        caseId: "DirectTcpServerBridgesSmb1MultiProtocolNegotiateToSmb2",
                        displayName: "Direct-TCP server bridges SMB1 multi-protocol negotiate into an SMB2 negotiate response",
                        executeAsync: async token =>
                        {
                            token.ThrowIfCancellationRequested();

                            int port = AllocateTcpPort();
                            DirectTcpServerHandle serverHandle = await StartDirectTcpServerAsync(port, token).ConfigureAwait(false);
                            CancellationTokenSource serverCancellationTokenSource = serverHandle.CancellationTokenSource;
                            Task serverTask = serverHandle.ServerTask;

                            try
                            {
                                using TcpClient tcpClient = new TcpClient();
                                await tcpClient.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                                using NetworkStream stream = tcpClient.GetStream();
                                Smb1NegotiateRequest request = new Smb1NegotiateRequest
                                {
                                    Header = new Smb1Header
                                    {
                                        Command = Smb1Command.Negotiate,
                                        Flags = Smb1HeaderFlags.CaseInsensitive | Smb1HeaderFlags.CanonicalizedPaths,
                                        Flags2 = Smb1HeaderFlags2.LongNames | Smb1HeaderFlags2.Unicode,
                                        ProcessIdHigh = 0x1357,
                                        ProcessIdLow = 0x2468,
                                        MultiplexId = 1
                                    },
                                    Dialects = new string[]
                                    {
                                        "NT LM 0.12",
                                        Smb1NegotiateRequest.Smb2002DialectString,
                                        Smb1NegotiateRequest.Smb2WildcardDialectString
                                    }
                                };

                                await WriteDirectTcpFrameAsync(stream, request.ToByteArray(), token).ConfigureAwait(false);
                                byte[] responsePayload = await ReadDirectTcpFramePayloadAsync(stream, token).ConfigureAwait(false);
                                Smb2CompoundPacket responsePacket = Smb2CompoundPacket.ReadFrom(responsePayload);

                                TestAssertions.Equal(1, responsePacket.Entries.Count, "Expected a single SMB2 negotiate response entry.");
                                TestAssertions.Equal(Smb2Command.Negotiate, responsePacket.Entries[0].Header.Command, "Expected the bridged response command to be SMB2 negotiate.");
                                TestAssertions.Equal(NtStatus.Success, responsePacket.Entries[0].Header.Status, "Expected the bridged response status to be success.");
                                TestAssertions.Equal(0UL, responsePacket.Entries[0].Header.MessageId, "Expected the bridged SMB2 negotiate response to remain bound to sequence number zero.");

                                // [MS-SMB2] 3.3.5.3.1: "SMB 2.???" is answered with the 0x02FF wildcard dialect revision.
                                byte[] responseBody = responsePacket.Entries[0].Payload;
                                TestAssertions.Equal((ushort)0x02FF, BinaryPrimitives.ReadUInt16LittleEndian(responseBody.AsSpan(4, 2)), "Expected the bridged SMB1 negotiate request to be answered with DialectRevision 0x02FF.");
                                TestAssertions.True((BinaryPrimitives.ReadUInt16LittleEndian(responseBody.AsSpan(2, 2)) & (ushort)Smb2SecurityMode.SigningEnabled) != 0, "Expected the bridged SMB2 negotiate response to keep signing enabled.");
                            }
                            finally
                            {
                                await StopDirectTcpServerAsync(serverCancellationTokenSource, serverTask).ConfigureAwait(false);
                            }
                        }),
                    new TestCaseDescriptor(
                        suiteId: "Server-Negotiate",
                        caseId: "DirectTcpServerBridgesSmb1MultiProtocolNegotiateToOptInSmb302",
                        displayName: "Direct-TCP server bridges SMB1 multi-protocol negotiate into an opt-in SMB 3.0.2 negotiate response",
                        executeAsync: async token =>
                        {
                            token.ThrowIfCancellationRequested();

                            int port = AllocateTcpPort();
                            DirectTcpServerHandle serverHandle = await StartDirectTcpServerAsync(
                                port,
                                requireEncryptionForSmb3: false,
                                token).ConfigureAwait(false);
                            CancellationTokenSource serverCancellationTokenSource = serverHandle.CancellationTokenSource;
                            Task serverTask = serverHandle.ServerTask;

                            try
                            {
                                using TcpClient tcpClient = new TcpClient();
                                await tcpClient.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                                using NetworkStream stream = tcpClient.GetStream();
                                Smb1NegotiateRequest request = new Smb1NegotiateRequest
                                {
                                    Header = new Smb1Header
                                    {
                                        Command = Smb1Command.Negotiate,
                                        Flags = Smb1HeaderFlags.CaseInsensitive | Smb1HeaderFlags.CanonicalizedPaths,
                                        Flags2 = Smb1HeaderFlags2.LongNames | Smb1HeaderFlags2.Unicode,
                                        ProcessIdHigh = 0x1357,
                                        ProcessIdLow = 0x2468,
                                        MultiplexId = 1
                                    },
                                    Dialects = new string[]
                                    {
                                        "NT LM 0.12",
                                        Smb1NegotiateRequest.Smb2002DialectString,
                                        Smb1NegotiateRequest.Smb2WildcardDialectString
                                    }
                                };

                                await WriteDirectTcpFrameAsync(stream, request.ToByteArray(), token).ConfigureAwait(false);
                                byte[] responsePayload = await ReadDirectTcpFramePayloadAsync(stream, token).ConfigureAwait(false);
                                Smb2CompoundPacket responsePacket = Smb2CompoundPacket.ReadFrom(responsePayload);
                                byte[] responseBody = responsePacket.Entries[0].Payload;

                                // [MS-SMB2] 3.3.5.3.1: the SMB1 negotiate selects no dialect; the client's SMB2 NEGOTIATE does.
                                TestAssertions.Equal((ushort)0x02FF, BinaryPrimitives.ReadUInt16LittleEndian(responseBody.AsSpan(4, 2)), "Expected the bridged SMB1 negotiate request to be answered with DialectRevision 0x02FF.");
                            }
                            finally
                            {
                                await StopDirectTcpServerAsync(serverCancellationTokenSource, serverTask).ConfigureAwait(false);
                            }
                        }),
                    new TestCaseDescriptor(
                        suiteId: "Server-Negotiate",
                        caseId: "DirectTcpServerRejectsMalformedSmb311PreauthContextUnderRequiredEncryption",
                        displayName: "Direct-TCP server with required encryption answers a malformed SMB 3.1.1 preauth context with STATUS_INVALID_PARAMETER",
                        executeAsync: async token =>
                        {
                            token.ThrowIfCancellationRequested();

                            int port = AllocateTcpPort();
                            DirectTcpServerHandle serverHandle = await StartDirectTcpServerAsync(
                                port,
                                requireEncryptionForSmb3: true,
                                token).ConfigureAwait(false);
                            CancellationTokenSource serverCancellationTokenSource = serverHandle.CancellationTokenSource;
                            Task serverTask = serverHandle.ServerTask;

                            try
                            {
                                using TcpClient tcpClient = new TcpClient();
                                await tcpClient.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                                using NetworkStream stream = tcpClient.GetStream();
                                Smb2NegotiateRequest request = new Smb2NegotiateRequest
                                {
                                    SecurityMode = Smb2SecurityMode.SigningEnabled,
                                    Capabilities = Smb2GlobalCapabilities.LargeMtu | Smb2GlobalCapabilities.Leasing,
                                    ClientGuid = Guid.NewGuid(),
                                    Dialects = new[] { SmbDialect.Smb302, SmbDialect.Smb311 },
                                    NegotiateContextCount = 1,
                                    NegotiateContextData = new byte[]
                                    {
                                        0x01, 0x00, 0x0A, 0x00, 0xAA, 0xBB, 0xCC, 0xDD,
                                        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
                                    }
                                };
                                Smb2CompoundPacket requestPacket = new Smb2CompoundPacket(
                                    new[]
                                    {
                                        new Smb2CompoundPacketEntry(
                                            CreateRequestHeader(Smb2Command.Negotiate, messageId: 0, creditRequest: 2),
                                            request.ToByteArray())
                                    });

                                await WriteDirectTcpFrameAsync(stream, requestPacket.ToByteArray(), token).ConfigureAwait(false);
                                byte[] responsePayload = await ReadDirectTcpFramePayloadAsync(stream, token).ConfigureAwait(false);
                                Smb2CompoundPacket responsePacket = Smb2CompoundPacket.ReadFrom(responsePayload);

                                // [MS-SMB2] 3.3.5.4: with SMB 3.1.1 selected, a PREAUTH_INTEGRITY_CAPABILITIES context whose
                                // declared counts overrun its DataLength fails the request with STATUS_INVALID_PARAMETER.
                                TestAssertions.Equal(NtStatus.InvalidParameter, responsePacket.Entries[0].Header.Status, "Expected the malformed SMB 3.1.1 preauth context to fail negotiate with STATUS_INVALID_PARAMETER.");
                            }
                            finally
                            {
                                await StopDirectTcpServerAsync(serverCancellationTokenSource, serverTask).ConfigureAwait(false);
                            }
                        }),
                    new TestCaseDescriptor(
                        suiteId: "Server-Negotiate",
                        caseId: "DirectTcpServerRejectsSmb1NegotiateWithoutSmb2002Dialect",
                        displayName: "Direct-TCP server closes the connection when an SMB1 multi-protocol negotiate omits SMB 2.002",
                        executeAsync: async token =>
                        {
                            token.ThrowIfCancellationRequested();

                            int port = AllocateTcpPort();
                            DirectTcpServerHandle serverHandle = await StartDirectTcpServerAsync(port, token).ConfigureAwait(false);
                            CancellationTokenSource serverCancellationTokenSource = serverHandle.CancellationTokenSource;
                            Task serverTask = serverHandle.ServerTask;

                            try
                            {
                                using TcpClient tcpClient = new TcpClient();
                                await tcpClient.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                                using NetworkStream stream = tcpClient.GetStream();
                                Smb1NegotiateRequest request = new Smb1NegotiateRequest
                                {
                                    Dialects = new string[]
                                    {
                                        "NT LM 0.12"
                                    }
                                };

                                await WriteDirectTcpFrameAsync(stream, request.ToByteArray(), token).ConfigureAwait(false);
                                byte[]? responsePayload = await TryReadDirectTcpFramePayloadAsync(stream, token).ConfigureAwait(false);

                                if (responsePayload != null)
                                {
                                    throw new InvalidOperationException("Expected the direct-TCP server to close the connection without responding when SMB 2.002 is absent from the SMB1 negotiate preamble.");
                                }
                            }
                            finally
                            {
                                await StopDirectTcpServerAsync(serverCancellationTokenSource, serverTask).ConfigureAwait(false);
                            }
                        })
            };
        }
    }
}

