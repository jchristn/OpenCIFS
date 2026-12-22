namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// The OpenCIFS client against a misbehaving server (<see cref="HostileServer" />): one misbehavior per case, each
    /// checked against the [MS-SMB2] 3.2.5.x client receive rules. Every case requires that the client never hangs,
    /// fails only with its documented exceptions, and closes the connection where the specification says to.
    /// </summary>
    internal static class ClientRobustnessSuite
    {
        internal const string SuiteId = "Client-Robustness";

        private const int HeaderSize = 64;
        private const int OffsetStatus = 8;
        private const int OffsetCredits = 14;
        private const int OffsetFlags = 16;
        private const int OffsetMessageId = 24;
        private const int OffsetAsyncId = 32;
        private const int OffsetSessionId = 40;
        private const int TransformOffsetSessionId = 44;
        private const uint FlagAsyncCommand = 0x00000002U;
        private const int ShortRequestTimeoutMs = 1500;

        private static readonly SmbDialect[] Dialects = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            foreach (SmbDialect dialect in Dialects)
            {
                SmbDialect current = dialect;
                string suffix = ((ushort)current).ToString("X4");
                cases.Add(new TestCaseDescriptor(SuiteId, "Baseline" + suffix, "Baseline " + current + ": the hostile server, behaving, serves the whole workload", token => BaselineAsync(current, false, token)));
                cases.Add(new TestCaseDescriptor(SuiteId, "BadSignatureDisconnects" + suffix, "3.2.5.1.3: a " + current + " response with a bad signature fails the request and closes the connection", token => BadSignatureAsync(current, token)));
            }

            cases.Add(new TestCaseDescriptor(SuiteId, "BaselineEncrypted", "Baseline encrypted SMB 3.1.1: every request after SESSION_SETUP is encrypted, and the workload succeeds", token => BaselineAsync(SmbDialect.Smb311, true, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "UnknownMessageIdIsDiscarded", "3.2.5.1.2: an unsolicited response with a MessageId that matches no request is discarded", UnknownMessageIdIsDiscardedAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "WrongMessageIdExpires", "3.2.5.1.2, 3.2.6.1: a response with the wrong MessageId is discarded and the request expires", WrongMessageIdExpiresAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "WrongMessageIdInCompoundFails", "3.2.5.1.2, 3.2.5.1.7: a compounded reply with one wrong MessageId fails the request and closes the connection", WrongMessageIdInCompoundAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "UnsolicitedAsyncResponseIsDiscarded", "3.2.5.1.2: an unsolicited async response that is not a break is discarded", UnsolicitedAsyncResponseIsDiscardedAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "UnsolicitedNotificationIsDiscarded", "3.2.5.1.2: a MessageId 0xFFFFFFFFFFFFFFFF message that is not OPLOCK_BREAK is discarded", UnsolicitedNotificationIsDiscardedAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "DuplicateResponsesAreDiscarded", "3.2.5.1.2: a second copy of every response is discarded and the data stays correct", DuplicateResponsesAreDiscardedAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "UnsignedResponseDisconnects", "3.2.5.1.3: an unsigned response on a session that requires signing fails and closes the connection", UnsignedResponseDisconnectsAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "EncryptedBadTagDisconnects0311", "3.2.5.1.1.1: an SMB 3.1.1 transform whose tag fails closes the connection", token => EncryptedBadTagAsync(SmbDialect.Smb311, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "EncryptedBadTagDisconnects0300", "3.2.5.1.1.1: an SMB 3.0 transform whose tag fails closes the connection", token => EncryptedBadTagAsync(SmbDialect.Smb30, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "EncryptedUnknownSessionDisconnects", "3.2.5.1.1.1: a transform for a session the client does not have closes the connection", EncryptedUnknownSessionAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "EncryptedInnerSessionMismatchDisconnects", "3.2.5.1.1.1: a decrypted message for another session than its transform closes the connection", EncryptedInnerSessionMismatchAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "NestedTransformDisconnects", "3.2.5.1.1.1: a transform nested in a transform closes the connection", NestedTransformAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "FrameLengthPastLimitDisconnects", "3.2.5.1.7: a direct-TCP frame longer than the client accepts fails and closes the connection", FrameLengthPastLimitAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "ReadDataLengthPastRequestFails", "3.2.5.11: READ data longer than the request's Length fails the request", ReadDataLengthPastRequestAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "ReadDataLengthPastMaxReadSizeFails", "3.2.5.11: READ data longer than MaxReadSize fails the request", ReadDataLengthPastMaxReadSizeAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "ReadRdmaTransformFlagFails", "3.2.5.11: SMB2_READFLAG_RESPONSE_RDMA_TRANSFORM over direct TCP fails the READ", ReadRdmaTransformFlagAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "QueryInfoOutputPastRequestFails", "3.2.5.17: QUERY_INFO output longer than the request's OutputBufferLength fails the request", QueryInfoOutputPastRequestAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "QueryDirectoryOutputPastRequestFails", "3.2.5.15: QUERY_DIRECTORY output longer than the request's OutputBufferLength fails the request", QueryDirectoryOutputPastRequestAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "ReadDataOffsetPastBufferFails", "3.2.5.1.7: a READ DataOffset and DataLength past the end of the message fail the request", ReadDataOffsetPastBufferAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "QueryInfoOffsetPastBufferFails", "3.2.5.1.7: a QUERY_INFO OutputBufferOffset past the end of the message fails the request", QueryInfoOffsetPastBufferAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "DirectoryEntryOffsetPastBufferFails", "3.2.5.1.7: a FILE_FULL_DIR_INFORMATION NextEntryOffset past the buffer fails the enumeration", DirectoryEntryOffsetPastBufferAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateUnofferedDialectFails", "3.2.5.2: a NEGOTIATE response with a dialect the client did not offer fails the connect and closes the connection", NegotiateUnofferedDialectAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateWithoutPreauthFails", "3.2.5.2: an SMB 3.1.1 NEGOTIATE response without a preauth integrity context fails the connect", token => NegotiateContextsAsync(new List<ComplianceNegotiateContext> { ComplianceClientResponses.EncryptionContext(0x0002) }, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateTwoPreauthContextsFails", "3.2.5.2: two SMB2_PREAUTH_INTEGRITY_CAPABILITIES contexts fail the connect", token => NegotiateContextsAsync(new List<ComplianceNegotiateContext> { ComplianceClientResponses.PreauthContext(), ComplianceClientResponses.PreauthContext() }, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateUnofferedCipherFails", "3.2.5.2: an encryption context naming a cipher the client did not offer fails the connect", token => NegotiateContextsAsync(new List<ComplianceNegotiateContext> { ComplianceClientResponses.PreauthContext(), ComplianceClientResponses.EncryptionContext(0x0077) }, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateTwoCiphersFails", "3.2.5.2: an encryption context with CipherCount 2 fails the connect", token => NegotiateContextsAsync(new List<ComplianceNegotiateContext> { ComplianceClientResponses.PreauthContext(), new ComplianceNegotiateContext(ComplianceClientResponses.ContextEncryption, new byte[] { 2, 0, 2, 0, 1, 0 }) }, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateUnofferedHashFails", "3.2.5.2: a preauth context naming a hash the client did not offer fails the connect", token => NegotiateContextsAsync(new List<ComplianceNegotiateContext> { new ComplianceNegotiateContext(ComplianceClientResponses.ContextPreauth, new byte[] { 1, 0, 0, 0, 0x99, 0 }) }, token)));
            cases.Add(new TestCaseDescriptor(SuiteId, "NegotiateContextOffsetPastBufferFails", "3.2.5.1.7: a NegotiateContextOffset past the end of the message fails the connect", NegotiateContextOffsetPastBufferAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "MalformedNtlmChallengeFails", "3.2.5.1.7: a SESSION_SETUP challenge whose NTLM token does not decode fails the connect with a client exception (fuzz seed 403694)", MalformedNtlmChallengeAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "ZeroCreditsForeverFails", "3.2.5.1.4: a server that never grants a credit fails the client's operations instead of stalling them", ZeroCreditsForeverAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "CreditWindowIsBounded", "3.2.5.1.4: a server granting 65535 credits on every response cannot grow the window without bound", CreditWindowIsBoundedAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallAfterConnectTimesOut", "A server that accepts and never answers NEGOTIATE fails the connect within ConnectTimeoutMs", StallAfterConnectAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallAfterNegotiateTimesOut", "3.2.6.1: a server that never answers SESSION_SETUP fails the connect within RequestTimeoutMs", StallAfterNegotiateAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallAfterRequestTimesOut", "3.2.6.1: an unanswered WRITE expires after RequestTimeoutMs and closes the connection", StallAfterRequestAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallMidResponseTimesOut", "3.2.6.1: a partial response frame expires after RequestTimeoutMs and closes the connection", StallMidResponseAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallHonoursCancellation", "An unanswered request with expiration off ends with OperationCanceledException when its token is cancelled", StallHonoursCancellationAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "StallMidResponseHonoursCancellation", "A partial response frame with expiration off ends when the token is cancelled, and the connection is not reused", StallMidResponseHonoursCancellationAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "CloseMidRequestFails", "A server that closes instead of answering fails the request with a transport exception", CloseMidRequestAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "CloseMidFrameFails", "A server that closes in the middle of a response frame fails the request", CloseMidFrameAsync));
            cases.Add(new TestCaseDescriptor(SuiteId, "OutstandingRequestsFaultOnConnectionLoss", "Every queued operation completes, faulted, when the connection fails under it", OutstandingRequestsFaultAsync));
            return new TestSuiteDescriptor(SuiteId, "Client against a misbehaving server", cases);
        }

        private static async Task BaselineAsync(SmbDialect dialect, bool encrypted, CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(dialect, null, token, s => s.SessionFlags = encrypted ? (ushort)0x0004 : (ushort)0);
            List<Exception?> outcomes = await ClientRobustnessWorkload.RunAsync(dialect, server.Port, encrypted, token).ConfigureAwait(false);

            for (int index = 0; index < outcomes.Count; index++)
            {
                if (outcomes[index] != null)
                {
                    throw new InvalidOperationException("Step " + index + " failed: " + outcomes[index]!.GetType().Name + ": " + outcomes[index]!.Message);
                }
            }

            await using HostileServer second = HostileServer.Start(dialect, null, token, s => s.SessionFlags = encrypted ? (ushort)0x0004 : (ushort)0);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(second, encrypted, ShortRequestTimeoutMs, token).ConfigureAwait(false);
            await WriteAndVerifyAsync(session, "verify.bin", 5000, token).ConfigureAwait(false);

            if (encrypted && second.EncryptedRequests == 0)
            {
                throw new InvalidOperationException("The session asked for encryption but the client sent no encrypted request.");
            }

            if (!encrypted && second.EncryptedRequests != 0)
            {
                throw new InvalidOperationException("The client encrypted " + second.EncryptedRequests + " requests on a session that does not encrypt.");
            }

            RequireCleanScript(second);
        }

        private static async Task BadSignatureAsync(SmbDialect dialect, CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) => response.CorruptSignature = true);
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(dialect, false, trigger, "a WRITE response with a bad signature", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task UnsignedResponseDisconnectsAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) =>
            {
                response.Sign = false;
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(response.Message.AsSpan(OffsetFlags, 4));
                BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(OffsetFlags, 4), flags & ~ComplianceHeader.FlagSigned);
            });
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, false, trigger, "an unsigned WRITE response", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task EncryptedBadTagAsync(SmbDialect dialect, CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) => response.CorruptSignature = true);
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(dialect, true, trigger, "a transform with a bad tag", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task EncryptedUnknownSessionAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) =>
            {
                response.TransformPayload = payload =>
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(TransformOffsetSessionId, 8), HostileServer.SessionId + 0x10);
                    return payload;
                };
            });
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, true, trigger, "a transform for an unknown session", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task EncryptedInnerSessionMismatchAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) =>
                BinaryPrimitives.WriteUInt64LittleEndian(response.Message.AsSpan(OffsetSessionId, 8), HostileServer.SessionId + 0x10));
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, true, trigger, "a decrypted message for another session", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task NestedTransformAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) =>
            {
                if (!server.TryGetSession(out ComplianceSession? session) || session == null || session.ServerToClientKey == null)
                {
                    throw new InvalidOperationException("The server has no session keys to nest a transform with.");
                }

                byte[] key = session.ServerToClientKey;
                SmbCipherAlgorithmId cipher = session.Cipher;
                response.TransformPayload = payload => Smb3MessageTransform.EncryptPacket(payload, HostileServer.SessionId, key, cipher);
            });
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, true, trigger, "a nested transform", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task FrameLengthPastLimitAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) => response.DeclaredFrameLength = 0x00FFFFFF);
            Exception failure = await RequireDisconnectingFailureAsync<OpenCifsClientException>(SmbDialect.Smb311, false, trigger, "a 16 MiB frame length", WriteAsync, token).ConfigureAwait(false);
            RequireNotTimeout(failure, "a 16 MiB frame length");
        }

        private static async Task ReadDataLengthPastRequestAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) => SetReadData(response, new byte[200], 0x50));
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "READ data of 200 bytes for a 100-byte request", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task ReadDataLengthPastMaxReadSizeAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) => SetReadData(response, new byte[server.MaxSize + 4096], 0x50));
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "READ data past MaxReadSize", (session, cancellation) => session.Share!.Files.ReadAllBytesAsync("seed.bin", cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task ReadRdmaTransformFlagAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) =>
            {
                // DataRemaining is at body offset 8 and Flags (Reserved2 before 3.1.1) at 12 ([MS-SMB2] 2.2.20).
                BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(HeaderSize + 12, 4), 0x00000001U);
            });
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "a READ response with SMB2_READFLAG_RESPONSE_RDMA_TRANSFORM", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task QueryInfoOutputPastRequestAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.QueryInfo, (server, response) =>
            {
                uint requested = BinaryPrimitives.ReadUInt32LittleEndian(HostileServer.Body(response.Request).AsSpan(4, 4));
                SetOutputBuffer(response, new byte[requested + 8], 0x48);
            });
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "QUERY_INFO output past OutputBufferLength", (session, cancellation) => session.Share!.Metadata.GetAttributesAsync("seed.bin", cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task QueryDirectoryOutputPastRequestAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.QueryDirectory, (server, response) =>
            {
                uint requested = BinaryPrimitives.ReadUInt32LittleEndian(HostileServer.Body(response.Request).AsSpan(28, 4));
                SetOutputBuffer(response, new byte[requested + 8], 0x48);
            });
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "QUERY_DIRECTORY output past OutputBufferLength", (session, cancellation) => session.Share!.Directories.EnumerateAsync(string.Empty, null, cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task ReadDataOffsetPastBufferAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) =>
            {
                response.Message[HeaderSize + 2] = 0xF0;
                BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(HeaderSize + 4, 4), 100);
            });
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "a READ DataOffset past the message", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task QueryInfoOffsetPastBufferAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.QueryInfo, (server, response) =>
                BinaryPrimitives.WriteUInt16LittleEndian(response.Message.AsSpan(HeaderSize + 2, 2), 0x1000));
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "a QUERY_INFO OutputBufferOffset past the message", (session, cancellation) => session.Share!.Metadata.GetAttributesAsync("seed.bin", cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task DirectoryEntryOffsetPastBufferAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.QueryDirectory, (server, response) =>
            {
                int offset = BinaryPrimitives.ReadUInt16LittleEndian(response.Message.AsSpan(HeaderSize + 2, 2));
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(response.Message.AsSpan(HeaderSize + 4, 4));

                if (length >= 4 && offset + 4 <= response.Message.Length)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(offset, 4), length + 64);
                }
            });
            await RequireFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, trigger, "a NextEntryOffset past the buffer", (session, cancellation) => session.Share!.Directories.EnumerateAsync(string.Empty, null, cancellation), null, token).ConfigureAwait(false);
        }

        private static async Task NegotiateUnofferedDialectAsync(CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb302, null, token, s => s.NegotiateDialectRevision = 0x0210);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb302, server.Port, false, ShortRequestTimeoutMs, 5000);

            try
            {
                await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientException>("ConnectAsync against dialect 0x0210", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                RequireClientDisconnected(client, "an unoffered dialect");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task NegotiateContextsAsync(List<ComplianceNegotiateContext> contexts, CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, null, token, s => s.NegotiateContexts = contexts);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb311, server.Port, false, ShortRequestTimeoutMs, 5000);

            try
            {
                await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientException>("ConnectAsync with bad negotiate contexts", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                RequireClientDisconnected(client, "bad negotiate contexts");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task NegotiateContextOffsetPastBufferAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.Negotiate, true, true, Sync((server, response) =>
                BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(HeaderSize + 60, 4), 0x0000FFF0U)));
            await using HostileServer hostile = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb311, hostile.Port, false, ShortRequestTimeoutMs, 5000);

            try
            {
                await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientProtocolException>("ConnectAsync with NegotiateContextOffset past the message", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                trigger.RequireFired("NEGOTIATE");
                RequireClientDisconnected(client, "a NegotiateContextOffset past the message");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task MalformedNtlmChallengeAsync(CancellationToken token)
        {
            // The mutation the fuzz found: a 32-bit field inside the challenge's security buffer set to 0x0000FFFF.
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.SessionSetup, true, true, Sync((server, response) =>
                BinaryPrimitives.WriteUInt32LittleEndian(response.Message.AsSpan(HeaderSize + 44, 4), 0x0000FFFFU)));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb302, trigger.HookAsync, token);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb302, server.Port, false, ShortRequestTimeoutMs, 5000);

            try
            {
                await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientException>("ConnectAsync with a malformed NTLM challenge", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                trigger.RequireFired("SESSION_SETUP");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task ZeroCreditsForeverAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(null, false, true, Sync((server, response) =>
                BinaryPrimitives.WriteUInt16LittleEndian(response.Message.AsSpan(OffsetCredits, 2), 0)));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb311, server.Port, false, 0, 5000);
            Stopwatch elapsed = Stopwatch.StartNew();

            try
            {
                // No cancellation and no request expiration: the client itself must see that no credit can arrive.
                Exception? failure = await ClientRobustnessAssert.RunAsync("ConnectAsync with no credits granted", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), CancellationToken.None), token).ConfigureAwait(false);

                if (!(failure is OpenCifsClientException))
                {
                    throw new InvalidOperationException("ConnectAsync with no credits ended with " + (failure == null ? "success" : failure.GetType().Name) + "; an OpenCifsClientException was expected.");
                }

                if (elapsed.Elapsed > TimeSpan.FromSeconds(5))
                {
                    throw new InvalidOperationException("ConnectAsync with no credits took " + elapsed.Elapsed.TotalSeconds + " s to fail.");
                }
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task CreditWindowIsBoundedAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(null, false, false, Sync((server, response) =>
                BinaryPrimitives.WriteUInt16LittleEndian(response.Message.AsSpan(OffsetCredits, 2), ushort.MaxValue)));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, false, ShortRequestTimeoutMs, token).ConfigureAwait(false);
            trigger.Armed = true;
            int credits = 0;
            await ClientRobustnessSession.Succeeds("RequestMaximumCreditsAsync", async cancellation => credits = await session.Client.Connection.RequestMaximumCreditsAsync(cancellation).ConfigureAwait(false), token).ConfigureAwait(false);

            for (int index = 0; index < 8; index++)
            {
                await ClientRobustnessSession.Succeeds("EchoAsync", cancellation => session.Client.EchoAsync(cancellation), token).ConfigureAwait(false);
            }

            int window = session.Client.Connection.Session.AvailableCredits;

            if (credits > OpenCifsClientSession.MaximumCreditWindow || window > OpenCifsClientSession.MaximumCreditWindow)
            {
                throw new InvalidOperationException("The credit window grew to " + Math.Max(credits, window) + ", past " + OpenCifsClientSession.MaximumCreditWindow + ".");
            }

            trigger.RequireFired("credit grants");
            await WriteAndVerifyAsync(session, "credits.bin", 4000, token).ConfigureAwait(false);
        }

        private static async Task StallAfterConnectAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.Negotiate, true, true, Sync((server, response) =>
            {
                response.Suppress = true;
                response.After = HostileServerAfterSend.Stall;
            }));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb311, server.Port, false, 0, 1000);

            try
            {
                OpenCifsClientTransportException failure = await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientTransportException>("ConnectAsync against a silent server", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                RequireTimeout(failure, "a server that never answers NEGOTIATE");
                RequireClientDisconnected(client, "the connect timed out");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task StallAfterNegotiateAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.SessionSetup, true, true, Sync((server, response) =>
            {
                response.Suppress = true;
                response.After = HostileServerAfterSend.Stall;
            }));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            OpenCifsClient client = ClientRobustnessSession.Build(SmbDialect.Smb311, server.Port, false, ShortRequestTimeoutMs, 30000);
            Stopwatch elapsed = Stopwatch.StartNew();

            try
            {
                OpenCifsClientTransportException failure = await ClientRobustnessAssert.FailsWithAsync<OpenCifsClientTransportException>("ConnectAsync against a server silent after NEGOTIATE", ClientRobustnessSession.StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false);
                RequireTimeout(failure, "a server that never answers SESSION_SETUP");
                RequireWithin(elapsed, TimeSpan.FromMilliseconds(ShortRequestTimeoutMs * 3), "the SESSION_SETUP expiration");
                RequireClientDisconnected(client, "SESSION_SETUP expired");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static async Task StallAfterRequestAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Silence(HostileServerAfterSend.Stall);
            Exception failure = await RequireDisconnectingFailureAsync<OpenCifsClientTransportException>(SmbDialect.Smb311, false, trigger, "an unanswered WRITE", WriteAsync, token).ConfigureAwait(false);
            RequireTimeout((OpenCifsClientTransportException)failure, "an unanswered WRITE");
        }

        private static async Task StallMidResponseAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) => response.PartialFrameBytes = 30);
            Exception failure = await RequireDisconnectingFailureAsync<OpenCifsClientTransportException>(SmbDialect.Smb311, false, trigger, "a partial READ response", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), token).ConfigureAwait(false);
            RequireTimeout((OpenCifsClientTransportException)failure, "a partial READ response");
        }

        private static async Task StallHonoursCancellationAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Silence(HostileServerAfterSend.Stall);
            await RequireCancellationAsync(trigger, "an unanswered WRITE", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task StallMidResponseHonoursCancellationAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) => response.PartialFrameBytes = 30);
            await RequireCancellationAsync(trigger, "a partial READ response", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), token).ConfigureAwait(false);
        }

        private static async Task CloseMidRequestAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Silence(HostileServerAfterSend.Close);
            await RequireDisconnectingFailureAsync<OpenCifsClientTransportException>(SmbDialect.Smb311, false, trigger, "a server that closes instead of answering", WriteAsync, token).ConfigureAwait(false);
        }

        private static async Task CloseMidFrameAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Read, (server, response) =>
            {
                response.PartialFrameBytes = 30;
                response.After = HostileServerAfterSend.Close;
            });
            Exception failure = await RequireDisconnectingFailureAsync<OpenCifsClientException>(SmbDialect.Smb311, false, trigger, "a server that closes mid-frame", (session, cancellation) => session.Share!.Files.ReadAsync("seed.bin", 0, 100, cancellation), token).ConfigureAwait(false);
            RequireNotTimeout(failure, "a server that closes mid-frame");
        }

        private static async Task OutstandingRequestsFaultAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Echo, (server, response) =>
            {
                response.Suppress = true;
                response.After = HostileServerAfterSend.Close;
            });
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, false, 0, token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("WriteAllBytesAsync seed.bin", cancellation => session.Share!.Files.WriteAllBytesAsync("seed.bin", ClientRobustnessWorkload.Content(3000), cancellation), token).ConfigureAwait(false);
            trigger.Armed = true;
            List<Task<Exception?>> operations = new List<Task<Exception?>>
            {
                ClientRobustnessAssert.RunAsync("EchoAsync 1", ClientRobustnessSession.StepTimeout, cancellation => session.Client.EchoAsync(cancellation), token),
                ClientRobustnessAssert.RunAsync("EchoAsync 2", ClientRobustnessSession.StepTimeout, cancellation => session.Client.EchoAsync(cancellation), token),
                ClientRobustnessAssert.RunAsync("ReadAllBytesAsync", ClientRobustnessSession.StepTimeout, cancellation => session.Share!.Files.ReadAllBytesAsync("seed.bin", cancellation), token),
                ClientRobustnessAssert.RunAsync("GetAttributesAsync", ClientRobustnessSession.StepTimeout, cancellation => session.Share!.Metadata.GetAttributesAsync("seed.bin", cancellation), token)
            };
            Stopwatch elapsed = Stopwatch.StartNew();
            Exception?[] outcomes = await Task.WhenAll(operations).ConfigureAwait(false);

            for (int index = 0; index < outcomes.Length; index++)
            {
                if (!(outcomes[index] is OpenCifsClientException))
                {
                    throw new InvalidOperationException("Queued operation " + index + " ended with " + (outcomes[index] == null ? "success" : outcomes[index]!.GetType().Name) + " after the connection closed; an OpenCifsClientException was expected.");
                }
            }

            RequireWithin(elapsed, TimeSpan.FromSeconds(3), "the queued operations");
            trigger.RequireFired("ECHO");
            session.RequireDisconnected("the server closed the connection");
        }

        private static async Task UnknownMessageIdIsDiscardedAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.Write, true, false, async (server, response, cancellation) =>
            {
                byte[] stray = (byte[])response.Message.Clone();
                ulong messageId = BinaryPrimitives.ReadUInt64LittleEndian(stray.AsSpan(OffsetMessageId, 8));
                BinaryPrimitives.WriteUInt64LittleEndian(stray.AsSpan(OffsetMessageId, 8), messageId + 5000);
                await server.SendMessageAsync(stray, true, response.Encrypt, cancellation).ConfigureAwait(false);
            });
            await RequireDiscardedAsync(trigger, token).ConfigureAwait(false);
        }

        private static async Task WrongMessageIdExpiresAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = Once(Smb2Command.Echo, (server, response) => ShiftMessageId(response));
            Exception failure = await RequireDisconnectingFailureAsync<OpenCifsClientTransportException>(SmbDialect.Smb311, false, trigger, "an ECHO response with the wrong MessageId", EchoAsync, token).ConfigureAwait(false);
            RequireTimeout((OpenCifsClientTransportException)failure, "an ECHO response with the wrong MessageId");
        }

        private static async Task WrongMessageIdInCompoundAsync(CancellationToken token)
        {
            // One response of a compounded reply answers no request in the chain: the reply cannot complete the request
            // and the client fails it rather than wait for a response that has already been replaced.
            HostileServerTrigger trigger = Once(Smb2Command.Write, (server, response) => ShiftMessageId(response));
            await RequireDisconnectingFailureAsync<OpenCifsClientProtocolException>(SmbDialect.Smb311, false, trigger, "a compounded WRITE response with the wrong MessageId", WriteAsync, token).ConfigureAwait(false);
        }

        private static void ShiftMessageId(HostileServerResponse response)
        {
            ulong messageId = BinaryPrimitives.ReadUInt64LittleEndian(response.Message.AsSpan(OffsetMessageId, 8));
            BinaryPrimitives.WriteUInt64LittleEndian(response.Message.AsSpan(OffsetMessageId, 8), messageId + 1000);
        }

        private static Task EchoAsync(ClientRobustnessSession session, CancellationToken cancellation)
        {
            return session.Client.EchoAsync(cancellation);
        }

        private static async Task UnsolicitedAsyncResponseIsDiscardedAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.Write, true, false, async (server, response, cancellation) =>
            {
                byte[] stray = (byte[])response.Message.Clone();
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(stray.AsSpan(OffsetFlags, 4));
                BinaryPrimitives.WriteUInt32LittleEndian(stray.AsSpan(OffsetFlags, 4), flags | FlagAsyncCommand);
                BinaryPrimitives.WriteUInt64LittleEndian(stray.AsSpan(OffsetMessageId, 8), 0x0000000077770000UL);
                BinaryPrimitives.WriteUInt64LittleEndian(stray.AsSpan(OffsetAsyncId, 8), 0x0000000000ABCDEFUL);
                BinaryPrimitives.WriteUInt32LittleEndian(stray.AsSpan(OffsetStatus, 4), (uint)NtStatus.Success);
                await server.SendMessageAsync(stray, true, response.Encrypt, cancellation).ConfigureAwait(false);
            });
            await RequireDiscardedAsync(trigger, token).ConfigureAwait(false);
        }

        private static async Task UnsolicitedNotificationIsDiscardedAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(Smb2Command.Write, true, false, async (server, response, cancellation) =>
            {
                byte[] stray = (byte[])response.Message.Clone();
                BinaryPrimitives.WriteUInt64LittleEndian(stray.AsSpan(OffsetMessageId, 8), ulong.MaxValue);
                await server.SendMessageAsync(stray, true, response.Encrypt, cancellation).ConfigureAwait(false);
            });
            await RequireDiscardedAsync(trigger, token).ConfigureAwait(false);
        }

        private static async Task DuplicateResponsesAreDiscardedAsync(CancellationToken token)
        {
            HostileServerTrigger trigger = new HostileServerTrigger(null, false, false, Sync((server, response) => response.Duplicate = true));
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, false, ShortRequestTimeoutMs, token).ConfigureAwait(false);
            trigger.Armed = true;
            await WriteAndVerifyAsync(session, "dup.bin", 3000, token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("GetAttributesAsync", cancellation => session.Share!.Metadata.GetAttributesAsync("dup.bin", cancellation), token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("EnumerateAsync", cancellation => session.Share!.Directories.EnumerateAsync(string.Empty, null, cancellation), token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("EchoAsync", cancellation => session.Client.EchoAsync(cancellation), token).ConfigureAwait(false);
            trigger.RequireFired("duplicates");
            RequireCleanScript(server);
        }

        private static async Task RequireDiscardedAsync(HostileServerTrigger trigger, CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, false, ShortRequestTimeoutMs, token).ConfigureAwait(false);
            trigger.Armed = true;
            await ClientRobustnessSession.Succeeds("WriteAllBytesAsync with a stray message", cancellation => WriteAsync(session, cancellation), token).ConfigureAwait(false);
            trigger.RequireFired("the stray message");
            await WriteAndVerifyAsync(session, "after.bin", 2000, token).ConfigureAwait(false);
            RequireCleanScript(server);
        }

        private static async Task<Exception> RequireDisconnectingFailureAsync<TException>(
            SmbDialect dialect,
            bool encrypted,
            HostileServerTrigger trigger,
            string what,
            Func<ClientRobustnessSession, CancellationToken, Task> operation,
            CancellationToken token)
            where TException : Exception
        {
            Exception? failure = null;
            await RequireFailureAsync<TException>(
                dialect,
                trigger,
                what,
                operation,
                async (session, exception) =>
                {
                    failure = exception;
                    session.RequireDisconnected(what);
                    await session.RequireLaterOperationsFailAsync(token).ConfigureAwait(false);
                },
                token,
                encrypted).ConfigureAwait(false);
            return failure!;
        }

        private static async Task RequireFailureAsync<TException>(
            SmbDialect dialect,
            HostileServerTrigger trigger,
            string what,
            Func<ClientRobustnessSession, CancellationToken, Task> operation,
            Func<ClientRobustnessSession, Exception, Task>? after,
            CancellationToken token,
            bool encrypted = false)
            where TException : Exception
        {
            await using HostileServer server = HostileServer.Start(dialect, trigger.HookAsync, token, s => s.SessionFlags = encrypted ? (ushort)0x0004 : (ushort)0);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, encrypted, ShortRequestTimeoutMs, token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("WriteAllBytesAsync seed.bin", cancellation => session.Share!.Files.WriteAllBytesAsync("seed.bin", ClientRobustnessWorkload.Content(3000), cancellation), token).ConfigureAwait(false);
            trigger.Armed = true;
            TException failure = await ClientRobustnessAssert.FailsWithAsync<TException>(what, ClientRobustnessSession.StepTimeout, cancellation => operation(session, cancellation), token).ConfigureAwait(false);
            trigger.RequireFired(what);

            if (after != null)
            {
                await after(session, failure).ConfigureAwait(false);
            }

            RequireCleanScript(server);
        }

        private static async Task RequireCancellationAsync(HostileServerTrigger trigger, string what, Func<ClientRobustnessSession, CancellationToken, Task> operation, CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(SmbDialect.Smb311, trigger.HookAsync, token);
            await using ClientRobustnessSession session = await ClientRobustnessSession.OpenAsync(server, false, 0, token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("WriteAllBytesAsync seed.bin", cancellation => session.Share!.Files.WriteAllBytesAsync("seed.bin", ClientRobustnessWorkload.Content(3000), cancellation), token).ConfigureAwait(false);
            trigger.Armed = true;
            Stopwatch elapsed = Stopwatch.StartNew();
            await ClientRobustnessAssert.FailsWithAsync<OperationCanceledException>(what, TimeSpan.FromMilliseconds(500), cancellation => operation(session, cancellation), token).ConfigureAwait(false);
            RequireWithin(elapsed, TimeSpan.FromSeconds(2), "the cancelled operation");
            trigger.RequireFired(what);

            // The server is still stalling; a later operation must still end (by its own cancellation at the latest).
            Exception? later = await ClientRobustnessAssert.RunAsync("EchoAsync after the cancellation", TimeSpan.FromSeconds(1), cancellation => session.Client.EchoAsync(cancellation), token).ConfigureAwait(false);

            if (later == null)
            {
                throw new InvalidOperationException("EchoAsync succeeded on a connection whose server stopped answering.");
            }
        }

        private static Task WriteAsync(ClientRobustnessSession session, CancellationToken cancellation)
        {
            return session.Share!.Files.WriteAllBytesAsync("target.bin", ClientRobustnessWorkload.Content(1500), cancellation);
        }

        private static async Task WriteAndVerifyAsync(ClientRobustnessSession session, string path, int length, CancellationToken token)
        {
            byte[] content = ClientRobustnessWorkload.Content(length);
            byte[] readBack = Array.Empty<byte>();
            await ClientRobustnessSession.Succeeds("WriteAllBytesAsync " + path, cancellation => session.Share!.Files.WriteAllBytesAsync(path, content, cancellation), token).ConfigureAwait(false);
            await ClientRobustnessSession.Succeeds("ReadAllBytesAsync " + path, async cancellation => readBack = await session.Share!.Files.ReadAllBytesAsync(path, cancellation).ConfigureAwait(false), token).ConfigureAwait(false);

            if (!content.AsSpan().SequenceEqual(readBack))
            {
                throw new InvalidOperationException("ReadAllBytesAsync " + path + " returned " + readBack.Length + " bytes that differ from the " + content.Length + " written.");
            }
        }

        /// <summary>
        /// Once armed, answer nothing (every response of the next frame is suppressed), then stall or close.
        /// </summary>
        private static HostileServerTrigger Silence(HostileServerAfterSend after)
        {
            return new HostileServerTrigger(null, false, false, Sync((server, response) =>
            {
                response.Suppress = true;
                response.After = after;
            }));
        }

        private static HostileServerTrigger Once(Smb2Command command, Action<HostileServer, HostileServerResponse> action)
        {
            return new HostileServerTrigger(command, true, false, Sync(action));
        }

        private static Func<HostileServer, HostileServerResponse, CancellationToken, Task> Sync(Action<HostileServer, HostileServerResponse> action)
        {
            return (server, response, cancellation) =>
            {
                action(server, response);
                return Task.CompletedTask;
            };
        }

        private static void SetReadData(HostileServerResponse response, byte[] data, byte dataOffset)
        {
            byte[] body = new byte[16 + data.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0, 2), 17);
            body[2] = dataOffset;
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4, 4), (uint)data.Length);
            Buffer.BlockCopy(data, 0, body, 16, data.Length);
            SetBody(response, body);
        }

        private static void SetOutputBuffer(HostileServerResponse response, byte[] data, ushort outputOffset)
        {
            byte[] body = new byte[8 + data.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0, 2), 9);
            BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(2, 2), outputOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4, 4), (uint)data.Length);
            Buffer.BlockCopy(data, 0, body, 8, data.Length);
            SetBody(response, body);
        }

        private static void SetBody(HostileServerResponse response, byte[] body)
        {
            byte[] message = new byte[HeaderSize + body.Length];
            Buffer.BlockCopy(response.Message, 0, message, 0, HeaderSize);
            Buffer.BlockCopy(body, 0, message, HeaderSize, body.Length);
            response.Message = message;
        }

        private static void RequireTimeout(OpenCifsClientTransportException failure, string what)
        {
            if (!failure.IsTimeout)
            {
                throw new InvalidOperationException(what + " failed with a transport exception that is not a timeout: " + failure.Message);
            }
        }

        private static void RequireNotTimeout(Exception failure, string what)
        {
            if (failure is OpenCifsClientTransportException transport && transport.IsTimeout)
            {
                throw new InvalidOperationException(what + " was only detected by the request timeout: " + failure.Message);
            }
        }

        private static void RequireWithin(Stopwatch elapsed, TimeSpan limit, string what)
        {
            if (elapsed.Elapsed > limit)
            {
                throw new InvalidOperationException(what + " took " + elapsed.Elapsed.TotalMilliseconds.ToString("F0") + " ms, more than " + limit.TotalMilliseconds + " ms.");
            }
        }

        private static void RequireClientDisconnected(OpenCifsClient client, string because)
        {
            if (client.IsConnected)
            {
                throw new InvalidOperationException("The client is still connected after " + because + ".");
            }
        }

        private static void RequireCleanScript(HostileServer server)
        {
            if (server.ScriptException != null)
            {
                throw new InvalidOperationException("The hostile server failed: " + server.ScriptException.GetType().Name + ": " + server.ScriptException.Message, server.ScriptException);
            }
        }
    }
}
