namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Drives a client pinned to one dialect against <see cref="ComplianceClientFakeServer" /> scripts that send the
    /// responses [MS-SMB2] 3.2.5 says the client must reject or handle.
    /// </summary>
    internal static class ComplianceClientResponseScenarios
    {
        private static readonly TimeSpan ScriptTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(20);

        /// <summary>
        /// [MS-SMB2] 3.2.5.2: a DialectRevision the client did not offer makes it close the connection and fail the
        /// application request.
        /// </summary>
        internal static async Task DialectNotOfferedAsync(SmbDialect dialect, CancellationToken token)
        {
            ushort other = dialect == SmbDialect.Smb2002 ? (ushort)0x0210 : (ushort)0x0202;
            bool closed = false;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(other, ComplianceSteps.SigningEnabled, 0, null, scriptToken).ConfigureAwait(false);
                    closed = await connection.WaitForCloseAsync(scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(server, clientToken => ExpectConnectFailureAsync(dialect, server.Port, "a NEGOTIATE response selecting dialect 0x" + other.ToString("X4"), clientToken), token).ConfigureAwait(false);
            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.True(closed, "[MS-SMB2] 3.2.5.2: the client MUST close the connection.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.2: a 3.1.1 NEGOTIATE response without exactly one SMB2_PREAUTH_INTEGRITY_CAPABILITIES context
        /// is an error, whether the context is missing or doubled.
        /// </summary>
        internal static async Task PreauthContextAsync(bool duplicate, CancellationToken token)
        {
            List<ComplianceNegotiateContext> contexts = new List<ComplianceNegotiateContext>();

            if (duplicate)
            {
                contexts.Add(ComplianceClientResponses.PreauthContext());
                contexts.Add(ComplianceClientResponses.PreauthContext());
            }

            contexts.Add(ComplianceClientResponses.EncryptionContext(0x0002));
            contexts.Add(ComplianceClientResponses.SigningContext(0x0001));
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(0x0311, ComplianceSteps.SigningEnabled, 0, contexts, scriptToken).ConfigureAwait(false);
                    await connection.WaitForCloseAsync(scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(server, clientToken => ExpectConnectFailureAsync(SmbDialect.Smb311, server.Port, duplicate ? "two preauth integrity contexts" : "no preauth integrity context", clientToken), token).ConfigureAwait(false);
            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.2: Ciphers[0] = 0 in the encryption context means no common cipher; Connection.CipherId is 0,
        /// SupportsEncryption is FALSE, and the session's requests go out unencrypted.
        /// </summary>
        internal static async Task CipherNoneAsync(CancellationToken token)
        {
            bool echoPlain = false;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    List<ComplianceNegotiateContext> contexts = new List<ComplianceNegotiateContext>
                    {
                        ComplianceClientResponses.PreauthContext(),
                        ComplianceClientResponses.EncryptionContext(0x0000),
                        ComplianceClientResponses.SigningContext(0x0001)
                    };
                    await connection.NegotiateAsync(0x0311, ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired, 0, contexts, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    echoPlain = !echo.WasEncrypted && echo.SignatureValid == true;
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    await connection.DrainAsync(sessionId, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(SmbDialect.Smb311, server.Port, requireSigning: true, preferEncryption: true), clientToken).ConfigureAwait(false))
                    {
                        TestAssertions.Equal<OpenCIFS.Protocol.SmbCipherAlgorithmId?>(null, client.Session.NegotiatedCipher, "[MS-SMB2] 3.2.5.2: Ciphers[0] = 0 leaves Connection.CipherId 0.");
                        TestAssertions.False(client.Session.IsSessionEncryptionRequired, "[MS-SMB2] 3.2.5.2: SupportsEncryption is FALSE, so the session does not encrypt.");
                        await client.EchoAsync(clientToken).ConfigureAwait(false);
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.True(echoPlain, "Without a cipher the ECHO goes out signed and unencrypted.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.3.1: on 3.1.1 a final SESSION_SETUP response without SMB2_FLAGS_SIGNED is an error to the
        /// application.
        /// </summary>
        internal static async Task UnsignedFinalSessionSetupAsync(CancellationToken token)
        {
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(SmbDialect.Smb311, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage first = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);
                    await connection.ChallengeAsync(first, 0x0000400000000021UL, scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage second = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);
                    byte[] completed = OpenCIFS.Security.SpnegoTokenCodec.EncodeNegTokenResp(new OpenCIFS.Security.SpnegoNegTokenResp { NegotiationState = OpenCIFS.Security.SpnegoNegState.AcceptCompleted });
                    await connection.RespondAsync(second, 0, ComplianceClientResponses.SessionSetup(0, completed), scriptToken, sessionId: second.Header.SessionId).ConfigureAwait(false);
                    await connection.DrainAsync(0, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    OpenCifsClientConnection client = new OpenCifsClientConnection(ComplianceClientSupport.PinnedOptions(SmbDialect.Smb311, server.Port, requireSigning: true, preferEncryption: true));

                    try
                    {
                        OpenCifsClientResult result = await client.TryConnectAndAuthenticateAsync(ComplianceClientSupport.Credential(), clientToken).ConfigureAwait(false);
                        TestAssertions.False(result.IsSuccess, "[MS-SMB2] 3.2.5.3.1: an unsigned SMB 3.1.1 final SESSION_SETUP response MUST fail the authentication.");
                        TestAssertions.False(client.IsAuthenticated, "The client must not consider the session authenticated.");
                    }
                    finally
                    {
                        await client.DisposeAsync().ConfigureAwait(false);
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.3: on a session that requires signing, a response that is not signed, or whose signature
        /// does not verify, is discarded; the application request does not succeed with it.
        /// </summary>
        internal static async Task BadSignatureAsync(SmbDialect dialect, bool unsigned, CancellationToken token)
        {
            bool requestSigned = false;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    requestSigned = echo.Header.IsSigned && echo.SignatureValid == true;
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: !unsigned, corruptSignature: !unsigned, sessionId: sessionId).ConfigureAwait(false);
                    await connection.DrainAsync(sessionId, scriptToken, ClientTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        using CancellationTokenSource echoTimeout = CancellationTokenSource.CreateLinkedTokenSource(clientToken);
                        echoTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                        OpenCifsClientResult result = await client.TryEchoAsync(echoTimeout.Token).ConfigureAwait(false);
                        TestAssertions.False(result.IsSuccess, "[MS-SMB2] 3.2.5.1.3: " + (unsigned ? "an unsigned" : "a wrongly signed") + " response on a signed session MUST be discarded, not accepted.");
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.True(requestSigned, "[MS-SMB2] 3.2.4.1.1: the ECHO itself was signed with a valid signature.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.5 and 3.2.5.1.4: an interim STATUS_PENDING response with SMB2_FLAGS_ASYNC_COMMAND marks the
        /// request asynchronous; the final response, matched by MessageId and AsyncId, completes it; the credits of
        /// both go into the window (so the next request's MessageId follows).
        /// </summary>
        internal static async Task PendingThenFinalAsync(SmbDialect dialect, CancellationToken token)
        {
            ulong secondEchoMessageId = 0;
            ulong firstEchoMessageId = 0;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken, finalCredits: 1).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    firstEchoMessageId = echo.Header.MessageId;
                    const ulong asyncId = 0x0000000000000777UL;

                    // The interim response is never signed ([MS-SMB2] 3.3.4.1.1 / 3.2.5.1.3 skips verification).
                    await connection.RespondAsync(echo, (uint)NtStatus.Pending, ComplianceClientResponses.Error(), scriptToken, credits: 1, asyncId: asyncId, sessionId: sessionId).ConfigureAwait(false);
                    await Task.Delay(200, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, credits: 1, sign: true, asyncId: asyncId, sessionId: sessionId).ConfigureAwait(false);
                    ComplianceClientWireMessage second = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    secondEchoMessageId = second.Header.MessageId;
                    await connection.RespondAsync(second, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    await connection.DrainAsync(sessionId, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        await client.EchoAsync(clientToken).ConfigureAwait(false);
                        await client.EchoAsync(clientToken).ConfigureAwait(false);
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.Equal(firstEchoMessageId + 1, secondEchoMessageId, "[MS-SMB2] 3.2.4.1.6: the next request takes the next sequence number the grants opened.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.1.4: a response that grants 0 credits is a valid response; the client completes the request
        /// and keeps using the credits it still holds.
        /// </summary>
        internal static async Task ZeroCreditGrantAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken, finalCredits: 8).ConfigureAwait(false);

                    for (int index = 0; index < 3; index++)
                    {
                        ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                        await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, credits: 0, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    }

                    await connection.DrainAsync(sessionId, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        for (int index = 0; index < 3; index++)
                        {
                            await client.EchoAsync(clientToken).ConfigureAwait(false);
                        }
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
        }

        /// <summary>
        /// [MS-SMB2] 2.2.2 and 3.2.5.1: a failure status with the SMB2 ERROR response body (StructureSize 9) is
        /// returned to the application as that status.
        /// </summary>
        internal static async Task ErrorResponseAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken).ConfigureAwait(false);
                    ComplianceClientWireMessage tree = await connection.ExpectAsync(Smb2Command.TreeConnect, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(tree, (uint)NtStatus.BadNetworkName, ComplianceClientResponses.Error(), scriptToken, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    await connection.DrainAsync(sessionId, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        OpenCifsClientResult<OpenCifsClientTreeHandle> result = await client.TryTreeConnectAsync("missing", clientToken).ConfigureAwait(false);
                        TestAssertions.False(result.IsSuccess, "The TREE_CONNECT failed.");
                        TestAssertions.Equal<NtStatus?>(NtStatus.BadNetworkName, result.Status, "[MS-SMB2] 3.2.5.1: the client returns the error status of an ERROR response to the application.");
                        await client.EchoAsync(clientToken).ConfigureAwait(false);
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
        }

        private static async Task ClientAsync(ComplianceClientFakeServer server, Func<CancellationToken, Task> body, CancellationToken token)
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(ClientTimeout);
            Task run = body(timeout.Token);
            Task finished = await Task.WhenAny(run, Task.Delay(ClientTimeout + TimeSpan.FromSeconds(5), token)).ConfigureAwait(false);

            if (finished != run)
            {
                throw new TimeoutException("The client did not finish within " + ClientTimeout.TotalSeconds + " seconds and ignored cancellation." + Environment.NewLine + server.Describe());
            }

            try
            {
                await run.ConfigureAwait(false);
            }
            catch (Exception exception) when (!token.IsCancellationRequested)
            {
                throw new ComplianceWireException(exception.GetType().Name + ": " + exception.Message + Environment.NewLine + server.Describe(), exception);
            }
        }

        private static async Task ExpectConnectFailureAsync(SmbDialect dialect, int port, string what, CancellationToken token)
        {
            OpenCifsClientConnection client = new OpenCifsClientConnection(ComplianceClientSupport.PinnedOptions(dialect, port, requireSigning: true, preferEncryption: true));

            try
            {
                OpenCifsClientResult result = await client.TryConnectAsync(token).ConfigureAwait(false);
                TestAssertions.False(result.IsSuccess, "[MS-SMB2] 3.2.5.2: the client must fail NEGOTIATE on " + what + ".");
                TestAssertions.False(client.IsConnected, "[MS-SMB2] 3.2.5.2: after the failure the client is not connected.");
            }
            finally
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}
