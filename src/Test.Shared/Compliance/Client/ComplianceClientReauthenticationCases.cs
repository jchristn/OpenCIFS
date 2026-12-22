namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// Client session reauthentication: STATUS_NETWORK_SESSION_EXPIRED makes OpenCIFS.Client reauthenticate the session
    /// on its SessionId and retry the request ([MS-SMB2] 3.2.5.1.6, 3.2.4.2.3.1, 3.2.5.3.2), against a scripted server,
    /// and <see cref="OpenCifsClientConnection.ReauthenticateAsync" /> against the in-process server.
    /// </summary>
    internal static class ComplianceClientReauthenticationCases
    {
        private static readonly TimeSpan ScriptTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(20);
        private static readonly TimeSpan EndToEndTimeout = TimeSpan.FromSeconds(60);

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            cases.Add(ComplianceCase.Create(dialect, "ClientReauthenticatesExpiredSession", "client answers STATUS_NETWORK_SESSION_EXPIRED by reauthenticating the session on its SessionId and retrying the request ([MS-SMB2] 3.2.5.1.6, 3.2.4.2.3.1)", ComplianceCase.Ids("CLIENT.RESPONSE.SESSION_EXPIRED"), token => ExpiredSessionAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientExpiredSessionReauthenticationFails", "client fails the request and terminates the session when the reauthentication after STATUS_NETWORK_SESSION_EXPIRED fails ([MS-SMB2] 3.2.5.1.6)", ComplianceCase.Ids("CLIENT.RESPONSE.SESSION_EXPIRED"), token => ExpiredSessionReauthenticationFailsAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientReauthenticateOnDemandSigned", "ReauthenticateAsync against the in-process server keeps the signed session, its tree connect and its open ([MS-SMB2] 3.2.4.2.3.1, 3.3.5.5.2)", ComplianceCase.Ids("FEAT.SESSION.REAUTH"), token => OnDemandAsync(dialect, encrypted: false, token)));

            if (ComplianceDialects.IsSmb3(dialect))
            {
                cases.Add(ComplianceCase.Create(dialect, "ClientReauthenticateOnDemandEncrypted", "ReauthenticateAsync against the in-process server on an encrypted session encrypts the SESSION_SETUP legs and keeps the session ([MS-SMB2] 3.2.4.1.8, 3.3.5.5.2)", ComplianceCase.Ids("FEAT.SESSION.REAUTH"), token => OnDemandAsync(dialect, encrypted: true, token)));
            }

            return cases;
        }

        private static async Task ExpiredSessionAsync(SmbDialect dialect, CancellationToken token)
        {
            ulong establishedSessionId = 0;
            ulong expiredMessageId = 0;
            ComplianceClientWireMessage? firstLeg = null;
            ComplianceClientWireMessage? secondLeg = null;
            ComplianceClientWireMessage? retried = null;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken, finalCredits: 8).ConfigureAwait(false);
                    establishedSessionId = sessionId;
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    expiredMessageId = echo.Header.MessageId;
                    await connection.RespondAsync(echo, (uint)NtStatus.NetworkSessionExpired, ComplianceClientResponses.Error(), scriptToken, credits: 4, sign: true, sessionId: sessionId).ConfigureAwait(false);

                    firstLeg = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);
                    await connection.ChallengeAsync(firstLeg, sessionId, scriptToken, sign: true).ConfigureAwait(false);
                    secondLeg = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);
                    byte[] completed = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { NegotiationState = SpnegoNegState.AcceptCompleted });
                    await connection.RespondAsync(secondLeg, 0, ComplianceClientResponses.SessionSetup(0, completed), scriptToken, credits: 4, sign: true, sessionId: sessionId).ConfigureAwait(false);

                    retried = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(retried, 0, ComplianceClientResponses.Echo(), scriptToken, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    await connection.DrainAsync(sessionId, scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        ulong? before = client.Session.SessionId;
                        await client.EchoAsync(clientToken).ConfigureAwait(false);
                        TestAssertions.True(client.IsAuthenticated, "[MS-SMB2] 3.2.5.1.6: after a successful reauthentication the session stays authenticated.");
                        TestAssertions.Equal(before, client.Session.SessionId, "The reauthenticated session keeps its SessionId.");
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.True(firstLeg != null && secondLeg != null && retried != null, "The client reauthenticated and retried the request.");
            AssertReauthenticationLeg(firstLeg!, establishedSessionId, "first");
            AssertReauthenticationLeg(secondLeg!, establishedSessionId, "second");
            TestAssertions.True(firstLeg!.Body.Length > 24 && firstLeg.Body[24] == 0x60, "[MS-SMB2] 3.2.4.2.3.1: the first leg starts a new GSS exchange (an SPNEGO NegTokenInit).");
            TestAssertions.True(retried!.Header.MessageId != expiredMessageId, "[MS-SMB2] 3.2.4.1.3: the retried request has a new MessageId.");
            TestAssertions.Equal(establishedSessionId, retried.Header.SessionId, "The retried request uses the reauthenticated session.");
            TestAssertions.True(retried.Header.IsSigned && retried.SignatureValid == true, "The retried request is signed with the session's unchanged signing key.");
        }

        private static async Task ExpiredSessionReauthenticationFailsAsync(SmbDialect dialect, CancellationToken token)
        {
            bool closed = false;
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(
                async (connection, scriptToken) =>
                {
                    await connection.NegotiateAsync(dialect, scriptToken).ConfigureAwait(false);
                    ulong sessionId = await connection.SessionSetupAsync(scriptToken, finalCredits: 8).ConfigureAwait(false);
                    ComplianceClientWireMessage echo = await connection.ExpectAsync(Smb2Command.Echo, scriptToken).ConfigureAwait(false);
                    await connection.RespondAsync(echo, (uint)NtStatus.NetworkSessionExpired, ComplianceClientResponses.Error(), scriptToken, credits: 4, sign: true, sessionId: sessionId).ConfigureAwait(false);
                    ComplianceClientWireMessage first = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);
                    await connection.ChallengeAsync(first, sessionId, scriptToken, sign: true).ConfigureAwait(false);
                    ComplianceClientWireMessage second = await connection.ExpectAsync(Smb2Command.SessionSetup, scriptToken).ConfigureAwait(false);

                    // The session is gone on the server ([MS-SMB2] 3.3.5.5.3), so the failure is not signed.
                    await connection.RespondAsync(second, (uint)NtStatus.LogonFailure, ComplianceClientResponses.Error(), scriptToken, sessionId: sessionId).ConfigureAwait(false);
                    closed = await connection.WaitForCloseAsync(scriptToken, CloseTimeout).ConfigureAwait(false);
                },
                token);
            await ClientAsync(
                server,
                async clientToken =>
                {
                    await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: false), clientToken).ConfigureAwait(false))
                    {
                        OpenCifsClientResult result = await client.TryEchoAsync(clientToken).ConfigureAwait(false);
                        TestAssertions.False(result.IsSuccess, "[MS-SMB2] 3.2.5.1.6: the request fails when the reauthentication fails.");
                        TestAssertions.Equal<NtStatus?>(NtStatus.LogonFailure, result.Status, "The request fails with the reauthentication's status.");
                        TestAssertions.False(client.IsAuthenticated, "[MS-SMB2] 3.2.5.1.6: the client terminates the session.");
                    }
                },
                token).ConfigureAwait(false);

            await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            TestAssertions.True(closed, "The client closed the connection of the terminated session.");
        }

        private static async Task OnDemandAsync(SmbDialect dialect, bool encrypted, CancellationToken token)
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(EndToEndTimeout);
            await using ComplianceServer server = await ComplianceServer.StartAsync(
                options =>
                {
                    options.RequireSigning = true;
                    options.RequireEncryptionForSmb3 = encrypted;
                },
                timeout.Token).ConfigureAwait(false);

            try
            {
                await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(ComplianceClientSupport.PinnedOptions(dialect, server.Port, requireSigning: true, preferEncryption: encrypted), timeout.Token).ConfigureAwait(false);
                ulong? sessionId = client.Session.SessionId;
                OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(ComplianceServer.ShareName, timeout.Token).ConfigureAwait(false);
                OpenCifsClientOpenHandle open = await client.OpenAsync(tree, "reauth-client-" + Guid.NewGuid().ToString("N") + ".txt", desiredAccess: 0xC0010000U, shareAccess: 0x7U, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: timeout.Token).ConfigureAwait(false);
                byte[] data = new byte[] { 10, 20, 30, 40 };
                await client.WriteAsync(open, data, 0, timeout.Token).ConfigureAwait(false);

                await client.ReauthenticateAsync(cancellationToken: timeout.Token).ConfigureAwait(false);
                TestAssertions.True(client.IsAuthenticated, "The session is authenticated after ReauthenticateAsync.");
                TestAssertions.Equal(sessionId, client.Session.SessionId, "[MS-SMB2] 3.3.5.5.2: the reauthenticated session keeps its SessionId.");

                byte[] read = await client.ReadAsync(open, (uint)data.Length, 0, cancellationToken: timeout.Token).ConfigureAwait(false);
                TestAssertions.Equal(Convert.ToHexString(data), Convert.ToHexString(read), "The open from before the reauthentication reads back its data.");
                await client.ReauthenticateAsync(ComplianceClientSupport.Credential(), timeout.Token).ConfigureAwait(false);
                await client.CloseAsync(open, cancellationToken: timeout.Token).ConfigureAwait(false);

                OpenCifsClientResult failed = await client.TryReauthenticateAsync(
                    new OpenCifsClientCredential { UserName = ComplianceServer.UserName, UserDomain = ComplianceServer.UserDomain, Password = "NotThePassword789!" },
                    timeout.Token).ConfigureAwait(false);
                TestAssertions.False(failed.IsSuccess, "A reauthentication with a wrong password fails.");
                TestAssertions.Equal<NtStatus?>(NtStatus.LogonFailure, failed.Status, "[MS-SMB2] 3.3.5.5.3: the server returns the authentication error.");
                TestAssertions.False(client.IsAuthenticated, "[MS-SMB2] 3.3.5.5.3: the server removed the session, and the client dropped it.");
            }
            catch (Exception exception) when (!(exception is OperationCanceledException))
            {
                throw new ComplianceWireException(exception.GetType().Name + ": " + exception.Message + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics, exception);
            }
        }

        private static void AssertReauthenticationLeg(ComplianceClientWireMessage leg, ulong sessionId, string which)
        {
            TestAssertions.Equal(sessionId, leg.Header.SessionId, "[MS-SMB2] 3.2.4.2.3.1, 3.2.5.3.2: the " + which + " reauthentication leg carries the session's SessionId.");
            TestAssertions.True(leg.Header.IsSigned && leg.SignatureValid == true, "[MS-SMB2] 3.2.4.1.1: the " + which + " reauthentication leg is signed with the existing Session.SigningKey.");
            TestAssertions.True(leg.Body.Length >= 24, "The " + which + " leg has a SESSION_SETUP body.");
            TestAssertions.Equal((byte)0, leg.Body[2], "[MS-SMB2] 3.2.4.2.3.1: the " + which + " leg has Flags 0.");
            TestAssertions.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(leg.Body.AsSpan(16, 8)), "[MS-SMB2] 3.2.4.2.3.1: the " + which + " leg has PreviousSessionId 0.");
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
    }
}
