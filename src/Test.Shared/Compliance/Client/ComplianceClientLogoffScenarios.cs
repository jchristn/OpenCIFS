namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Diagnostics;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Ending a session ([MS-SMB2] 3.2.4.22, 3.2.4.23) in bounded time: the TREE_DISCONNECT and LOGOFF exchange of
    /// DisposeAsync and DisconnectAsync is limited by <see cref="OpenCifsClientOptions.DisconnectTimeoutMs" /> and by the
    /// caller's cancellation token, as the Request Expiration Timer (3.2.6.1) lets a client fail a request the server
    /// does not answer.
    /// </summary>
    internal static class ComplianceClientLogoffScenarios
    {
        private static readonly TimeSpan Slack = TimeSpan.FromSeconds(4);

        /// <summary>
        /// The server never answers the LOGOFF (or, with a tree, the TREE_DISCONNECT): DisposeAsync gives up after
        /// DisconnectTimeoutMs, closes the connection and returns.
        /// </summary>
        internal static async Task UnansweredAsync(SmbDialect dialect, bool tree, CancellationToken token)
        {
            const int disconnectTimeoutMs = 1000;
            bool closed = false;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree, scriptToken).ConfigureAwait(false);
                    await connection.ExpectAsync(tree ? Smb2Command.TreeDisconnect : Smb2Command.Logoff, scriptToken).ConfigureAwait(false);
                    closed = await connection.WaitForCloseAsync(scriptToken, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    OpenCifsClientOptions options = ComplianceClientScriptRunner.Options(dialect, port);
                    options.DisconnectTimeoutMs = disconnectTimeoutMs;
                    OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(options, clientToken).ConfigureAwait(false);

                    if (tree)
                    {
                        await client.TreeConnectAsync("share", clientToken).ConfigureAwait(false);
                    }

                    Stopwatch stopwatch = Stopwatch.StartNew();
                    await client.DisposeAsync().ConfigureAwait(false);
                    stopwatch.Stop();
                    TestAssertions.True(
                        stopwatch.Elapsed < TimeSpan.FromMilliseconds(disconnectTimeoutMs) + Slack,
                        "DisposeAsync MUST complete in bounded time when the server does not answer the " + (tree ? "TREE_DISCONNECT" : "LOGOFF") + "; it took " + stopwatch.ElapsedMilliseconds + " ms with DisconnectTimeoutMs " + disconnectTimeoutMs + ".");
                    TestAssertions.False(client.IsConnected, "The client is disconnected after DisposeAsync.");
                },
                token).ConfigureAwait(false);
            TestAssertions.True(closed, "The client closes the connection after giving up on the " + (tree ? "TREE_DISCONNECT" : "LOGOFF") + ".");
        }

        /// <summary>
        /// The server has already closed the connection: DisposeAsync notices the lost transport and returns at once,
        /// without waiting for DisconnectTimeoutMs.
        /// </summary>
        internal static async Task PeerClosedAsync(SmbDialect dialect, CancellationToken token)
        {
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: false, scriptToken).ConfigureAwait(false);
                    connection.Close();
                },
                async (port, clientToken) =>
                {
                    OpenCifsClientOptions options = ComplianceClientScriptRunner.Options(dialect, port);
                    options.DisconnectTimeoutMs = 60000;
                    OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(options, clientToken).ConfigureAwait(false);
                    await Task.Delay(300, clientToken).ConfigureAwait(false);
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    await client.DisposeAsync().ConfigureAwait(false);
                    stopwatch.Stop();
                    TestAssertions.True(stopwatch.Elapsed < Slack, "DisposeAsync returns promptly when the server already closed the connection; it took " + stopwatch.ElapsedMilliseconds + " ms.");
                    TestAssertions.False(client.IsConnected, "The client is disconnected after DisposeAsync.");
                },
                token).ConfigureAwait(false);
        }

        /// <summary>
        /// DisconnectAsync honors its cancellation token while waiting for the LOGOFF response: it stops waiting,
        /// closes the connection and reports the cancellation.
        /// </summary>
        internal static async Task DisconnectCancelledAsync(SmbDialect dialect, CancellationToken token)
        {
            bool closed = false;
            await ComplianceClientScriptRunner.RunAsync(
                async (connection, scriptToken) =>
                {
                    await ComplianceClientScriptSteps.SetupAsync(connection, dialect, tree: false, scriptToken).ConfigureAwait(false);
                    await connection.ExpectAsync(Smb2Command.Logoff, scriptToken).ConfigureAwait(false);
                    closed = await connection.WaitForCloseAsync(scriptToken, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                },
                async (port, clientToken) =>
                {
                    OpenCifsClientOptions options = ComplianceClientScriptRunner.Options(dialect, port);
                    options.DisconnectTimeoutMs = 60000;
                    await using OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(options, clientToken).ConfigureAwait(false);
                    using CancellationTokenSource cancel = CancellationTokenSource.CreateLinkedTokenSource(clientToken);
                    cancel.CancelAfter(500);
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    bool cancelled = false;

                    try
                    {
                        await client.DisconnectAsync(cancel.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        cancelled = true;
                    }

                    stopwatch.Stop();
                    TestAssertions.True(cancelled, "DisconnectAsync reports the cancellation of the unanswered LOGOFF.");
                    TestAssertions.True(stopwatch.Elapsed < Slack, "DisconnectAsync stops waiting when cancelled; it took " + stopwatch.ElapsedMilliseconds + " ms.");
                    TestAssertions.False(client.IsConnected, "The connection is closed after the cancelled disconnect.");
                },
                token).ConfigureAwait(false);
            TestAssertions.True(closed, "The client closes the connection after the cancelled LOGOFF.");
        }
    }
}
