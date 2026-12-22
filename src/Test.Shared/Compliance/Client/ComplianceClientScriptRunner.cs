namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Runs a client body against a <see cref="ComplianceClientFakeServer" /> script with bounded time on both sides,
    /// so a client that hangs fails the case with the script's state instead of stalling the run.
    /// </summary>
    internal static class ComplianceClientScriptRunner
    {
        internal static readonly TimeSpan ScriptTimeout = TimeSpan.FromSeconds(30);
        internal static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(20);
        internal static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);

        internal static async Task RunAsync(
            Func<ComplianceClientFakeConnection, CancellationToken, Task> script,
            Func<int, CancellationToken, Task> client,
            CancellationToken token)
        {
            await using ComplianceClientFakeServer server = ComplianceClientFakeServer.Start(script, token);
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(ClientTimeout);
            Task run = client(server.Port, timeout.Token);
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

            try
            {
                await server.CompleteAsync(ScriptTimeout).ConfigureAwait(false);
            }
            catch (Exception exception) when (!(exception is ComplianceWireException) && !token.IsCancellationRequested)
            {
                throw new ComplianceWireException("The scripted server failed: " + exception.GetType().Name + ": " + exception.Message + Environment.NewLine + server.Describe(), exception);
            }
        }

        internal static OpenCifsClientOptions Options(SmbDialect dialect, int port)
        {
            return ComplianceClientSupport.PinnedOptions(dialect, port, requireSigning: true, preferEncryption: false);
        }
    }
}
