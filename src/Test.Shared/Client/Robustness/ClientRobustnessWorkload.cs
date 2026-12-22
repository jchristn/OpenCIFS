namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A short, fixed client workload against a <see cref="HostileServer" />: connect and authenticate, open the share,
    /// write, read back, query metadata, enumerate, rename, delete, echo and disconnect, through the public client
    /// facade. Each step is bounded by <see cref="ClientRobustnessAssert" />; the result lists how every step ended.
    /// </summary>
    internal static class ClientRobustnessWorkload
    {
        internal static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(10);

        internal static byte[] Content(int length)
        {
            byte[] content = new byte[length];

            for (int index = 0; index < content.Length; index++)
            {
                content[index] = (byte)((index * 31) + 7);
            }

            return content;
        }

        internal static OpenCifsClient BuildClient(SmbDialect dialect, int port, bool preferEncryption)
        {
            return new OpenCifsClientBuilder()
                .WithServer("127.0.0.1", port)
                .WithDialectRange(dialect, dialect)
                .WithSigningRequired(true)
                .WithPreferredEncryption(preferEncryption)
                .WithConnectTimeoutMs(StepTimeoutMilliseconds)
                .WithDisconnectTimeoutMs(500)
                .Build();
        }

        /// <summary>
        /// Run the workload. Returns the outcome of each step (null for success). Throws when a step hangs or fails
        /// with an undocumented exception; otherwise every failure is acceptable.
        /// </summary>
        internal static async Task<List<Exception?>> RunAsync(SmbDialect dialect, int port, bool preferEncryption, CancellationToken token)
        {
            List<Exception?> outcomes = new List<Exception?>();
            OpenCifsClient client = BuildClient(dialect, port, preferEncryption);
            OpenCifsShareSession? share = null;
            byte[] content = Content(3000);

            try
            {
                outcomes.Add(await ClientRobustnessAssert.RunAsync("ConnectAsync", StepTimeout, cancellation => client.ConnectAsync(ComplianceClientSupport.Credential(), cancellation), token).ConfigureAwait(false));
                outcomes.Add(await ClientRobustnessAssert.RunAsync(
                    "OpenShareAsync",
                    StepTimeout,
                    async cancellation =>
                    {
                        share = await client.OpenShareAsync(HostileServer.ShareName, cancellation).ConfigureAwait(false);
                    },
                    token).ConfigureAwait(false));

                if (share != null)
                {
                    OpenCifsShareSession session = share;
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("WriteAllBytesAsync", StepTimeout, cancellation => session.Files.WriteAllBytesAsync("a.bin", content, cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("ReadAllBytesAsync", StepTimeout, cancellation => session.Files.ReadAllBytesAsync("a.bin", cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("ReadAsync", StepTimeout, cancellation => session.Files.ReadAsync("a.bin", 100, 200, cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("GetAttributesAsync", StepTimeout, cancellation => session.Metadata.GetAttributesAsync("a.bin", cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("EnumerateAsync", StepTimeout, cancellation => session.Directories.EnumerateAsync(string.Empty, null, cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("RenameAsync", StepTimeout, cancellation => session.Files.RenameAsync("a.bin", "b.bin", false, cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("SetLengthAsync", StepTimeout, cancellation => session.Files.SetLengthAsync("b.bin", 10, cancellation), token).ConfigureAwait(false));
                    outcomes.Add(await ClientRobustnessAssert.RunAsync("DeleteAsync", StepTimeout, cancellation => session.Files.DeleteAsync("b.bin", cancellation), token).ConfigureAwait(false));
                }

                outcomes.Add(await ClientRobustnessAssert.RunAsync("EchoAsync", StepTimeout, cancellation => client.EchoAsync(cancellation), token).ConfigureAwait(false));
            }
            finally
            {
                OpenCifsShareSession? session = share;
                outcomes.Add(await ClientRobustnessAssert.RunAsync(
                    "DisposeAsync",
                    StepTimeout,
                    async cancellation =>
                    {
                        if (session != null)
                        {
                            await session.DisposeAsync().ConfigureAwait(false);
                        }

                        await client.DisposeAsync().ConfigureAwait(false);
                    },
                    token).ConfigureAwait(false));
            }

            return outcomes;
        }

        private const int StepTimeoutMilliseconds = 10000;
    }
}
