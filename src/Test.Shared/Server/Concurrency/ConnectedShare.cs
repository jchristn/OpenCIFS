namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Threading.Tasks;
    using OpenCIFS.Client;

    /// <summary>
    /// A connected client and the share it opened; disposing closes both.
    /// </summary>
    internal sealed class ConnectedShare : IAsyncDisposable
    {
        internal ConnectedShare(OpenCifsClient client, OpenCifsShareSession share)
        {
            Client = client ?? throw new ArgumentNullException(nameof(client));
            Share = share ?? throw new ArgumentNullException(nameof(share));
        }

        internal OpenCifsClient Client { get; }

        internal OpenCifsShareSession Share { get; }

        /// <inheritdoc />
        public async ValueTask DisposeAsync()
        {
            await Share.DisposeAsync().ConfigureAwait(false);
            await Client.DisposeAsync().ConfigureAwait(false);
        }
    }
}
