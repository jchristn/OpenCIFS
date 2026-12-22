namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// Credential resolver that forwards to a delegate and records every request it receives.
    /// </summary>
    internal sealed class SecurityDelegateCredentialResolver : IOpenCifsCredentialResolver
    {
        private readonly Func<OpenCifsServerCredentialRequest, CancellationToken, Task<OpenCifsServerCredential?>> _Resolve;

        /// <summary>
        /// Instantiate the resolver.
        /// </summary>
        /// <param name="resolve">Delegate that answers each request.</param>
        internal SecurityDelegateCredentialResolver(Func<OpenCifsServerCredentialRequest, CancellationToken, Task<OpenCifsServerCredential?>> resolve)
        {
            _Resolve = resolve ?? throw new ArgumentNullException(nameof(resolve));
        }

        /// <summary>
        /// Requests received, in order.
        /// </summary>
        internal ConcurrentQueue<OpenCifsServerCredentialRequest> Requests { get; } = new ConcurrentQueue<OpenCifsServerCredentialRequest>();

        /// <summary>
        /// Resolve a credential through the delegate.
        /// </summary>
        /// <param name="request">Credential request.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The credential or <c>null</c>.</returns>
        public async ValueTask<OpenCifsServerCredential?> ResolveAsync(OpenCifsServerCredentialRequest request, CancellationToken cancellationToken = default)
        {
            Requests.Enqueue(request);
            return await _Resolve(request, cancellationToken).ConfigureAwait(false);
        }
    }
}
