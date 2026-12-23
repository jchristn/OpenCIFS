namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Server;

    /// <summary>
    /// A share authorizer that answers with a delegate (which may be swapped while the server runs) and records every
    /// request it receives.
    /// </summary>
    internal sealed class ShareAccessDelegateAuthorizer : IOpenCifsShareAuthorizer
    {
        private readonly ConcurrentQueue<OpenCifsShareAuthorizationRequest> _Requests = new ConcurrentQueue<OpenCifsShareAuthorizationRequest>();
        private Func<OpenCifsShareAuthorizationRequest, OpenCifsShareAuthorizationResult?> _Decide;

        internal ShareAccessDelegateAuthorizer(Func<OpenCifsShareAuthorizationRequest, OpenCifsShareAuthorizationResult?> decide)
        {
            _Decide = decide;
        }

        internal ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult result)
            : this(request => result)
        {
        }

        internal IReadOnlyList<OpenCifsShareAuthorizationRequest> Requests => _Requests.ToArray();

        internal void Answer(OpenCifsShareAuthorizationResult result)
        {
            Volatile.Write(ref _Decide, request => result);
        }

        public ValueTask<OpenCifsShareAuthorizationResult> AuthorizeAsync(OpenCifsShareAuthorizationRequest request, CancellationToken cancellationToken = default)
        {
            _Requests.Enqueue(request);
            OpenCifsShareAuthorizationResult? result = Volatile.Read(ref _Decide)(request);
            return new ValueTask<OpenCifsShareAuthorizationResult>(result!);
        }
    }
}
