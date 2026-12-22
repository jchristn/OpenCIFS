namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Blocking adapters over the asynchronous <see cref="OpenCifsServerHost" /> request handlers, so the in-process
    /// server cases keep their sequential shape. Both shipped file systems complete synchronously or on the thread pool
    /// and the test runners install no synchronization context, so blocking here cannot deadlock.
    /// </summary>
    internal static class ServerHostSynchronousExtensions
    {
        internal static OpenCifsServerOperationResult<Smb2CreateResponse> HandleCreate(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2CreateRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleCreateAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2ReadResponse> HandleRead(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2ReadRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleReadAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2WriteResponse> HandleWrite(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2WriteRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleWriteAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2FlushResponse> HandleFlush(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2FlushRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleFlushAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2LockResponse> HandleLock(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2LockRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleLockAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        /// <summary>
        /// Wait until the host queues an unsolicited response, such as a break notification that a CREATE started on
        /// another thread sends before it completes, and dequeue it.
        /// </summary>
        internal static OpenCifsServerAsyncResponse WaitForQueuedAsyncResponse(this OpenCifsServerHost host)
        {
            ArgumentNullException.ThrowIfNull(host);
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();

            while (watch.Elapsed < TimeSpan.FromSeconds(30))
            {
                if (host.TryDequeueAsyncResponse(out OpenCifsServerAsyncResponse? response) && response != null)
                {
                    return response;
                }

                System.Threading.Thread.Sleep(5);
            }

            throw new InvalidOperationException("The host queued no unsolicited response within 30 seconds.");
        }

        internal static OpenCifsServerOperationResult<Smb2IoctlResponse> HandleIoctl(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2IoctlRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleIoctlAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2CloseResponse> HandleClose(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2CloseRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleCloseAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2QueryInfoResponse> HandleQueryInfo(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2QueryInfoRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleQueryInfoAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2SetInfoResponse> HandleSetInfo(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2SetInfoRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleSetInfoAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> HandleQueryDirectory(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2QueryDirectoryRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleQueryDirectoryAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2TreeDisconnectResponse> HandleTreeDisconnect(this OpenCifsServerHost host, ulong sessionId, uint treeId, Smb2TreeDisconnectRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleTreeDisconnectAsync(sessionId, treeId, request).GetAwaiter().GetResult();
        }

        internal static OpenCifsServerOperationResult<Smb2LogoffResponse> HandleLogoff(this OpenCifsServerHost host, ulong sessionId, Smb2LogoffRequest request)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleLogoffAsync(sessionId, request).GetAwaiter().GetResult();
        }

        internal static Smb2CompoundPacket HandleCompoundRequestPacket(this OpenCifsServerHost host, Smb2CompoundPacket requestPacket)
        {
            ArgumentNullException.ThrowIfNull(host);
            return host.HandleCompoundRequestPacketAsync(requestPacket).GetAwaiter().GetResult();
        }

        internal static void HandleTransportDisconnect(this OpenCifsServerHost host)
        {
            ArgumentNullException.ThrowIfNull(host);
            host.HandleTransportDisconnectAsync(System.Threading.CancellationToken.None).GetAwaiter().GetResult();
        }
    }
}
