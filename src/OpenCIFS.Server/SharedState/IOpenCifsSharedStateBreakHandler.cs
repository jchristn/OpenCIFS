namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Receives the break requests an <see cref="IOpenCifsSharedStateStore" /> routes to one server instance. The
    /// OpenCIFS server registers its own handler; host code does not implement this interface, but a distributed store
    /// calls it on the instance that owns the open (for example from an RPC endpoint).
    /// </summary>
    /// <remarks>
    /// Thread safety: implementations accept concurrent calls.
    /// </remarks>
    public interface IOpenCifsSharedStateBreakHandler
    {
        /// <summary>
        /// Break the caching of a local open: send the oplock or lease break notification, wait for the
        /// acknowledgment up to the server's break timeout, and record the lowered caching in the store.
        /// </summary>
        /// <param name="request">Break request.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        Task<OpenCifsSharedBreakResult> HandleBreakAsync(OpenCifsSharedBreakRequest request, CancellationToken cancellationToken);
    }
}
