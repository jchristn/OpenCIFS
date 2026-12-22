namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Where the server keeps the state that must conflict across opens: share modes and delete-pending state
    /// ([MS-FSA] 2.1.5.1.2.2, 2.1.5.4), byte-range locks ([MS-FSA] 2.1.5.8, 2.1.4.10), and oplocks and leases
    /// ([MS-SMB2] 3.3.1.4, [MS-FSA] 2.1.4.12). One store shared by several server instances (cluster nodes) makes their
    /// opens, locks, and leases conflict with each other. <see cref="OpenCifsInMemorySharedStateStore" /> is the default;
    /// a host that runs several nodes implements this interface over its database or coordination service.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Data model.</b> The store keeps one <see cref="OpenCifsSharedFileState" /> per file, keyed by
    /// <see cref="OpenCifsSharedFileKey" /> (volume identifier and stable file identifier, never a path). It does not
    /// interpret the state: the server applies every [MS-FSA] rule and writes the result back with
    /// <see cref="TryReplaceFileStateAsync" />, a compare-and-swap on <see cref="OpenCifsSharedFileState.Version" />.
    /// A store therefore needs a versioned record per file, a table of instances, and a way to reach an instance.
    /// </para>
    /// <para>
    /// <b>Instances.</b> Every server instance registers with <see cref="RegisterInstanceAsync" /> and an instance lease
    /// it renews with <see cref="RenewInstanceAsync" /> (the server renews every third of the lease while it runs, and
    /// on use). When a lease lapses, the instance has failed: <see cref="GetFileStateAsync" /> must stop returning the
    /// opens and locks it owned, and <see cref="SendBreakAsync" /> to it must return
    /// <see cref="OpenCifsSharedBreakOutcome.InstanceUnavailable" />. A store may purge the records lazily or in
    /// <see cref="ExpireInstancesAsync" />. A renewal after expiry returns <c>false</c>: the instance was fenced and must
    /// drop its connections.
    /// </para>
    /// <para>
    /// <b>Breaks.</b> <see cref="SendBreakAsync" /> delivers a break request to the
    /// <see cref="IOpenCifsSharedStateBreakHandler" /> the target instance registered and returns its result. The call
    /// lasts as long as the client takes to acknowledge, up to the server's break timeout.
    /// </para>
    /// <para>
    /// <b>Thread safety.</b> Every member may be called concurrently from many threads and instances; implementations
    /// must be thread-safe. Every method observes its <see cref="CancellationToken" /> and throws
    /// <see cref="OperationCanceledException" /> when it is canceled.
    /// </para>
    /// </remarks>
    public interface IOpenCifsSharedStateStore
    {
        /// <summary>
        /// Register a server instance, or re-register one that was fenced, and start its instance lease.
        /// </summary>
        /// <param name="instanceId">Instance identifier, 1 to 256 characters, unique among live instances.</param>
        /// <param name="leaseDuration">How long the registration lasts without renewal. Positive.</param>
        /// <param name="breakHandler">Handler that receives break requests for the instance's opens.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="leaseDuration" /> is not positive.</exception>
        Task RegisterInstanceAsync(string instanceId, TimeSpan leaseDuration, IOpenCifsSharedStateBreakHandler breakHandler, CancellationToken cancellationToken);

        /// <summary>
        /// Renew an instance lease.
        /// </summary>
        /// <param name="instanceId">Instance identifier.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns><c>true</c> when the instance is live and its lease was extended; <c>false</c> when it is unknown or its lease already expired (its state is gone).</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="instanceId" /> is null.</exception>
        Task<bool> RenewInstanceAsync(string instanceId, CancellationToken cancellationToken);

        /// <summary>
        /// Unregister an instance that is shutting down and release every open and lock it owned.
        /// </summary>
        /// <param name="instanceId">Instance identifier.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="instanceId" /> is null.</exception>
        Task UnregisterInstanceAsync(string instanceId, CancellationToken cancellationToken);

        /// <summary>
        /// Release the state of every instance whose lease has expired.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Identifiers of the instances expired by this call.</returns>
        Task<IReadOnlyList<string>> ExpireInstancesAsync(CancellationToken cancellationToken);

        /// <summary>
        /// Read the state of a file. Opens and locks of instances whose lease has expired are not returned.
        /// </summary>
        /// <param name="file">File key.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The state; an empty state (<see cref="OpenCifsSharedFileState.CreateEmpty" />) for a file with none.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="file" /> is null.</exception>
        Task<OpenCifsSharedFileState> GetFileStateAsync(OpenCifsSharedFileKey file, CancellationToken cancellationToken);

        /// <summary>
        /// Replace the state of a file if it is still at the version the caller read.
        /// </summary>
        /// <param name="expected">The state the caller read; its <see cref="OpenCifsSharedFileState.Version" /> is compared.</param>
        /// <param name="replacement">The new state for the same file. Its version is ignored: the store assigns a greater one.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns><c>true</c> when the state was replaced; <c>false</c> when another update came first (read again and retry).</returns>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null.</exception>
        /// <exception cref="ArgumentException">Thrown when the two states are for different files.</exception>
        Task<bool> TryReplaceFileStateAsync(OpenCifsSharedFileState expected, OpenCifsSharedFileState replacement, CancellationToken cancellationToken);

        /// <summary>
        /// Wait until the state of a file changes from <paramref name="version" />, or until <paramref name="maximumWait" />
        /// passes. Used by blocking byte-range locks ([MS-FSA] 2.1.5.8). An implementation without change notification
        /// may simply wait for <paramref name="maximumWait" />.
        /// </summary>
        /// <param name="file">File key.</param>
        /// <param name="version">Version the caller last read.</param>
        /// <param name="maximumWait">Longest wait. Positive.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task that completes on a change or timeout.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="file" /> is null.</exception>
        Task WaitForFileStateChangeAsync(OpenCifsSharedFileKey file, long version, TimeSpan maximumWait, CancellationToken cancellationToken);

        /// <summary>
        /// Deliver a break request to the instance that owns the open and return its result.
        /// </summary>
        /// <param name="request">Break request; <see cref="OpenCifsSharedBreakRequest.TargetInstanceId" /> selects the instance.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>The handler's result, or <see cref="OpenCifsSharedBreakOutcome.InstanceUnavailable" /> when the instance is not live.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        Task<OpenCifsSharedBreakResult> SendBreakAsync(OpenCifsSharedBreakRequest request, CancellationToken cancellationToken);
    }
}
