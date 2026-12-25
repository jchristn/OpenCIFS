namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Remembers Kerberos authenticators the server has accepted, so a replayed AP-REQ is refused with
    /// KRB_AP_ERR_REPEAT (RFC 4120 section 3.2.3).
    /// </summary>
    /// <remarks>
    /// The default, <see cref="OpenCifsKerberosInMemoryReplayCache" />, covers one server process. Servers behind a load
    /// balancer that accept the same service principal should share one cache (for example in the database that holds
    /// the shared-state store), or a replay sent to another node is accepted there. Implementations must be thread safe.
    /// </remarks>
    public interface IOpenCifsKerberosReplayCache
    {
        /// <summary>
        /// Record an authenticator unless it is already recorded.
        /// </summary>
        /// <param name="key">Opaque identifier of the authenticator (a hex SHA-256 over the client and service principals,
        /// the client time, and the authenticator ciphertext). Never <c>null</c>.</param>
        /// <param name="expiresAt">Time after which the entry may be forgotten: the client time plus the allowed clock
        /// skew, past which the authenticator is refused as skewed anyway.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns><c>true</c> when the entry was added; <c>false</c> when it was already present (a replay).</returns>
        ValueTask<bool> TryAddAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);
    }
}
