namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A request, routed by an <see cref="IOpenCifsSharedStateStore" /> to the instance that owns an open, to remove
    /// caching rights from that open's oplock or lease ([MS-FSA] 2.1.4.12, [MS-SMB2] 3.3.4.6 and 3.3.4.7).
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see cref="BreakCaching" /> names the rights to remove, as lease-state bits: write caching only (another open
    /// reads or opens the file: an exclusive or batch oplock breaks to level II, a lease loses W), read and write caching
    /// (another open writes, locks, truncates, or overwrites: oplocks break to none, a lease loses R and W), handle
    /// caching (a sharing violation, rename, or delete needs the handle closed: a lease loses H, a batch oplock breaks
    /// to none), or all three.
    /// </para>
    /// <para>Instances are immutable and safe to share between threads.</para>
    /// </remarks>
    public sealed class OpenCifsSharedBreakRequest
    {
        /// <summary>
        /// Initialize a break request.
        /// </summary>
        /// <param name="file">File the open belongs to.</param>
        /// <param name="targetOpenId">Open whose caching is to be broken.</param>
        /// <param name="targetInstanceId">Instance that owns the open.</param>
        /// <param name="breakCaching">Caching rights to remove (read, write, and handle caching bits). Not none.</param>
        /// <param name="requesterInstanceId">Instance asking for the break, or <c>null</c> for a request from outside the SMB server (another protocol).</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="file" />, <paramref name="targetOpenId" />, or <paramref name="targetInstanceId" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="breakCaching" /> names no caching right.</exception>
        public OpenCifsSharedBreakRequest(OpenCifsSharedFileKey file, string targetOpenId, string targetInstanceId, Smb2LeaseState breakCaching, string? requesterInstanceId)
        {
            ArgumentNullException.ThrowIfNull(file);
            OpenCifsSharedOpen.ValidateIdentifier(targetOpenId, nameof(targetOpenId));
            OpenCifsSharedOpen.ValidateIdentifier(targetInstanceId, nameof(targetInstanceId));
            Smb2LeaseState normalized = breakCaching & (Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching);

            if (normalized == Smb2LeaseState.None)
            {
                throw new ArgumentOutOfRangeException(nameof(breakCaching), "BreakCaching must name at least one caching right.");
            }

            File = file;
            TargetOpenId = targetOpenId;
            TargetInstanceId = targetInstanceId;
            BreakCaching = normalized;
            RequesterInstanceId = requesterInstanceId;
        }

        /// <summary>
        /// File the open belongs to.
        /// </summary>
        public OpenCifsSharedFileKey File { get; }

        /// <summary>
        /// Open whose caching is to be broken.
        /// </summary>
        public string TargetOpenId { get; }

        /// <summary>
        /// Instance that owns the open.
        /// </summary>
        public string TargetInstanceId { get; }

        /// <summary>
        /// Caching rights to remove.
        /// </summary>
        public Smb2LeaseState BreakCaching { get; }

        /// <summary>
        /// Instance asking for the break, or <c>null</c> when the request comes from outside the SMB server.
        /// </summary>
        public string? RequesterInstanceId { get; }
    }
}
