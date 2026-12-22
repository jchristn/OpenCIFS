namespace OpenCIFS.Client
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Client-visible result for an unsolicited SMB2 lease-break notification.
    /// </summary>
    public sealed class OpenCifsClientLeaseBreakNotification
    {
        /// <summary>
        /// Share name that owns the affected open.
        /// </summary>
        public string ShareName { get; set; } = string.Empty;

        /// <summary>
        /// Affected relative path.
        /// </summary>
        public string Path { get; set; } = string.Empty;

        /// <summary>
        /// Persistent file identifier for the affected open.
        /// </summary>
        public ulong PersistentFileId { get; set; }

        /// <summary>
        /// Volatile file identifier for the affected open.
        /// </summary>
        public ulong VolatileFileId { get; set; }

        /// <summary>
        /// Lease state held before the notification was applied.
        /// </summary>
        public Smb2LeaseState PreviousLeaseState { get; set; } = Smb2LeaseState.None;

        /// <summary>
        /// New lease state requested by the server.
        /// </summary>
        public Smb2LeaseState NewLeaseState { get; set; } = Smb2LeaseState.None;

        /// <summary>
        /// Whether the client sent a lease-break acknowledgment for this notification.
        /// </summary>
        public bool WasAcknowledged { get; set; }

        /// <summary>
        /// File.LeaseEpoch before the notification. Always 0 below SMB 3.0.
        /// </summary>
        public ushort PreviousEpoch { get; set; }

        /// <summary>
        /// File.LeaseEpoch after the notification ([MS-SMB2] 3.2.5.19.2). Always 0 below SMB 3.0.
        /// </summary>
        public ushort NewEpoch { get; set; }

        /// <summary>
        /// Whether the notification was stale (its NewEpoch did not advance File.LeaseEpoch on SMB 3.x) and was ignored:
        /// the lease state is unchanged and no acknowledgment was sent ([MS-SMB2] 3.2.5.19.2).
        /// </summary>
        public bool IsStale { get; set; }

        /// <summary>
        /// Whether the application must purge cached data for the file ([MS-SMB2] 3.2.5.19.2).
        /// </summary>
        public bool RequiresCachePurge { get; set; }
    }
}
