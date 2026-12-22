namespace OpenCIFS.Client
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Applied state for an unsolicited SMB2 lease-break notification.
    /// </summary>
    public sealed class OpenCifsClientLeaseBreakNotificationResult
    {
        /// <summary>
        /// Initialize an applied lease-break result.
        /// </summary>
        /// <param name="openState">Tracked open state after the notification is applied.</param>
        /// <param name="previousLeaseState">Lease state before the notification.</param>
        /// <param name="newLeaseState">Lease state after the notification.</param>
        /// <param name="requiresAcknowledgment">Whether the client must acknowledge the break.</param>
        public OpenCifsClientLeaseBreakNotificationResult(
            OpenState openState,
            Smb2LeaseState previousLeaseState,
            Smb2LeaseState newLeaseState,
            bool requiresAcknowledgment)
        {
            OpenState = openState ?? throw new ArgumentNullException(nameof(openState));
            PreviousLeaseState = previousLeaseState;
            NewLeaseState = newLeaseState;
            RequiresAcknowledgment = requiresAcknowledgment;
        }

        /// <summary>
        /// Initialize an applied lease-break result with the SMB 3.x epoch outcome ([MS-SMB2] 3.2.5.19.2).
        /// </summary>
        /// <param name="openState">Tracked open state after the notification is applied.</param>
        /// <param name="previousLeaseState">Lease state before the notification.</param>
        /// <param name="newLeaseState">Lease state after the notification (unchanged when the break is stale).</param>
        /// <param name="requiresAcknowledgment">Whether the client must acknowledge the break (never for a stale break).</param>
        /// <param name="previousEpoch">File.LeaseEpoch before the notification.</param>
        /// <param name="newEpoch">File.LeaseEpoch after the notification.</param>
        /// <param name="isStale">Whether the notification was ignored because its NewEpoch did not advance File.LeaseEpoch.</param>
        /// <param name="requiresCachePurge">Whether the application must purge cached data for the file.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="openState"/> is null.</exception>
        public OpenCifsClientLeaseBreakNotificationResult(
            OpenState openState,
            Smb2LeaseState previousLeaseState,
            Smb2LeaseState newLeaseState,
            bool requiresAcknowledgment,
            ushort previousEpoch,
            ushort newEpoch,
            bool isStale,
            bool requiresCachePurge)
            : this(openState, previousLeaseState, newLeaseState, requiresAcknowledgment)
        {
            PreviousEpoch = previousEpoch;
            NewEpoch = newEpoch;
            IsStale = isStale;
            RequiresCachePurge = requiresCachePurge;
        }

        /// <summary>
        /// Tracked open state after the notification is applied.
        /// </summary>
        public OpenState OpenState { get; }

        /// <summary>
        /// Lease state before the notification.
        /// </summary>
        public Smb2LeaseState PreviousLeaseState { get; }

        /// <summary>
        /// Lease state after the notification.
        /// </summary>
        public Smb2LeaseState NewLeaseState { get; }

        /// <summary>
        /// Whether the client must acknowledge the break.
        /// </summary>
        public bool RequiresAcknowledgment { get; }

        /// <summary>
        /// File.LeaseEpoch before the notification. Always 0 below SMB 3.0.
        /// </summary>
        public ushort PreviousEpoch { get; }

        /// <summary>
        /// File.LeaseEpoch after the notification: the notification's NewEpoch when it was applied, otherwise
        /// <see cref="PreviousEpoch"/>. Always 0 below SMB 3.0.
        /// </summary>
        public ushort NewEpoch { get; }

        /// <summary>
        /// Whether the notification was stale and ignored: on SMB 3.x its NewEpoch was equal to or behind File.LeaseEpoch
        /// ([MS-SMB2] 3.2.5.19.2), so the lease state is unchanged and no acknowledgment is sent.
        /// </summary>
        public bool IsStale { get; }

        /// <summary>
        /// Whether the application must purge cached data for the file ([MS-SMB2] 3.2.5.19.2): READ caching was lost, or
        /// on SMB 3.x the state is unchanged but NewEpoch skipped at least one epoch.
        /// </summary>
        public bool RequiresCachePurge { get; }

        /// <summary>
        /// Deconstruct the applied lease-break notification result.
        /// </summary>
        /// <param name="openState">Tracked open state after the notification is applied.</param>
        /// <param name="previousLeaseState">Lease state before the notification.</param>
        /// <param name="newLeaseState">Lease state after the notification.</param>
        /// <param name="requiresAcknowledgment">Whether the client must acknowledge the break.</param>
        public void Deconstruct(
            out OpenState openState,
            out Smb2LeaseState previousLeaseState,
            out Smb2LeaseState newLeaseState,
            out bool requiresAcknowledgment)
        {
            openState = OpenState;
            previousLeaseState = PreviousLeaseState;
            newLeaseState = NewLeaseState;
            requiresAcknowledgment = RequiresAcknowledgment;
        }
    }
}
