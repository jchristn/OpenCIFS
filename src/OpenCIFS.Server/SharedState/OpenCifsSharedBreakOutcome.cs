namespace OpenCIFS.Server
{
    /// <summary>
    /// How a break request delivered through an <see cref="IOpenCifsSharedStateStore" /> ended.
    /// </summary>
    public enum OpenCifsSharedBreakOutcome
    {
        /// <summary>
        /// The open already held no caching the break removes; nothing was sent.
        /// </summary>
        NotNeeded = 0,

        /// <summary>
        /// A break notification that needs no acknowledgment was sent and the caching was lowered
        /// ([MS-SMB2] 3.3.4.6 level II to none, 3.3.4.7 read caching to none).
        /// </summary>
        Notified = 1,

        /// <summary>
        /// The client acknowledged the break ([MS-SMB2] 3.3.5.22) and the caching was lowered.
        /// </summary>
        Acknowledged = 2,

        /// <summary>
        /// The client did not acknowledge within the break timeout; the server lowered the caching to none
        /// ([MS-SMB2] 3.3.2.1, 3.3.6.5).
        /// </summary>
        TimedOut = 3,

        /// <summary>
        /// The open was closed before or during the break.
        /// </summary>
        OpenClosed = 4,

        /// <summary>
        /// The owning instance is not registered or its lease expired; its state no longer counts.
        /// </summary>
        InstanceUnavailable = 5
    }
}
