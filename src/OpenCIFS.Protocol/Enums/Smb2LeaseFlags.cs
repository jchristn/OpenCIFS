namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// SMB2 lease flags of the lease create contexts ([MS-SMB2] 2.2.13.2.10, 2.2.14.2.10, 2.2.14.2.11).
    /// </summary>
    [Flags]
    public enum Smb2LeaseFlags : uint
    {
        /// <summary>
        /// No lease flags.
        /// </summary>
        None = 0x00000000,

        /// <summary>
        /// A break for the lease is in progress.
        /// </summary>
        BreakInProgress = 0x00000002,

        /// <summary>
        /// SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET: the ParentLeaseKey field of a lease V2 context is set.
        /// </summary>
        ParentLeaseKeySet = 0x00000004
    }
}
