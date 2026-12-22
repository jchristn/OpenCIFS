namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Shared SMB 2.1 lease state tracked across connection-scoped hosts.
    /// </summary>
    internal sealed class OpenCifsServerLeaseRecord
    {
        public Guid ClientGuid { get; set; }

        public byte[] LeaseKey
        {
            get
            {
                return _LeaseKey;
            }
            set
            {
                _LeaseKey = value ?? throw new ArgumentNullException(nameof(LeaseKey), "LeaseKey cannot be null.");
            }
        }

        public string FullPath { get; set; } = string.Empty;

        public Smb2LeaseState LeaseState { get; set; } = Smb2LeaseState.None;

        public Smb2LeaseState PendingBreakLeaseState { get; set; } = Smb2LeaseState.None;

        public bool IsBreaking { get; set; }

        public int OpenCount { get; set; }

        /// <summary>
        /// Whether a CREATE response has told the client the lease state. Before that a break lowers the state
        /// directly, because the client has nothing to acknowledge.
        /// </summary>
        public bool IsGranted { get; set; }

        /// <summary>
        /// Completed when the break in progress is acknowledged or times out. Guarded by locking the record.
        /// </summary>
        public System.Threading.Tasks.TaskCompletionSource<bool>? BreakCompletion { get; set; }

        /// <summary>
        /// Lease key as a GUID, the form the shared-state store uses.
        /// </summary>
        public Guid LeaseKeyGuid
        {
            get
            {
                return new Guid(_LeaseKey);
            }
        }

        private byte[] _LeaseKey = new byte[16];
    }
}
