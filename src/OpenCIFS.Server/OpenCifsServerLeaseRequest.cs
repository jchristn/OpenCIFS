namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The lease a CREATE asks for, from an SMB2_CREATE_REQUEST_LEASE ([MS-SMB2] 2.2.13.2.8) or an
    /// SMB2_CREATE_REQUEST_LEASE_V2 ([MS-SMB2] 2.2.13.2.10) context.
    /// </summary>
    internal sealed class OpenCifsServerLeaseRequest
    {
        private OpenCifsServerLeaseRequest(byte[] leaseKey, Smb2LeaseState leaseState, bool isVersion2, byte[]? parentLeaseKey, ushort epoch)
        {
            LeaseKey = leaseKey;
            LeaseState = leaseState;
            IsVersion2 = isVersion2;
            ParentLeaseKey = parentLeaseKey;
            Epoch = epoch;
        }

        public byte[] LeaseKey { get; }

        public Smb2LeaseState LeaseState { get; }

        public bool IsVersion2 { get; }

        public byte[]? ParentLeaseKey { get; }

        public ushort Epoch { get; }

        public static OpenCifsServerLeaseRequest FromVersion1(Smb2CreateRequestLeaseContext context)
        {
            ArgumentNullException.ThrowIfNull(context);
            return new OpenCifsServerLeaseRequest(context.LeaseKey, context.LeaseState, false, null, 0);
        }

        public static OpenCifsServerLeaseRequest FromVersion2(Smb2CreateRequestLeaseV2Context context)
        {
            ArgumentNullException.ThrowIfNull(context);
            byte[]? parentLeaseKey = (context.LeaseFlags & Smb2LeaseFlags.ParentLeaseKeySet) != 0 ? context.ParentLeaseKey : null;
            return new OpenCifsServerLeaseRequest(context.LeaseKey, context.LeaseState, true, parentLeaseKey, context.Epoch);
        }
    }
}
