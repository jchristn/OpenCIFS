namespace OpenCIFS.Client
{
    using OpenCIFS.Protocol;

    internal sealed class ClientLeaseRecord
    {
        public Smb2LeaseState LeaseState { get; set; }

        public ushort Epoch { get; set; }
    }
}
