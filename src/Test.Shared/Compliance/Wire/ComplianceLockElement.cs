namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// One SMB2_LOCK_ELEMENT ([MS-SMB2] 2.2.26.1).
    /// </summary>
    internal sealed class ComplianceLockElement
    {
        internal const uint Shared = 0x00000001U;
        internal const uint Exclusive = 0x00000002U;
        internal const uint Unlock = 0x00000004U;
        internal const uint FailImmediately = 0x00000010U;

        internal ComplianceLockElement(ulong offset, ulong length, uint flags)
        {
            Offset = offset;
            Length = length;
            Flags = flags;
        }

        internal ulong Offset { get; }

        internal ulong Length { get; }

        internal uint Flags { get; }
    }
}
