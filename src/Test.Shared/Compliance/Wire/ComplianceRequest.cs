namespace OpenCIFS.Compliance.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// A request the harness frames, numbers, signs and encrypts. Nullable fields default to the connection state;
    /// setting one overrides it, which is how malformed or out-of-window requests are built.
    /// </summary>
    internal sealed class ComplianceRequest
    {
        internal ComplianceRequest(Smb2Command command, byte[] body)
        {
            Command = (ushort)command;
            Body = body;
        }

        internal ushort Command { get; set; }

        internal byte[] Body { get; set; }

        internal ushort? CreditCharge { get; set; }

        internal ushort CreditRequest { get; set; } = 64;

        internal uint ExtraFlags { get; set; }

        internal ulong? MessageId { get; set; }

        internal ulong? SessionId { get; set; }

        internal uint? TreeId { get; set; }

        internal ulong? AsyncId { get; set; }

        /// <summary>
        /// ChannelSequence and Reserved, sent in the Status field of an SMB 3.x request ([MS-SMB2] 2.2.1.2).
        /// </summary>
        internal uint StatusField { get; set; }

        /// <summary>
        /// <c>true</c> or <c>false</c> forces signing; <c>null</c> signs when the session requires it.
        /// </summary>
        internal bool? Sign { get; set; }

        /// <summary>
        /// <c>true</c> or <c>false</c> forces the transform; <c>null</c> encrypts when the session or tree requires it.
        /// </summary>
        internal bool? Encrypt { get; set; }

        /// <summary>
        /// Corrupt the computed signature, to check that the peer rejects it.
        /// </summary>
        internal bool CorruptSignature { get; set; }
    }
}
