namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A response a <see cref="HostileServer" /> is about to send, which a test hook may change: the SMB2 message
    /// (header and body, before signing), whether it is signed or encrypted, and what happens to the frame on the wire.
    /// </summary>
    internal sealed class HostileServerResponse
    {
        internal HostileServerResponse(int index, ComplianceClientWireMessage request, byte[] message, bool sign, bool encrypt)
        {
            Index = index;
            Request = request ?? throw new ArgumentNullException(nameof(request));
            Message = message ?? throw new ArgumentNullException(nameof(message));
            Sign = sign;
            Encrypt = encrypt;
        }

        /// <summary>
        /// Zero-based number of this response on the connection.
        /// </summary>
        internal int Index { get; }

        /// <summary>
        /// The request it answers.
        /// </summary>
        internal ComplianceClientWireMessage Request { get; }

        internal Smb2Command Command => Request.Command;

        /// <summary>
        /// The SMB2 message: a 64-byte header followed by the body. Signing (when <see cref="Sign" /> is set) happens
        /// after the hook runs, so a changed message still carries a valid signature.
        /// </summary>
        internal byte[] Message { get; set; }

        internal bool Sign { get; set; }

        internal bool Encrypt { get; set; }

        /// <summary>
        /// Flip a signature bit after signing.
        /// </summary>
        internal bool CorruptSignature { get; set; }

        /// <summary>
        /// Change the frame payload after signing and encryption (truncate it, flip bits, wrap it).
        /// </summary>
        internal Func<byte[], byte[]>? TransformPayload { get; set; }

        /// <summary>
        /// Send nothing for this request.
        /// </summary>
        internal bool Suppress { get; set; }

        /// <summary>
        /// Send the frame twice.
        /// </summary>
        internal bool Duplicate { get; set; }

        /// <summary>
        /// Send only this many bytes of the frame (direct-TCP header included), then stall.
        /// </summary>
        internal int? PartialFrameBytes { get; set; }

        /// <summary>
        /// Direct-TCP length to declare instead of the payload length.
        /// </summary>
        internal int? DeclaredFrameLength { get; set; }

        internal HostileServerAfterSend After { get; set; } = HostileServerAfterSend.Continue;
    }
}
