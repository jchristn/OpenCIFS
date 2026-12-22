namespace OpenCIFS.Security.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Final SESSION_SETUP exchange of a security test, with the bytes needed to check signing and key derivation.
    /// </summary>
    internal sealed class SecuritySessionSetupOutcome
    {
        /// <summary>
        /// Final response status.
        /// </summary>
        internal NtStatus Status { get; set; }

        /// <summary>
        /// Session identifier.
        /// </summary>
        internal ulong SessionId { get; set; }

        /// <summary>
        /// Final response header.
        /// </summary>
        internal Smb2Header ResponseHeader { get; set; } = new Smb2Header();

        /// <summary>
        /// Parsed final response, or <c>null</c> for an error response.
        /// </summary>
        internal Smb2SessionSetupResponse? Response { get; set; }

        /// <summary>
        /// Final response bytes as the server would send them (signed when the server signs).
        /// </summary>
        internal byte[] FinalResponseBytes { get; set; } = System.Array.Empty<byte>();

        /// <summary>
        /// Session preauthentication hash computed by the test over NEGOTIATE and both SESSION_SETUP requests.
        /// </summary>
        internal byte[]? ExpectedPreauthHash { get; set; }

        /// <summary>
        /// NTLM exported session key the client derived, or <c>null</c> when none.
        /// </summary>
        internal byte[]? ExportedSessionKey { get; set; }
    }
}
