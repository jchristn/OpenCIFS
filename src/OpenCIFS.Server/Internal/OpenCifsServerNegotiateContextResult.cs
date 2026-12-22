namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Outcome of processing an SMB 3.1.1 NEGOTIATE request's context list ([MS-SMB2] 3.3.5.4).
    /// </summary>
    internal sealed class OpenCifsServerNegotiateContextResult
    {
        internal NtStatus Status { get; set; } = NtStatus.Success;

        internal string FailureReason { get; set; } = String.Empty;

        internal HashAlgorithmId PreauthHashAlgorithm { get; set; } = HashAlgorithmId.Sha512;

        internal SmbCipherAlgorithmId? Cipher { get; set; }

        internal SigningAlgorithmId SigningAlgorithm { get; set; } = SigningAlgorithmId.AesCmac;

        internal string? ClientNetname { get; set; }

        internal List<Smb2NegotiateContextEntry> ResponseEntries { get; } = new List<Smb2NegotiateContextEntry>();
    }
}
