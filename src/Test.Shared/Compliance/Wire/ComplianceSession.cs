namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Keys and flags of an authenticated session, held by the harness. Encryption keys are named from the client side:
    /// <see cref="ClientToServerKey" /> encrypts requests and <see cref="ServerToClientKey" /> decrypts responses.
    /// </summary>
    internal sealed class ComplianceSession
    {
        internal ulong SessionId { get; set; }

        internal byte[] SessionKey { get; set; } = new byte[16];

        internal byte[] SigningKey { get; set; } = new byte[16];

        internal SigningAlgorithmId SigningAlgorithm { get; set; } = SigningAlgorithmId.HmacSha256;

        internal byte[]? ClientToServerKey { get; set; }

        internal byte[]? ServerToClientKey { get; set; }

        internal SmbCipherAlgorithmId Cipher { get; set; } = SmbCipherAlgorithmId.Aes128Ccm;

        internal bool SigningRequired { get; set; }

        internal bool EncryptData { get; set; }

        internal ushort SessionFlags { get; set; }

        internal byte[]? PreauthHash { get; set; }

        internal HashSet<uint> EncryptedTrees { get; } = new HashSet<uint>();
    }
}
