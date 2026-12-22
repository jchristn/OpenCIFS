namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// The fields of a hand-built AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3). Strings are encoded in Unicode when
    /// NTLMSSP_NEGOTIATE_UNICODE is in <see cref="Flags" />.
    /// </summary>
    internal sealed class ComplianceNtlmAuthenticate
    {
        internal uint Flags { get; set; }

        internal byte[] LmChallengeResponse { get; set; } = new byte[0];

        internal byte[] NtChallengeResponse { get; set; } = new byte[0];

        internal string DomainName { get; set; } = string.Empty;

        internal string UserName { get; set; } = string.Empty;

        internal string Workstation { get; set; } = string.Empty;

        internal byte[] EncryptedRandomSessionKey { get; set; } = new byte[0];

        internal byte[] Version { get; set; } = new byte[8];

        /// <summary>
        /// Whether the 16-byte MIC field follows Version (payload at offset 88 instead of 72).
        /// </summary>
        internal bool IncludeMic { get; set; }
    }
}
