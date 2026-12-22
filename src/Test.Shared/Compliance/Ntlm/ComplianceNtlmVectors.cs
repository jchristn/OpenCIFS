namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// The [MS-NLMP] 4.2.1 common values and the 4.2.4 NTLMv2 results.
    /// </summary>
    internal static class ComplianceNtlmVectors
    {
        internal const string User = "User";
        internal const string Domain = "Domain";
        internal const string Password = "Password";
        internal const string Server = "Server";
        internal const string Workstation = "COMPUTER";

        internal const uint ChallengeFlags = 0xE28A8233U;
        internal const uint AuthenticateFlags = 0xE2888235U;

        internal const string ServerChallenge = "0123456789abcdef";
        internal const string ClientChallenge = "aaaaaaaaaaaaaaaa";
        internal const string RandomSessionKey = "55555555555555555555555555555555";

        internal const string NtOwfV1 = "a4f49c406510bdcab6824ee7c30fd852";
        internal const string NtOwfV2 = "0c868a403bfd7a93a3001ef22ef02e3f";
        internal const string SessionBaseKey = "8de40ccadbc14a82f15cb0ad0de95ca3";
        internal const string LmV2Response = "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa";
        internal const string NtProofStr = "68cd0ab851e51c96aabc927bebef6a1c";
        internal const string EncryptedSessionKey = "c5dad2544fc9799094ce1ce90bc9d03e";

        /// <summary>The 4.2.4.1.3 temp: ResponseVersion, HiResponseVersion, Z(6), Time, ClientChallenge, Z(4), ServerName AV pairs, Z(4).</summary>
        internal const string Temp =
            "0101000000000000" + "0000000000000000" + "aaaaaaaaaaaaaaaa" + "00000000" +
            "02000c00" + "44006f006d00610069006e00" + "01000c00" + "530065007200760065007200" + "00000000" + "00000000";

        /// <summary>The 4.2.4.3 CHALLENGE_MESSAGE.</summary>
        internal const string ChallengeMessage =
            "4e544c4d53535000" + "02000000" + "0c000c00" + "38000000" + "33828ae2" + "0123456789abcdef" + "0000000000000000" +
            "24002400" + "44000000" + ChallengeVersion + "530065007200760065007200" +
            "02000c00" + "44006f006d00610069006e00" + "01000c00" + "530065007200760065007200" + "00000000";

        /// <summary>The VERSION in the 4.2.4.3 AUTHENTICATE_MESSAGE.</summary>
        internal const string AuthenticateVersion = "0501280a0000000f";

        /// <summary>The VERSION in the 4.2.4.3 CHALLENGE_MESSAGE.</summary>
        internal const string ChallengeVersion = "060070170000000f";
    }
}
