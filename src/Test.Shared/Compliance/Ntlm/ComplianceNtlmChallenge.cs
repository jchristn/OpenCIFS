namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// A CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2) read field by field with <see cref="ComplianceReader" />, independent of
    /// the library decoder.
    /// </summary>
    internal sealed class ComplianceNtlmChallenge
    {
        internal byte[] Raw { get; private set; } = new byte[0];

        internal uint Flags { get; private set; }

        internal byte[] ServerChallenge { get; private set; } = new byte[8];

        internal string TargetName { get; private set; } = string.Empty;

        internal uint TargetInfoOffset { get; private set; }

        internal byte[] TargetInfo { get; private set; } = new byte[0];

        internal byte[] Version { get; private set; } = new byte[8];

        /// <summary>
        /// The AV_PAIRs in order, MsvAvEOL included.
        /// </summary>
        internal List<KeyValuePair<ushort, byte[]>> AvPairs { get; } = new List<KeyValuePair<ushort, byte[]>>();

        internal static ComplianceNtlmChallenge Parse(byte[] raw)
        {
            ComplianceNtlmChallenge challenge = new ComplianceNtlmChallenge { Raw = raw };

            if (raw.Length < 48 || Encoding.ASCII.GetString(raw, 0, 8) != "NTLMSSP\0" || ComplianceReader.U32(raw, 8, "MessageType") != 2)
            {
                throw new ComplianceWireException("The security token is not an NTLM CHALLENGE_MESSAGE.");
            }

            ushort targetNameLength = ComplianceReader.U16(raw, 12, "TargetNameLen");
            uint targetNameOffset = ComplianceReader.U32(raw, 16, "TargetNameBufferOffset");
            challenge.Flags = ComplianceReader.U32(raw, 20, "NegotiateFlags");
            challenge.ServerChallenge = ComplianceReader.Slice(raw, 24, 8, "ServerChallenge");
            ushort targetInfoLength = ComplianceReader.U16(raw, 40, "TargetInfoLen");
            challenge.TargetInfoOffset = ComplianceReader.U32(raw, 44, "TargetInfoBufferOffset");

            if (raw.Length >= 56)
            {
                challenge.Version = ComplianceReader.Slice(raw, 48, 8, "Version");
            }

            bool unicode = (challenge.Flags & ComplianceNtlm.FlagUnicode) != 0;
            byte[] nameBytes = ComplianceReader.Slice(raw, (int)targetNameOffset, targetNameLength, "TargetName");
            challenge.TargetName = unicode ? Encoding.Unicode.GetString(nameBytes) : Encoding.ASCII.GetString(nameBytes);
            challenge.TargetInfo = ComplianceReader.Slice(raw, (int)challenge.TargetInfoOffset, targetInfoLength, "TargetInfo");
            int position = 0;

            while (position + 4 <= challenge.TargetInfo.Length)
            {
                ushort id = ComplianceReader.U16(challenge.TargetInfo, position, "AvId");
                ushort length = ComplianceReader.U16(challenge.TargetInfo, position + 2, "AvLen");
                challenge.AvPairs.Add(new KeyValuePair<ushort, byte[]>(id, ComplianceReader.Slice(challenge.TargetInfo, position + 4, length, "AV_PAIR Value")));
                position += 4 + length;

                if (id == ComplianceNtlm.AvEol)
                {
                    break;
                }
            }

            return challenge;
        }

        internal byte[]? Find(ushort id)
        {
            for (int index = 0; index < AvPairs.Count; index++)
            {
                if (AvPairs[index].Key == id)
                {
                    return AvPairs[index].Value;
                }
            }

            return null;
        }
    }
}
