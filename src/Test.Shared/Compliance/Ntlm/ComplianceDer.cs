namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// Minimal DER (ITU-T X.690) builder for hand-encoding the SPNEGO tokens of RFC 4178 4.2: tag, definite length
    /// (short form below 128, long form otherwise), content.
    /// </summary>
    internal static class ComplianceDer
    {
        internal const byte Sequence = 0x30;
        internal const byte OctetString = 0x04;
        internal const byte Enumerated = 0x0A;
        internal const byte ObjectIdentifier = 0x06;
        internal const byte Application0 = 0x60;

        /// <summary>DER of 1.3.6.1.5.5.2 (SPNEGO).</summary>
        internal static readonly byte[] SpnegoOid = new byte[] { 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02 };

        /// <summary>DER of 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).</summary>
        internal static readonly byte[] NtlmOid = new byte[] { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A };

        /// <summary>DER of 1.2.840.113554.1.2.2 (Kerberos V5).</summary>
        internal static readonly byte[] KerberosOid = new byte[] { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };

        /// <summary>DER of 1.2.840.48018.1.2.2 (Microsoft Kerberos V5).</summary>
        internal static readonly byte[] MicrosoftKerberosOid = new byte[] { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02 };

        internal static byte[] Tlv(byte tag, params byte[][] parts)
        {
            List<byte> content = new List<byte>();

            for (int index = 0; index < parts.Length; index++)
            {
                content.AddRange(parts[index]);
            }

            List<byte> result = new List<byte> { tag };

            if (content.Count < 0x80)
            {
                result.Add((byte)content.Count);
            }
            else if (content.Count <= 0xFF)
            {
                result.Add(0x81);
                result.Add((byte)content.Count);
            }
            else
            {
                result.Add(0x82);
                result.Add((byte)(content.Count >> 8));
                result.Add((byte)content.Count);
            }

            result.AddRange(content);
            return result.ToArray();
        }

        internal static byte[] Context(int number, params byte[][] parts)
        {
            return Tlv((byte)(0xA0 + number), parts);
        }

        /// <summary>
        /// NegotiationToken ::= negTokenInit [0], wrapped in the [APPLICATION 0] InitialContextToken with the SPNEGO OID
        /// (RFC 4178 4.2, RFC 2743 3.1). <paramref name="mechTypes" /> are DER OIDs.
        /// </summary>
        internal static byte[] NegTokenInit(byte[][] mechTypes, byte[]? mechToken, byte[]? mechListMic)
        {
            List<byte[]> fields = new List<byte[]> { Context(0, MechTypeList(mechTypes)) };

            if (mechToken != null)
            {
                fields.Add(Context(2, Tlv(OctetString, mechToken)));
            }

            if (mechListMic != null)
            {
                fields.Add(Context(3, Tlv(OctetString, mechListMic)));
            }

            return Tlv(Application0, SpnegoOid, Context(0, Tlv(Sequence, fields.ToArray())));
        }

        internal static byte[] MechTypeList(byte[][] mechTypes)
        {
            return Tlv(Sequence, mechTypes);
        }

        /// <summary>
        /// NegotiationToken ::= negTokenResp [1] (RFC 4178 4.2.2).
        /// </summary>
        internal static byte[] NegTokenResp(int? negState, byte[]? supportedMech, byte[]? responseToken, byte[]? mechListMic)
        {
            List<byte[]> fields = new List<byte[]>();

            if (negState.HasValue)
            {
                fields.Add(Context(0, Tlv(Enumerated, new byte[] { (byte)negState.Value })));
            }

            if (supportedMech != null)
            {
                fields.Add(Context(1, supportedMech));
            }

            if (responseToken != null)
            {
                fields.Add(Context(2, Tlv(OctetString, responseToken)));
            }

            if (mechListMic != null)
            {
                fields.Add(Context(3, Tlv(OctetString, mechListMic)));
            }

            return Context(1, Tlv(Sequence, fields.ToArray()));
        }

        internal static byte[] Concat(params byte[][] parts)
        {
            List<byte> result = new List<byte>();

            for (int index = 0; index < parts.Length; index++)
            {
                result.AddRange(parts[index]);
            }

            return result.ToArray();
        }

        internal static bool StartsWith(byte[] value, byte[] prefix)
        {
            return value.Length >= prefix.Length && value.AsSpan(0, prefix.Length).SequenceEqual(prefix);
        }
    }
}
