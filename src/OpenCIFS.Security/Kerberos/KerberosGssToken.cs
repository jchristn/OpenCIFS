namespace OpenCIFS.Security
{
    using System.Formats.Asn1;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The GSS-API framing of Kerberos V5 mechanism tokens (RFC 2743 section 3.1, RFC 4121 section 4.1): an
    /// [APPLICATION 0] InitialContextToken holding the mechanism OID, a two-byte TOK_ID, and the Kerberos message.
    /// </summary>
    /// <remarks>Stateless and thread safe.</remarks>
    public static class KerberosGssToken
    {
        /// <summary>
        /// TOK_ID of a KRB_AP_REQ (01 00).
        /// </summary>
        public const ushort TokenIdApRequest = 0x0100;

        /// <summary>
        /// TOK_ID of a KRB_AP_REP (02 00).
        /// </summary>
        public const ushort TokenIdApReply = 0x0200;

        /// <summary>
        /// TOK_ID of a KRB_ERROR (03 00).
        /// </summary>
        public const ushort TokenIdError = 0x0300;

        /// <summary>
        /// Wrap a Kerberos message in the GSS-API framing.
        /// </summary>
        /// <param name="tokenId">TOK_ID, for example <see cref="TokenIdApRequest" />.</param>
        /// <param name="message">DER-encoded Kerberos message.</param>
        /// <param name="mechanismOid">Mechanism OID; default the Kerberos V5 OID 1.2.840.113554.1.2.2.</param>
        /// <returns>Framed token.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="mechanismOid" /> is null.</exception>
        public static byte[] Wrap(ushort tokenId, ReadOnlySpan<byte> message, string mechanismOid = SpnegoMechanismOid.Kerberos)
        {
            ArgumentNullException.ThrowIfNull(mechanismOid);
            AsnWriter oidWriter = new AsnWriter(AsnEncodingRules.DER);
            oidWriter.WriteObjectIdentifier(mechanismOid);
            byte[] oid = oidWriter.Encode();
            byte[] inner = new byte[oid.Length + 2 + message.Length];
            oid.CopyTo(inner, 0);
            inner[oid.Length] = (byte)(tokenId >> 8);
            inner[oid.Length + 1] = (byte)tokenId;
            message.CopyTo(inner.AsSpan(oid.Length + 2));

            // The content after the OID is not ASN.1, so the [APPLICATION 0] header is written by hand.
            byte[] length = EncodeLength(inner.Length);
            byte[] token = new byte[1 + length.Length + inner.Length];
            token[0] = 0x60;
            length.CopyTo(token, 1);
            inner.CopyTo(token, 1 + length.Length);
            return token;
        }

        /// <summary>
        /// Unwrap a framed Kerberos token.
        /// </summary>
        /// <param name="token">Framed token.</param>
        /// <param name="mechanismOid">Mechanism OID of the framing.</param>
        /// <param name="tokenId">TOK_ID.</param>
        /// <param name="message">Kerberos message bytes after the TOK_ID.</param>
        /// <exception cref="ProtocolEncodingException">The bytes are not a framed token.</exception>
        public static void Unwrap(ReadOnlyMemory<byte> token, out string mechanismOid, out ushort tokenId, out ReadOnlyMemory<byte> message)
        {
            ReadOnlySpan<byte> span = token.Span;

            if (span.Length < 2 || span[0] != 0x60)
            {
                throw new ProtocolEncodingException("The token does not start with the GSS-API [APPLICATION 0] tag.");
            }

            int offset = 1;
            int length = DecodeLength(span, ref offset);

            if (length != span.Length - offset)
            {
                throw new ProtocolEncodingException("The GSS-API token length does not match the data.");
            }

            try
            {
                AsnReader reader = new AsnReader(token.Slice(offset), AsnEncodingRules.BER);
                ReadOnlyMemory<byte> oidBytes = reader.PeekEncodedValue();
                mechanismOid = reader.ReadObjectIdentifier();
                int afterOid = offset + oidBytes.Length;

                if (span.Length - afterOid < 2)
                {
                    throw new ProtocolEncodingException("The GSS-API token has no TOK_ID.");
                }

                tokenId = (ushort)((span[afterOid] << 8) | span[afterOid + 1]);
                message = token.Slice(afterOid + 2);
            }
            catch (AsnContentException exception)
            {
                throw new ProtocolEncodingException("The GSS-API token does not carry a mechanism OID.", exception);
            }
        }

        /// <summary>
        /// Whether a mechanism OID names Kerberos V5: the standard OID (1.2.840.113554.1.2.2) or the Microsoft OID
        /// (1.2.840.48018.1.2.2) Windows offers first in SPNEGO ([MS-KILE] 3.1.5.11).
        /// </summary>
        /// <param name="mechanismOid">OID.</param>
        /// <returns><c>true</c> for either Kerberos OID.</returns>
        public static bool IsKerberosOid(string? mechanismOid)
        {
            return string.Equals(mechanismOid, SpnegoMechanismOid.Kerberos, StringComparison.Ordinal) ||
                string.Equals(mechanismOid, SpnegoMechanismOid.MicrosoftKerberos, StringComparison.Ordinal);
        }

        private static byte[] EncodeLength(int length)
        {
            if (length < 0x80)
            {
                return new byte[] { (byte)length };
            }

            if (length <= 0xFF)
            {
                return new byte[] { 0x81, (byte)length };
            }

            if (length <= 0xFFFF)
            {
                return new byte[] { 0x82, (byte)(length >> 8), (byte)length };
            }

            return new byte[] { 0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length };
        }

        private static int DecodeLength(ReadOnlySpan<byte> span, ref int offset)
        {
            byte first = span[offset++];

            if (first < 0x80)
            {
                return first;
            }

            int count = first & 0x7F;

            if (count == 0 || count > 3 || offset + count > span.Length)
            {
                throw new ProtocolEncodingException("The GSS-API token length is malformed.");
            }

            int length = 0;

            for (int index = 0; index < count; index++)
            {
                length = (length << 8) | span[offset++];
            }

            return length;
        }
    }
}
