namespace OpenCIFS.Security
{
    using System.Collections.Generic;
    using System.Formats.Asn1;
    using System.Numerics;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// ASN.1 DER encoding and decoding of the Kerberos V5 messages of the AP exchange (RFC 4120 section 5): Ticket,
    /// EncTicketPart, Authenticator, KRB_AP_REQ, KRB_AP_REP, and EncAPRepPart.
    /// </summary>
    /// <remarks>
    /// Encoding uses DER. Decoding accepts BER, so a peer that encodes lengths or booleans loosely is still read.
    /// Decoding failures throw <see cref="ProtocolEncodingException" />. Stateless and thread safe.
    /// </remarks>
    public static class KerberosMessageCodec
    {
        private const int ProtocolVersion = 5;
        private const int MessageTypeApRequest = 14;
        private const int MessageTypeApReply = 15;

        private static readonly Asn1Tag TicketTag = new Asn1Tag(TagClass.Application, 1, true);
        private static readonly Asn1Tag AuthenticatorTag = new Asn1Tag(TagClass.Application, 2, true);
        private static readonly Asn1Tag EncTicketPartTag = new Asn1Tag(TagClass.Application, 3, true);
        private static readonly Asn1Tag ApRequestTag = new Asn1Tag(TagClass.Application, 14, true);
        private static readonly Asn1Tag ApReplyTag = new Asn1Tag(TagClass.Application, 15, true);
        private static readonly Asn1Tag EncApRepPartTag = new Asn1Tag(TagClass.Application, 27, true);

        /// <summary>
        /// Whether the bytes start like a KRB_AP_REQ ([APPLICATION 14]).
        /// </summary>
        /// <param name="data">Bytes.</param>
        /// <returns><c>true</c> when the first byte is the [APPLICATION 14] constructed tag.</returns>
        public static bool LooksLikeApRequest(ReadOnlySpan<byte> data)
        {
            return data.Length > 0 && data[0] == 0x6E;
        }

        /// <summary>
        /// Encode a KRB_AP_REQ.
        /// </summary>
        /// <param name="request">Request.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="request" /> is null.</exception>
        public static byte[] EncodeApRequest(KerberosApRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(ApRequestTag);
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, ProtocolVersion);
            WriteExplicitInteger(writer, 1, MessageTypeApRequest);
            WriteExplicitFlags(writer, 2, request.Options);
            using (writer.PushSequence(Context(3)))
            {
                writer.WriteEncodedValue(EncodeTicket(request.Ticket));
            }

            using (writer.PushSequence(Context(4)))
            {
                WriteEncryptedData(writer, request.Authenticator);
            }

            writer.PopSequence();
            writer.PopSequence(ApRequestTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode a KRB_AP_REQ. The protocol version must be 5 and the message type 14.
        /// </summary>
        /// <param name="data">DER bytes.</param>
        /// <returns>Request.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not an AP-REQ.</exception>
        public static KerberosApRequest DecodeApRequest(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "KRB_AP_REQ", reader =>
            {
                AsnReader outer = reader.ReadSequence(ApRequestTag);
                AsnReader sequence = outer.ReadSequence();
                RequireVersion(sequence, 0, "KRB_AP_REQ pvno");
                int messageType = ReadExplicitInt32(sequence, 1);

                if (messageType != MessageTypeApRequest)
                {
                    throw new ProtocolEncodingException("The message type is " + messageType + ", not KRB_AP_REQ (14).");
                }

                KerberosApRequest request = new KerberosApRequest
                {
                    Options = ReadExplicitFlags(sequence, 2)
                };
                AsnReader ticketReader = sequence.ReadSequence(Context(3));
                request.Ticket = ReadTicket(ticketReader);
                ticketReader.ThrowIfNotEmpty();
                AsnReader authenticatorReader = sequence.ReadSequence(Context(4));
                request.Authenticator = ReadEncryptedData(authenticatorReader);
                authenticatorReader.ThrowIfNotEmpty();
                return request;
            });
        }

        /// <summary>
        /// Encode a Ticket.
        /// </summary>
        /// <param name="ticket">Ticket.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="ticket" /> is null.</exception>
        /// <exception cref="ArgumentException">The ticket has no server name.</exception>
        public static byte[] EncodeTicket(KerberosTicket ticket)
        {
            ArgumentNullException.ThrowIfNull(ticket);

            if (ticket.ServerName == null)
            {
                throw new ArgumentException("The ticket has no server name.", nameof(ticket));
            }

            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(TicketTag);
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, ProtocolVersion);
            WriteExplicitString(writer, 1, ticket.Realm);
            using (writer.PushSequence(Context(2)))
            {
                WritePrincipalName(writer, ticket.ServerName);
            }

            using (writer.PushSequence(Context(3)))
            {
                WriteEncryptedData(writer, ticket.EncryptedPart);
            }

            writer.PopSequence();
            writer.PopSequence(TicketTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode a Ticket.
        /// </summary>
        /// <param name="data">DER bytes.</param>
        /// <returns>Ticket.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not a Ticket.</exception>
        public static KerberosTicket DecodeTicket(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "Ticket", ReadTicket);
        }

        /// <summary>
        /// Encode an EncTicketPart.
        /// </summary>
        /// <param name="part">Ticket contents.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="part" /> is null.</exception>
        /// <exception cref="ArgumentException">The session key or client name is missing.</exception>
        public static byte[] EncodeEncTicketPart(KerberosEncTicketPart part)
        {
            ArgumentNullException.ThrowIfNull(part);

            if (part.SessionKey == null || part.ClientName == null)
            {
                throw new ArgumentException("The ticket part needs a session key and a client name.", nameof(part));
            }

            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(EncTicketPartTag);
            writer.PushSequence();
            WriteExplicitFlags(writer, 0, part.Flags);
            using (writer.PushSequence(Context(1)))
            {
                WriteEncryptionKey(writer, part.SessionKey);
            }

            WriteExplicitString(writer, 2, part.ClientRealm);
            using (writer.PushSequence(Context(3)))
            {
                WritePrincipalName(writer, part.ClientName);
            }

            using (writer.PushSequence(Context(4)))
            {
                writer.PushSequence();
                WriteExplicitInteger(writer, 0, part.TransitedType);
                using (writer.PushSequence(Context(1)))
                {
                    writer.WriteOctetString(part.TransitedContents);
                }

                writer.PopSequence();
            }

            WriteExplicitTime(writer, 5, part.AuthTime);

            if (part.StartTime.HasValue)
            {
                WriteExplicitTime(writer, 6, part.StartTime.Value);
            }

            WriteExplicitTime(writer, 7, part.EndTime);

            if (part.RenewTill.HasValue)
            {
                WriteExplicitTime(writer, 8, part.RenewTill.Value);
            }

            if (part.AuthorizationData.Count != 0)
            {
                using (writer.PushSequence(Context(10)))
                {
                    WriteAuthorizationData(writer, part.AuthorizationData);
                }
            }

            writer.PopSequence();
            writer.PopSequence(EncTicketPartTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode an EncTicketPart.
        /// </summary>
        /// <param name="data">DER bytes (the decrypted ticket enc-part).</param>
        /// <returns>Ticket contents.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not an EncTicketPart.</exception>
        public static KerberosEncTicketPart DecodeEncTicketPart(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "EncTicketPart", reader =>
            {
                AsnReader outer = reader.ReadSequence(EncTicketPartTag);
                AsnReader sequence = outer.ReadSequence();
                KerberosEncTicketPart part = new KerberosEncTicketPart
                {
                    Flags = ReadExplicitFlags(sequence, 0)
                };
                AsnReader keyReader = sequence.ReadSequence(Context(1));
                part.SessionKey = ReadEncryptionKey(keyReader);
                part.ClientRealm = ReadExplicitString(sequence, 2);
                AsnReader nameReader = sequence.ReadSequence(Context(3));
                part.ClientName = ReadPrincipalName(nameReader);
                AsnReader transitedOuter = sequence.ReadSequence(Context(4));
                AsnReader transited = transitedOuter.ReadSequence();
                part.TransitedType = ReadExplicitInt32(transited, 0);
                part.TransitedContents = ReadExplicitOctetString(transited, 1);
                part.AuthTime = ReadExplicitTime(sequence, 5);

                if (HasTag(sequence, 6))
                {
                    part.StartTime = ReadExplicitTime(sequence, 6);
                }

                part.EndTime = ReadExplicitTime(sequence, 7);

                if (HasTag(sequence, 8))
                {
                    part.RenewTill = ReadExplicitTime(sequence, 8);
                }

                if (HasTag(sequence, 9))
                {
                    // caddr: client addresses are not checked (RFC 4120 section 5.3 permits addressless tickets, and NAT
                    // makes address checks unreliable).
                    sequence.ReadEncodedValue();
                }

                if (HasTag(sequence, 10))
                {
                    AsnReader authorization = sequence.ReadSequence(Context(10));
                    part.AuthorizationData = ReadAuthorizationData(authorization);
                }

                return part;
            });
        }

        /// <summary>
        /// Encode an Authenticator.
        /// </summary>
        /// <param name="authenticator">Authenticator.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="authenticator" /> is null.</exception>
        /// <exception cref="ArgumentException">The client name is missing.</exception>
        public static byte[] EncodeAuthenticator(KerberosAuthenticator authenticator)
        {
            ArgumentNullException.ThrowIfNull(authenticator);

            if (authenticator.ClientName == null)
            {
                throw new ArgumentException("The authenticator needs a client name.", nameof(authenticator));
            }

            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(AuthenticatorTag);
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, ProtocolVersion);
            WriteExplicitString(writer, 1, authenticator.ClientRealm);
            using (writer.PushSequence(Context(2)))
            {
                WritePrincipalName(writer, authenticator.ClientName);
            }

            if (authenticator.ChecksumType.HasValue && authenticator.Checksum != null)
            {
                using (writer.PushSequence(Context(3)))
                {
                    writer.PushSequence();
                    WriteExplicitInteger(writer, 0, authenticator.ChecksumType.Value);
                    using (writer.PushSequence(Context(1)))
                    {
                        writer.WriteOctetString(authenticator.Checksum);
                    }

                    writer.PopSequence();
                }
            }

            WriteExplicitInteger(writer, 4, authenticator.Microseconds);
            WriteExplicitTime(writer, 5, authenticator.ClientTime);

            if (authenticator.Subkey != null)
            {
                using (writer.PushSequence(Context(6)))
                {
                    WriteEncryptionKey(writer, authenticator.Subkey);
                }
            }

            if (authenticator.SequenceNumber.HasValue)
            {
                WriteExplicitInteger(writer, 7, authenticator.SequenceNumber.Value);
            }

            if (authenticator.AuthorizationData.Count != 0)
            {
                using (writer.PushSequence(Context(8)))
                {
                    WriteAuthorizationData(writer, authenticator.AuthorizationData);
                }
            }

            writer.PopSequence();
            writer.PopSequence(AuthenticatorTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode an Authenticator. The authenticator version must be 5.
        /// </summary>
        /// <param name="data">DER bytes (the decrypted authenticator).</param>
        /// <returns>Authenticator.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not an Authenticator.</exception>
        public static KerberosAuthenticator DecodeAuthenticator(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "Authenticator", reader =>
            {
                AsnReader outer = reader.ReadSequence(AuthenticatorTag);
                AsnReader sequence = outer.ReadSequence();
                RequireVersion(sequence, 0, "authenticator-vno");
                KerberosAuthenticator authenticator = new KerberosAuthenticator
                {
                    ClientRealm = ReadExplicitString(sequence, 1)
                };
                AsnReader nameReader = sequence.ReadSequence(Context(2));
                authenticator.ClientName = ReadPrincipalName(nameReader);

                if (HasTag(sequence, 3))
                {
                    AsnReader checksumOuter = sequence.ReadSequence(Context(3));
                    AsnReader checksum = checksumOuter.ReadSequence();
                    authenticator.ChecksumType = ReadExplicitInt32(checksum, 0);
                    authenticator.Checksum = ReadExplicitOctetString(checksum, 1);
                }

                authenticator.Microseconds = ReadExplicitInt32(sequence, 4);

                if (authenticator.Microseconds < 0 || authenticator.Microseconds > 999999)
                {
                    throw new ProtocolEncodingException("cusec " + authenticator.Microseconds + " is outside 0 to 999999.");
                }

                authenticator.ClientTime = ReadExplicitTime(sequence, 5);

                if (HasTag(sequence, 6))
                {
                    AsnReader subkey = sequence.ReadSequence(Context(6));
                    authenticator.Subkey = ReadEncryptionKey(subkey);
                }

                if (HasTag(sequence, 7))
                {
                    authenticator.SequenceNumber = ReadExplicitUInt32(sequence, 7);
                }

                if (HasTag(sequence, 8))
                {
                    AsnReader authorization = sequence.ReadSequence(Context(8));
                    authenticator.AuthorizationData = ReadAuthorizationData(authorization);
                }

                return authenticator;
            });
        }

        /// <summary>
        /// Encode a KRB_AP_REP.
        /// </summary>
        /// <param name="reply">Reply.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="reply" /> is null.</exception>
        public static byte[] EncodeApReply(KerberosApReply reply)
        {
            ArgumentNullException.ThrowIfNull(reply);
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(ApReplyTag);
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, ProtocolVersion);
            WriteExplicitInteger(writer, 1, MessageTypeApReply);
            using (writer.PushSequence(Context(2)))
            {
                WriteEncryptedData(writer, reply.EncryptedPart);
            }

            writer.PopSequence();
            writer.PopSequence(ApReplyTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode a KRB_AP_REP.
        /// </summary>
        /// <param name="data">DER bytes.</param>
        /// <returns>Reply.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not an AP-REP.</exception>
        public static KerberosApReply DecodeApReply(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "KRB_AP_REP", reader =>
            {
                AsnReader outer = reader.ReadSequence(ApReplyTag);
                AsnReader sequence = outer.ReadSequence();
                RequireVersion(sequence, 0, "KRB_AP_REP pvno");
                int messageType = ReadExplicitInt32(sequence, 1);

                if (messageType != MessageTypeApReply)
                {
                    throw new ProtocolEncodingException("The message type is " + messageType + ", not KRB_AP_REP (15).");
                }

                AsnReader encrypted = sequence.ReadSequence(Context(2));
                return new KerberosApReply { EncryptedPart = ReadEncryptedData(encrypted) };
            });
        }

        /// <summary>
        /// Encode an EncAPRepPart.
        /// </summary>
        /// <param name="part">Reply contents.</param>
        /// <returns>DER bytes.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="part" /> is null.</exception>
        public static byte[] EncodeEncApRepPart(KerberosEncApRepPart part)
        {
            ArgumentNullException.ThrowIfNull(part);
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(EncApRepPartTag);
            writer.PushSequence();
            WriteExplicitTime(writer, 0, part.ClientTime);
            WriteExplicitInteger(writer, 1, part.Microseconds);

            if (part.Subkey != null)
            {
                using (writer.PushSequence(Context(2)))
                {
                    WriteEncryptionKey(writer, part.Subkey);
                }
            }

            if (part.SequenceNumber.HasValue)
            {
                WriteExplicitInteger(writer, 3, part.SequenceNumber.Value);
            }

            writer.PopSequence();
            writer.PopSequence(EncApRepPartTag);
            return writer.Encode();
        }

        /// <summary>
        /// Decode an EncAPRepPart.
        /// </summary>
        /// <param name="data">DER bytes (the decrypted AP-REP enc-part).</param>
        /// <returns>Reply contents.</returns>
        /// <exception cref="ProtocolEncodingException">The bytes are not an EncAPRepPart.</exception>
        public static KerberosEncApRepPart DecodeEncApRepPart(ReadOnlyMemory<byte> data)
        {
            return Decode(data, "EncAPRepPart", reader =>
            {
                AsnReader outer = reader.ReadSequence(EncApRepPartTag);
                AsnReader sequence = outer.ReadSequence();
                KerberosEncApRepPart part = new KerberosEncApRepPart
                {
                    ClientTime = ReadExplicitTime(sequence, 0),
                    Microseconds = ReadExplicitInt32(sequence, 1)
                };

                if (HasTag(sequence, 2))
                {
                    AsnReader subkey = sequence.ReadSequence(Context(2));
                    part.Subkey = ReadEncryptionKey(subkey);
                }

                if (HasTag(sequence, 3))
                {
                    part.SequenceNumber = ReadExplicitUInt32(sequence, 3);
                }

                return part;
            });
        }

        private static T Decode<T>(ReadOnlyMemory<byte> data, string name, Func<AsnReader, T> read)
        {
            try
            {
                AsnReader reader = new AsnReader(data, AsnEncodingRules.BER);
                T value = read(reader);
                reader.ThrowIfNotEmpty();
                return value;
            }
            catch (AsnContentException exception)
            {
                throw new ProtocolEncodingException("The data is not a valid " + name + ".", exception);
            }
            catch (ArgumentException exception)
            {
                throw new ProtocolEncodingException("The data is not a valid " + name + ".", exception);
            }
            catch (OverflowException exception)
            {
                throw new ProtocolEncodingException("The data is not a valid " + name + ".", exception);
            }
        }

        private static KerberosTicket ReadTicket(AsnReader reader)
        {
            AsnReader outer = reader.ReadSequence(TicketTag);
            AsnReader sequence = outer.ReadSequence();
            RequireVersion(sequence, 0, "tkt-vno");
            KerberosTicket ticket = new KerberosTicket
            {
                Realm = ReadExplicitString(sequence, 1)
            };
            AsnReader nameReader = sequence.ReadSequence(Context(2));
            ticket.ServerName = ReadPrincipalName(nameReader);
            AsnReader encrypted = sequence.ReadSequence(Context(3));
            ticket.EncryptedPart = ReadEncryptedData(encrypted);
            return ticket;
        }

        private static Asn1Tag Context(int number)
        {
            return new Asn1Tag(TagClass.ContextSpecific, number, true);
        }

        private static bool HasTag(AsnReader reader, int number)
        {
            return reader.HasData && reader.PeekTag().HasSameClassAndValue(Context(number));
        }

        private static void RequireVersion(AsnReader sequence, int tag, string field)
        {
            int version = ReadExplicitInt32(sequence, tag);

            if (version != ProtocolVersion)
            {
                throw new ProtocolEncodingException(field + " is " + version + ", not 5.");
            }
        }

        private static void WriteExplicitInteger(AsnWriter writer, int tag, long value)
        {
            using (writer.PushSequence(Context(tag)))
            {
                writer.WriteInteger(value);
            }
        }

        private static void WriteExplicitString(AsnWriter writer, int tag, string value)
        {
            using (writer.PushSequence(Context(tag)))
            {
                WriteGeneralString(writer, value);
            }
        }

        private static void WriteExplicitTime(AsnWriter writer, int tag, DateTimeOffset value)
        {
            using (writer.PushSequence(Context(tag)))
            {
                DateTimeOffset whole = new DateTimeOffset(value.UtcDateTime.Ticks - (value.UtcDateTime.Ticks % TimeSpan.TicksPerSecond), TimeSpan.Zero);
                writer.WriteGeneralizedTime(whole, omitFractionalSeconds: true);
            }
        }

        private static void WriteExplicitFlags(AsnWriter writer, int tag, uint flags)
        {
            using (writer.PushSequence(Context(tag)))
            {
                byte[] bytes = new byte[] { (byte)(flags >> 24), (byte)(flags >> 16), (byte)(flags >> 8), (byte)flags };
                writer.WriteBitString(bytes, 0);
            }
        }

        private static void WritePrincipalName(AsnWriter writer, KerberosPrincipalName name)
        {
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, name.NameType);
            using (writer.PushSequence(Context(1)))
            {
                writer.PushSequence();

                for (int index = 0; index < name.Components.Count; index++)
                {
                    WriteGeneralString(writer, name.Components[index]);
                }

                writer.PopSequence();
            }

            writer.PopSequence();
        }

        private static void WriteEncryptedData(AsnWriter writer, KerberosEncryptedData data)
        {
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, data.EncryptionType);

            if (data.KeyVersionNumber.HasValue)
            {
                WriteExplicitInteger(writer, 1, data.KeyVersionNumber.Value);
            }

            using (writer.PushSequence(Context(2)))
            {
                writer.WriteOctetString(data.Cipher);
            }

            writer.PopSequence();
        }

        private static void WriteEncryptionKey(AsnWriter writer, KerberosKey key)
        {
            writer.PushSequence();
            WriteExplicitInteger(writer, 0, (int)key.EncryptionType);
            using (writer.PushSequence(Context(1)))
            {
                writer.WriteOctetString(key.KeyValue);
            }

            writer.PopSequence();
        }

        private static void WriteAuthorizationData(AsnWriter writer, IReadOnlyList<KerberosAuthorizationData> elements)
        {
            writer.PushSequence();

            for (int index = 0; index < elements.Count; index++)
            {
                writer.PushSequence();
                WriteExplicitInteger(writer, 0, elements[index].Type);
                using (writer.PushSequence(Context(1)))
                {
                    writer.WriteOctetString(elements[index].Data);
                }

                writer.PopSequence();
            }

            writer.PopSequence();
        }

        private static int ReadExplicitInt32(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));

            if (!inner.TryReadInt32(out int value))
            {
                throw new ProtocolEncodingException("Field [" + tag + "] is not a 32-bit integer.");
            }

            inner.ThrowIfNotEmpty();
            return value;
        }

        private static uint ReadExplicitUInt32(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));
            BigInteger value = inner.ReadInteger();
            inner.ThrowIfNotEmpty();

            // UInt32 fields (RFC 4120 section 5.2.4); some implementations encode sequence numbers as negative Int32.
            if (value < int.MinValue || value > uint.MaxValue)
            {
                throw new ProtocolEncodingException("Field [" + tag + "] is outside the UInt32 range.");
            }

            return value < 0 ? unchecked((uint)(int)value) : (uint)value;
        }

        private static string ReadExplicitString(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));
            string value = ReadKerberosString(inner);
            inner.ThrowIfNotEmpty();
            return value;
        }

        private static string ReadKerberosString(AsnReader reader)
        {
            // KerberosString is GeneralString (RFC 4120 section 5.2.1), which System.Formats.Asn1 does not decode as a
            // character string; its content octets are read as UTF-8. Some encoders use another string type.
            ReadOnlyMemory<byte> encoded = reader.ReadEncodedValue();
            Asn1Tag tag = AsnDecoder.ReadEncodedValue(encoded.Span, AsnEncodingRules.BER, out int contentOffset, out int contentLength, out int _);

            if (tag.TagClass != TagClass.Universal || tag.IsConstructed)
            {
                throw new ProtocolEncodingException("A KerberosString is not a primitive universal string.");
            }

            return Encoding.UTF8.GetString(encoded.Span.Slice(contentOffset, contentLength));
        }

        private static void WriteGeneralString(AsnWriter writer, string value)
        {
            byte[] content = Encoding.UTF8.GetBytes(value);
            byte[] lengthBytes = EncodeLength(content.Length);
            byte[] encoded = new byte[1 + lengthBytes.Length + content.Length];
            encoded[0] = (byte)UniversalTagNumber.GeneralString;
            lengthBytes.CopyTo(encoded, 1);
            content.CopyTo(encoded, 1 + lengthBytes.Length);
            writer.WriteEncodedValue(encoded);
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

        private static byte[] ReadExplicitOctetString(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));
            byte[] value = inner.ReadOctetString();
            inner.ThrowIfNotEmpty();
            return value;
        }

        private static DateTimeOffset ReadExplicitTime(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));
            DateTimeOffset value = inner.ReadGeneralizedTime();
            inner.ThrowIfNotEmpty();
            return value.ToUniversalTime();
        }

        private static uint ReadExplicitFlags(AsnReader sequence, int tag)
        {
            AsnReader inner = sequence.ReadSequence(Context(tag));
            byte[] bytes = inner.ReadBitString(out int _);
            inner.ThrowIfNotEmpty();
            uint flags = 0;

            for (int index = 0; index < 4; index++)
            {
                flags <<= 8;

                if (index < bytes.Length)
                {
                    flags |= bytes[index];
                }
            }

            return flags;
        }

        private static KerberosPrincipalName ReadPrincipalName(AsnReader reader)
        {
            AsnReader sequence = reader.ReadSequence();
            int nameType = ReadExplicitInt32(sequence, 0);
            AsnReader componentsOuter = sequence.ReadSequence(Context(1));
            AsnReader components = componentsOuter.ReadSequence();
            List<string> values = new List<string>();

            while (components.HasData)
            {
                values.Add(ReadKerberosString(components));
            }

            if (values.Count == 0)
            {
                throw new ProtocolEncodingException("A PrincipalName has no components.");
            }

            return new KerberosPrincipalName(nameType, values);
        }

        private static KerberosEncryptedData ReadEncryptedData(AsnReader reader)
        {
            AsnReader sequence = reader.ReadSequence();
            KerberosEncryptedData data = new KerberosEncryptedData
            {
                EncryptionType = ReadExplicitInt32(sequence, 0)
            };

            if (HasTag(sequence, 1))
            {
                data.KeyVersionNumber = ReadExplicitUInt32(sequence, 1);
            }

            data.Cipher = ReadExplicitOctetString(sequence, 2);
            return data;
        }

        private static KerberosKey ReadEncryptionKey(AsnReader reader)
        {
            AsnReader sequence = reader.ReadSequence();
            int keyType = ReadExplicitInt32(sequence, 0);
            byte[] value = ReadExplicitOctetString(sequence, 1);
            KerberosEncryptionType type = (KerberosEncryptionType)keyType;

            if (KerberosCryptography.IsSupported(type) && value.Length != KerberosCryptography.GetKeyLength(type))
            {
                throw new ProtocolEncodingException("A " + type + " key has " + value.Length + " bytes.");
            }

            return new KerberosKey(type, value);
        }

        private static IReadOnlyList<KerberosAuthorizationData> ReadAuthorizationData(AsnReader reader)
        {
            AsnReader sequence = reader.ReadSequence();
            List<KerberosAuthorizationData> elements = new List<KerberosAuthorizationData>();

            while (sequence.HasData)
            {
                AsnReader element = sequence.ReadSequence();
                int type = ReadExplicitInt32(element, 0);
                byte[] data = ReadExplicitOctetString(element, 1);
                elements.Add(new KerberosAuthorizationData(type, data));
            }

            return elements;
        }
    }
}
