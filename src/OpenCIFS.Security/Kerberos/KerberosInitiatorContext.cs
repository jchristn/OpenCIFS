namespace OpenCIFS.Security
{
    using System;
    using System.Buffers.Binary;
    using System.Security.Cryptography;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Initiator side of one Kerberos V5 GSS-API context establishment (RFC 4121 section 4.1, RFC 4120 section 3.2):
    /// builds the AP-REQ from a service ticket the caller already holds and verifies the acceptor's AP-REP. The ticket
    /// comes from a credential cache or another Kerberos client (see <see cref="KerberosCredentialCache" />); this type
    /// does not talk to a KDC.
    /// </summary>
    /// <remarks>
    /// The authenticator carries a fresh random subkey of the ticket session key's encryption type, a random sequence
    /// number, and the 0x8003 GSS checksum (RFC 4121 section 4.1.1) with zero channel bindings. Instances are not thread
    /// safe and serve one context.
    /// </remarks>
    public sealed class KerberosInitiatorContext
    {
        private const int AuthenticatorKeyUsage = 11;
        private const int ApReplyKeyUsage = 12;

        private KerberosInitiatorContext(KerberosCredential credential, KerberosAuthenticator authenticator, byte[] apRequest, bool mutualRequested)
        {
            Credential = credential;
            _Authenticator = authenticator;
            _ApRequest = apRequest;
            MutualRequested = mutualRequested;
        }

        /// <summary>
        /// Service ticket credential the context uses.
        /// </summary>
        public KerberosCredential Credential { get; }

        /// <summary>
        /// Whether mutual authentication was requested (the AP-REQ mutual-required option and the GSS mutual flag).
        /// </summary>
        public bool MutualRequested { get; }

        /// <summary>
        /// DER-encoded AP-REQ (without the GSS-API framing).
        /// </summary>
        public ReadOnlySpan<byte> ApRequest => _ApRequest;

        /// <summary>
        /// Initiator subkey sent in the authenticator.
        /// </summary>
        public KerberosKey Subkey => _Authenticator.Subkey!;

        /// <summary>
        /// Whether <see cref="VerifyApReply(ReadOnlyMemory{byte})" /> accepted an AP-REP.
        /// </summary>
        public bool IsComplete { get; private set; }

        /// <summary>
        /// Build an initiator context and its AP-REQ.
        /// </summary>
        /// <param name="credential">Service ticket credential.</param>
        /// <param name="requestMutualAuthentication">Request an AP-REP. Default: <c>true</c>.</param>
        /// <param name="clientTime">Authenticator client time. Default: the current UTC time.</param>
        /// <returns>The context.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="credential" /> is null.</exception>
        /// <exception cref="NotSupportedException">The ticket session key's encryption type is not implemented.</exception>
        /// <exception cref="ProtocolEncodingException">The credential's ticket cannot be decoded.</exception>
        public static KerberosInitiatorContext Create(KerberosCredential credential, bool requestMutualAuthentication = true, DateTimeOffset? clientTime = null)
        {
            if (credential == null)
            {
                throw new ArgumentNullException(nameof(credential), "Credential cannot be null.");
            }

            KerberosEncryptionType sessionKeyType = credential.SessionKey.EncryptionType;

            if (!KerberosCryptography.IsSupported(sessionKeyType))
            {
                throw new NotSupportedException("The ticket session key type " + sessionKeyType + " is not implemented.");
            }

            DateTimeOffset now = clientTime ?? DateTimeOffset.UtcNow;
            long ticks = now.UtcTicks % TimeSpan.TicksPerSecond;
            KerberosGssChecksum gssChecksum = new KerberosGssChecksum
            {
                Flags = KerberosGssChecksum.FlagIntegrity | KerberosGssChecksum.FlagConfidentiality |
                    (requestMutualAuthentication ? KerberosGssChecksum.FlagMutual : 0)
            };
            KerberosAuthenticator authenticator = new KerberosAuthenticator
            {
                ClientRealm = credential.ClientRealm,
                ClientName = credential.ClientName,
                ChecksumType = KerberosGssChecksum.ChecksumType,
                Checksum = gssChecksum.Encode(),
                ClientTime = new DateTimeOffset(now.UtcTicks - ticks, TimeSpan.Zero),
                Microseconds = (int)(ticks / 10),
                Subkey = new KerberosKey(sessionKeyType, KerberosCryptography.GenerateRandomKey(sessionKeyType)),
                SequenceNumber = BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(4)) & 0x3FFFFFFF
            };
            byte[] encodedAuthenticator = KerberosMessageCodec.EncodeAuthenticator(authenticator);
            byte[] sessionKey = credential.SessionKey.CopyKeyValue();
            byte[] encryptedAuthenticator;

            try
            {
                encryptedAuthenticator = KerberosCryptography.Encrypt(sessionKeyType, sessionKey, AuthenticatorKeyUsage, encodedAuthenticator);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionKey);
            }

            KerberosApRequest request = new KerberosApRequest
            {
                Options = requestMutualAuthentication ? KerberosApRequest.OptionMutualRequired : 0,
                Ticket = KerberosMessageCodec.DecodeTicket(credential.CopyTicket()),
                Authenticator = new KerberosEncryptedData
                {
                    EncryptionType = (int)sessionKeyType,
                    Cipher = encryptedAuthenticator
                }
            };
            return new KerberosInitiatorContext(credential, authenticator, KerberosMessageCodec.EncodeApRequest(request), requestMutualAuthentication);
        }

        /// <summary>
        /// The AP-REQ wrapped as a Kerberos V5 initial context token (RFC 4121 section 4.1, TOK_ID 01 00).
        /// </summary>
        /// <param name="mechanismOid">Mechanism OID for the framing. Default: the standard Kerberos V5 OID.</param>
        /// <returns>Token bytes.</returns>
        public byte[] GetInitialContextToken(string mechanismOid = SpnegoMechanismOid.Kerberos)
        {
            return KerberosGssToken.Wrap(KerberosGssToken.TokenIdApRequest, _ApRequest, mechanismOid);
        }

        /// <summary>
        /// The GSS-API session key when no AP-REP is verified: the initiator subkey (RFC 4121 section 2).
        /// </summary>
        /// <returns>A copy of the key bytes.</returns>
        public byte[] GetSessionKey()
        {
            return (_AcceptorSubkey ?? _Authenticator.Subkey!).CopyKeyValue();
        }

        /// <summary>
        /// Verify the acceptor's AP-REP (RFC 4120 section 3.2.5): decrypt it with the ticket session key (key usage 12)
        /// and check that ctime and cusec echo the authenticator. Accepts the GSS-API framed token (TOK_ID 02 00) or a
        /// bare AP-REP.
        /// </summary>
        /// <param name="token">AP-REP token.</param>
        /// <returns>A copy of the GSS-API session key: the acceptor subkey when the AP-REP carries one, else the initiator
        /// subkey.</returns>
        /// <exception cref="ProtocolEncodingException">The token is not a valid AP-REP or does not match the
        /// authenticator.</exception>
        public byte[] VerifyApReply(ReadOnlyMemory<byte> token)
        {
            ReadOnlyMemory<byte> message = token;

            if (token.Length > 0 && token.Span[0] == 0x60)
            {
                KerberosGssToken.Unwrap(token, out string _, out ushort tokenId, out message);

                if (tokenId != KerberosGssToken.TokenIdApReply)
                {
                    throw new ProtocolEncodingException("The acceptor answered with Kerberos token 0x" + tokenId.ToString("X4") + ", not an AP-REP.");
                }
            }

            KerberosApReply reply = KerberosMessageCodec.DecodeApReply(message);
            KerberosEncryptionType type = Credential.SessionKey.EncryptionType;

            if (reply.EncryptedPart.EncryptionType != (int)type)
            {
                throw new ProtocolEncodingException("The AP-REP is encrypted with type " + reply.EncryptedPart.EncryptionType + ", not the ticket session key type.");
            }

            byte[] sessionKey = Credential.SessionKey.CopyKeyValue();
            byte[]? plaintext;

            try
            {
                if (!KerberosCryptography.TryDecrypt(type, sessionKey, ApReplyKeyUsage, reply.EncryptedPart.Cipher, out plaintext) || plaintext == null)
                {
                    throw new ProtocolEncodingException("The AP-REP does not decrypt with the ticket session key (KRB_AP_ERR_MODIFIED).");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionKey);
            }

            KerberosEncApRepPart part = KerberosMessageCodec.DecodeEncApRepPart(plaintext);

            if (part.ClientTime != _Authenticator.ClientTime || part.Microseconds != _Authenticator.Microseconds)
            {
                throw new ProtocolEncodingException("The AP-REP ctime and cusec do not match the authenticator (RFC 4120 section 3.2.5).");
            }

            _AcceptorSubkey = part.Subkey;
            IsComplete = true;
            return GetSessionKey();
        }

        private readonly KerberosAuthenticator _Authenticator;
        private readonly byte[] _ApRequest;
        private KerberosKey? _AcceptorSubkey;
    }
}
