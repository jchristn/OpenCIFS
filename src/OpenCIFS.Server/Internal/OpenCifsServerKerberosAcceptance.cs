namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Net;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Validates a Kerberos KRB_AP_REQ for SMB session setup (RFC 4120 section 3.2.3, RFC 4121 section 4.1, [MS-KILE]
    /// 3.4.5) with keys and principal mapping from an <see cref="IOpenCifsKerberosAcceptor" />, and builds the KRB_AP_REP
    /// for mutual authentication (RFC 4120 section 3.2.4).
    /// </summary>
    /// <remarks>
    /// Failures are reported as the GSS-API error [MS-SMB2] 3.3.5.5.3 asks the server to return: a token that does not
    /// decode is GSS_S_DEFECTIVE_TOKEN, sent as <c>SEC_E_INVALID_TOKEN</c>; no usable service key (none for the
    /// principal, kvno, or encryption type, or an encryption type that is not implemented or not enabled) is
    /// GSS_S_NO_CRED, sent as <c>SEC_E_NO_CREDENTIALS</c>; every other failure (a key that does not decrypt the ticket,
    /// clock skew, a replay, an expired or not yet valid ticket, a client name mismatch, a refused principal) is
    /// GSS_S_FAILURE, sent as <c>STATUS_LOGON_FAILURE</c>.
    /// </remarks>
    internal static class OpenCifsServerKerberosAcceptance
    {
        private const int KeyUsageTicket = 2;
        private const int KeyUsageAuthenticator = 11;
        private const int KeyUsageApReply = 12;
        private const uint TicketFlagInvalid = 0x01000000;

        internal static async Task<OpenCifsServerKerberosResult> AcceptAsync(
            ReadOnlyMemory<byte> apRequestBytes,
            OpenCifsServerOptions options,
            string? clientNetname,
            IPEndPoint? remoteEndPoint,
            IPEndPoint? localEndPoint,
            CancellationToken cancellationToken)
        {
            IOpenCifsKerberosAcceptor? acceptor = options.KerberosAcceptor;

            if (acceptor == null)
            {
                return Fail(KerberosErrorCode.NoKey, "Kerberos is not enabled: no IOpenCifsKerberosAcceptor is configured.");
            }

            KerberosApRequest request;

            try
            {
                request = KerberosMessageCodec.DecodeApRequest(apRequestBytes);
            }
            catch (ProtocolEncodingException exception)
            {
                return Fail(KerberosErrorCode.Generic, "The Kerberos AP-REQ does not decode: " + exception.Message);
            }

            KerberosTicket ticket = request.Ticket;
            KerberosPrincipalName serviceName = ticket.ServerName!;
            string service = serviceName + "@" + ticket.Realm;

            if ((request.Options & KerberosApRequest.OptionUseSessionKey) != 0)
            {
                return Fail(KerberosErrorCode.Method, "The AP-REQ for " + service + " asks for user-to-user authentication (use-session-key), which is not supported.");
            }

            KerberosEncryptionType ticketType = (KerberosEncryptionType)request.Ticket.EncryptedPart.EncryptionType;

            if (!IsEnabled(options, ticketType))
            {
                return Fail(KerberosErrorCode.EncryptionTypeNotSupported, "The ticket for " + service + " is encrypted with encryption type " + (int)ticketType + ", which is not enabled (KerberosEncryptionTypes).");
            }

            IReadOnlyList<KerberosKey> keys;

            try
            {
                keys = await acceptor.GetServiceKeysAsync(
                    new OpenCifsKerberosKeyRequest(ticket.Realm, serviceName, ticketType, ticket.EncryptedPart.KeyVersionNumber, options.ServerName, clientNetname, remoteEndPoint, localEndPoint),
                    cancellationToken).ConfigureAwait(false) ?? Array.Empty<KerberosKey>();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return Fail(KerberosErrorCode.Generic, "The Kerberos acceptor failed to return keys for " + service + ": " + exception.GetType().Name + ": " + exception.Message, NtStatus.LogonFailure);
            }

            List<KerberosKey> candidates = new List<KerberosKey>();
            bool sawType = false;

            for (int index = 0; index < keys.Count; index++)
            {
                KerberosKey key = keys[index];

                if (key == null || key.EncryptionType != ticketType)
                {
                    continue;
                }

                sawType = true;

                if (key.KeyVersionNumber.HasValue && ticket.EncryptedPart.KeyVersionNumber.HasValue && key.KeyVersionNumber.Value != ticket.EncryptedPart.KeyVersionNumber.Value)
                {
                    continue;
                }

                candidates.Add(key);
            }

            if (candidates.Count == 0)
            {
                return sawType
                    ? Fail(KerberosErrorCode.BadKeyVersion, "No " + ticketType + " key of version " + ticket.EncryptedPart.KeyVersionNumber + " is available for " + service + ".")
                    : Fail(KerberosErrorCode.NoKey, "No " + ticketType + " key is available for " + service + ".");
            }

            byte[]? ticketPlaintext = null;

            for (int index = 0; index < candidates.Count && ticketPlaintext == null; index++)
            {
                if (!KerberosCryptography.TryDecrypt(ticketType, candidates[index].KeyValue, KeyUsageTicket, ticket.EncryptedPart.Cipher, out ticketPlaintext))
                {
                    ticketPlaintext = null;
                }
            }

            if (ticketPlaintext == null)
            {
                return Fail(KerberosErrorCode.Modified, "The ticket for " + service + " does not decrypt with any " + ticketType + " key the acceptor returned (KRB_AP_ERR_MODIFIED).");
            }

            KerberosEncTicketPart ticketPart;

            try
            {
                ticketPart = KerberosMessageCodec.DecodeEncTicketPart(ticketPlaintext);
            }
            catch (ProtocolEncodingException exception)
            {
                return Fail(KerberosErrorCode.Generic, "The decrypted ticket for " + service + " is not an EncTicketPart: " + exception.Message, NtStatus.LogonFailure);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ticketPlaintext);
            }

            KerberosKey sessionKey = ticketPart.SessionKey!;

            if (!IsEnabled(options, sessionKey.EncryptionType))
            {
                return Fail(KerberosErrorCode.EncryptionTypeNotSupported, "The ticket session key for " + service + " has encryption type " + (int)sessionKey.EncryptionType + ", which is not enabled (KerberosEncryptionTypes).");
            }

            if (request.Authenticator.EncryptionType != (int)sessionKey.EncryptionType ||
                !KerberosCryptography.TryDecrypt(sessionKey.EncryptionType, sessionKey.KeyValue, KeyUsageAuthenticator, request.Authenticator.Cipher, out byte[]? authenticatorPlaintext) ||
                authenticatorPlaintext == null)
            {
                return Fail(KerberosErrorCode.Modified, "The authenticator for " + service + " does not decrypt with the ticket session key (KRB_AP_ERR_MODIFIED).", NtStatus.LogonFailure);
            }

            KerberosAuthenticator authenticator;

            try
            {
                authenticator = KerberosMessageCodec.DecodeAuthenticator(authenticatorPlaintext);
            }
            catch (ProtocolEncodingException exception)
            {
                return Fail(KerberosErrorCode.Generic, "The decrypted authenticator for " + service + " is not an Authenticator: " + exception.Message, NtStatus.LogonFailure);
            }

            string client = ticketPart.ClientName + "@" + ticketPart.ClientRealm;

            // RFC 4120 section 3.2.3: the authenticator's client must be the ticket's client.
            if (!string.Equals(authenticator.ClientRealm, ticketPart.ClientRealm, StringComparison.Ordinal) ||
                !ticketPart.ClientName!.ComponentsEqual(authenticator.ClientName))
            {
                return Fail(KerberosErrorCode.BadMatch, "The authenticator names " + authenticator.ClientName + "@" + authenticator.ClientRealm + " but the ticket was issued to " + client + " (KRB_AP_ERR_BADMATCH).");
            }

            if ((ticketPart.Flags & TicketFlagInvalid) != 0)
            {
                return Fail(KerberosErrorCode.TicketNotYetValid, "The ticket of " + client + " for " + service + " has the INVALID flag (KRB_AP_ERR_TKT_NYV).");
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            TimeSpan skew = options.KerberosMaximumClockSkew;
            DateTimeOffset clientTime = authenticator.ClientTime.AddTicks(authenticator.Microseconds * 10L);

            if (clientTime > now + skew || clientTime < now - skew)
            {
                return Fail(KerberosErrorCode.Skew, "The authenticator of " + client + " carries time " + clientTime.ToString("u", CultureInfo.InvariantCulture) + ", more than " + skew + " from the server time " + now.ToString("u", CultureInfo.InvariantCulture) + " (KRB_AP_ERR_SKEW).");
            }

            DateTimeOffset startTime = ticketPart.StartTime ?? ticketPart.AuthTime;

            if (startTime - skew > now)
            {
                return Fail(KerberosErrorCode.TicketNotYetValid, "The ticket of " + client + " for " + service + " starts at " + startTime.ToString("u", CultureInfo.InvariantCulture) + " (KRB_AP_ERR_TKT_NYV).");
            }

            if (now - skew > ticketPart.EndTime)
            {
                return Fail(KerberosErrorCode.TicketExpired, "The ticket of " + client + " for " + service + " expired at " + ticketPart.EndTime.ToString("u", CultureInfo.InvariantCulture) + " (KRB_AP_ERR_TKT_EXPIRED).");
            }

            uint contextFlags = 0;

            if (authenticator.ChecksumType.HasValue)
            {
                // RFC 4121 section 4.1.1: the GSS-API mechanism carries its flags in a checksum of type 0x8003.
                if (authenticator.ChecksumType.Value != KerberosGssChecksum.ChecksumType || authenticator.Checksum == null)
                {
                    return Fail(KerberosErrorCode.InappropriateChecksum, "The authenticator of " + client + " carries checksum type " + authenticator.ChecksumType.Value + ", not the GSS-API checksum 0x8003 (KRB_AP_ERR_INAPP_CKSUM).");
                }

                try
                {
                    contextFlags = KerberosGssChecksum.Decode(authenticator.Checksum).Flags;
                }
                catch (ProtocolEncodingException exception)
                {
                    return Fail(KerberosErrorCode.InappropriateChecksum, "The GSS-API checksum of " + client + " is malformed: " + exception.Message);
                }
            }

            // RFC 4120 section 3.2.3: an authenticator already seen within the skew window is a replay.
            string replayKey = ComputeReplayKey(service, client, authenticator, request.Authenticator.Cipher);
            bool fresh;

            try
            {
                fresh = await options.KerberosReplayCache.TryAddAsync(replayKey, clientTime + skew, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return Fail(KerberosErrorCode.Generic, "The Kerberos replay cache failed: " + exception.GetType().Name + ": " + exception.Message, NtStatus.LogonFailure);
            }

            if (!fresh)
            {
                return Fail(KerberosErrorCode.Replay, "The authenticator of " + client + " for " + service + " was already used (KRB_AP_ERR_REPEAT).");
            }

            OpenCifsKerberosPrincipalContext principalContext = new OpenCifsKerberosPrincipalContext(
                ticketPart.ClientRealm,
                ticketPart.ClientName,
                ticket.Realm,
                serviceName,
                ticketPart.AuthTime,
                ticketPart.EndTime,
                ticketPart.Flags,
                ticketPart.AuthorizationData,
                remoteEndPoint,
                localEndPoint,
                clientNetname);
            OpenCifsKerberosPrincipalMapping? mapping;

            try
            {
                mapping = await acceptor.MapPrincipalAsync(principalContext, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return Fail(KerberosErrorCode.Generic, "The Kerberos acceptor failed to map " + client + ": " + exception.GetType().Name + ": " + exception.Message, NtStatus.LogonFailure);
            }

            if (mapping == null)
            {
                return Fail(KerberosErrorCode.Generic, "The Kerberos acceptor refused the principal " + client + ".", NtStatus.LogonFailure);
            }

            bool mutual = (request.Options & KerberosApRequest.OptionMutualRequired) != 0 || (contextFlags & KerberosGssChecksum.FlagMutual) != 0;
            byte[]? apReply = null;

            if (mutual)
            {
                // RFC 4120 section 3.2.4: the AP-REP echoes ctime and cusec, encrypted in the ticket session key. No
                // acceptor subkey is sent, so the GSS key stays the initiator's subkey (RFC 4121 section 2), which is
                // also the key the Linux cifs.upcall hands the kernel without reading the AP-REP.
                KerberosEncApRepPart replyPart = new KerberosEncApRepPart
                {
                    ClientTime = authenticator.ClientTime,
                    Microseconds = authenticator.Microseconds,
                    SequenceNumber = (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue) & 0x3FFFFFFF
                };
                KerberosApReply reply = new KerberosApReply
                {
                    EncryptedPart = new KerberosEncryptedData
                    {
                        EncryptionType = (int)sessionKey.EncryptionType,
                        Cipher = KerberosCryptography.Encrypt(sessionKey.EncryptionType, sessionKey.KeyValue, KeyUsageApReply, KerberosMessageCodec.EncodeEncApRepPart(replyPart))
                    }
                };
                apReply = KerberosMessageCodec.EncodeApReply(reply);
            }

            KerberosKey contextKey = authenticator.Subkey ?? sessionKey;
            return new OpenCifsServerKerberosResult
            {
                Status = NtStatus.Success,
                ErrorCode = KerberosErrorCode.None,
                Diagnostic = "Kerberos authenticated " + client + " for " + service + " (ticket " + ticketType + ", session key " + sessionKey.EncryptionType + (authenticator.Subkey != null ? ", initiator subkey" : string.Empty) + (mutual ? ", mutual" : string.Empty) + ").",
                SessionKey = contextKey.KeyValue.ToArray(),
                ApReply = apReply,
                Mapping = mapping,
                ClientPrincipal = client,
                ContextFlags = contextFlags
            };
        }

        /// <summary>
        /// The NTSTATUS [MS-SMB2] 3.3.5.5.3 returns for a Kerberos error; see the class remarks.
        /// </summary>
        internal static NtStatus MapStatus(KerberosErrorCode errorCode)
        {
            switch (errorCode)
            {
                case KerberosErrorCode.None:
                    return NtStatus.Success;
                case KerberosErrorCode.Generic:
                case KerberosErrorCode.BadVersion:
                case KerberosErrorCode.MessageType:
                    return NtStatus.SecInvalidToken;
                case KerberosErrorCode.EncryptionTypeNotSupported:
                case KerberosErrorCode.NoKey:
                case KerberosErrorCode.BadKeyVersion:
                    return NtStatus.SecNoCredentials;
                default:
                    return NtStatus.LogonFailure;
            }
        }

        private static bool IsEnabled(OpenCifsServerOptions options, KerberosEncryptionType encryptionType)
        {
            if (!KerberosCryptography.IsSupported(encryptionType))
            {
                return false;
            }

            IReadOnlyList<KerberosEncryptionType> enabled = options.KerberosEncryptionTypes;

            for (int index = 0; index < enabled.Count; index++)
            {
                if (enabled[index] == encryptionType)
                {
                    return true;
                }
            }

            return false;
        }

        private static string ComputeReplayKey(string service, string client, KerberosAuthenticator authenticator, byte[] authenticatorCipher)
        {
            byte[] prefix = Encoding.UTF8.GetBytes(service + "\n" + client + "\n" + authenticator.ClientTime.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) + "." + authenticator.Microseconds.ToString(CultureInfo.InvariantCulture) + "\n");
            byte[] input = new byte[prefix.Length + authenticatorCipher.Length];
            prefix.CopyTo(input, 0);
            authenticatorCipher.CopyTo(input, prefix.Length);
            return Convert.ToHexString(SHA256.HashData(input));
        }

        private static OpenCifsServerKerberosResult Fail(KerberosErrorCode errorCode, string diagnostic, NtStatus? status = null)
        {
            return new OpenCifsServerKerberosResult
            {
                ErrorCode = errorCode,
                Status = status ?? MapStatus(errorCode),
                Diagnostic = diagnostic
            };
        }
    }
}
