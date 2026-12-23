namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    public sealed partial class OpenCifsServerHost
    {
        /// <summary>
        /// Local endpoint of the connection this host serves, reported to the Kerberos acceptor.
        /// </summary>
        internal IPEndPoint? LocalEndPoint { get; set; }

        /// <summary>
        /// SPNEGO mechanisms the server accepts, in server preference order: the Microsoft and standard Kerberos OIDs
        /// when <see cref="OpenCifsServerOptions.KerberosAcceptor" /> is set, then NTLM unless the server is Kerberos only.
        /// </summary>
        private string[] GetSupportedSpnegoMechanisms()
        {
            bool kerberos = Options.KerberosAcceptor != null;
            bool ntlm = Options.AuthenticationMechanism == OpenCifsAuthenticationMechanism.Ntlm;
            List<string> mechanisms = new List<string>(3);

            if (kerberos)
            {
                mechanisms.Add(SpnegoMechanismOid.MicrosoftKerberos);
                mechanisms.Add(SpnegoMechanismOid.Kerberos);
            }

            if (ntlm)
            {
                mechanisms.Add(SpnegoMechanismOid.Ntlm);
            }

            return mechanisms.ToArray();
        }

        /// <summary>
        /// The NEGOTIATE response security buffer ([MS-SMB2] 3.3.5.4): with Kerberos enabled, a SPNEGO NegTokenInit2 that
        /// lists Kerberos and NTLM ([MS-SPNG] 3.2.5.2); otherwise empty, which tells the client to start with its own
        /// default mechanism ([MS-SMB2] 2.2.4).
        /// </summary>
        private byte[] CreateNegotiateSecurityBuffer()
        {
            if (Options.KerberosAcceptor == null)
            {
                return Array.Empty<byte>();
            }

            return SpnegoTokenCodec.EncodeNegTokenInit2(GetSupportedSpnegoMechanisms());
        }

        private static bool TryUnwrapKerberosToken(ReadOnlyMemory<byte> token, out string? mechanismOid, out ushort tokenId, out ReadOnlyMemory<byte> message)
        {
            mechanismOid = null;
            tokenId = 0;
            message = ReadOnlyMemory<byte>.Empty;

            if (token.Length == 0 || token.Span[0] != 0x60)
            {
                return false;
            }

            try
            {
                KerberosGssToken.Unwrap(token, out string oid, out tokenId, out message);

                if (!KerberosGssToken.IsKerberosOid(oid))
                {
                    return false;
                }

                mechanismOid = oid;
                return true;
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }
        }

        /// <summary>
        /// Find the Kerberos AP-REQ a SESSION_SETUP carries, if any: a raw Kerberos initial context token, the optimistic
        /// mechToken of a SPNEGO NegTokenInit whose first mechanism is Kerberos, or the responseToken of a negTokenResp.
        /// </summary>
        private static byte[]? FindKerberosApRequest(ReadOnlyMemory<byte> securityBuffer)
        {
            if (securityBuffer.Length == 0)
            {
                return null;
            }

            if (TryUnwrapKerberosToken(securityBuffer, out string? _, out ushort rawTokenId, out ReadOnlyMemory<byte> rawMessage))
            {
                return rawTokenId == KerberosGssToken.TokenIdApRequest ? rawMessage.ToArray() : null;
            }

            byte[]? mechanismToken = null;

            if (securityBuffer.Span[0] == 0x60)
            {
                try
                {
                    SpnegoNegTokenInit init = SpnegoTokenCodec.DecodeNegTokenInit(securityBuffer);

                    if (OpenCifsAuthenticationMechanismCatalog.IsKerberosMechanismOid(init.MechanismTypes[0]))
                    {
                        mechanismToken = init.MechanismToken;
                    }
                }
                catch (ProtocolEncodingException)
                {
                    return null;
                }
            }
            else if (securityBuffer.Span[0] == 0xA1)
            {
                try
                {
                    mechanismToken = SpnegoTokenCodec.DecodeNegTokenResp(securityBuffer).ResponseToken;
                }
                catch (ProtocolEncodingException)
                {
                    return null;
                }
            }

            if (mechanismToken != null &&
                TryUnwrapKerberosToken(mechanismToken, out string? _, out ushort tokenId, out ReadOnlyMemory<byte> message) &&
                tokenId == KerberosGssToken.TokenIdApRequest)
            {
                return message.ToArray();
            }

            return null;
        }

        /// <summary>
        /// Run the asynchronous part of Kerberos session setup (host key lookup, replay cache, principal mapping) before
        /// the session setup is dispatched; <see cref="HandleSessionSetup" /> then uses the result.
        /// </summary>
        /// <param name="securityBuffer">Security buffer of the request.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        internal async Task PrepareKerberosSessionSetupAsync(ReadOnlyMemory<byte> securityBuffer, CancellationToken cancellationToken)
        {
            if (Options.KerberosAcceptor == null)
            {
                return;
            }

            byte[]? apRequest = FindKerberosApRequest(securityBuffer);

            if (apRequest == null)
            {
                return;
            }

            OpenCifsServerKerberosResult result = await OpenCifsServerKerberosAcceptance.AcceptAsync(
                apRequest,
                Options,
                _ReceivedClientNetname,
                RemoteEndPoint,
                LocalEndPoint,
                cancellationToken).ConfigureAwait(false);
            RequestContext context = CurrentRequest;

            lock (context.PrefetchedKerberos)
            {
                context.PrefetchedKerberos[GetKerberosLookupKey(apRequest)] = result;
            }
        }

        private OpenCifsServerKerberosResult AcceptKerberosApRequest(byte[] apRequest)
        {
            RequestContext context = CurrentRequest;
            string key = GetKerberosLookupKey(apRequest);

            lock (context.PrefetchedKerberos)
            {
                if (context.PrefetchedKerberos.Remove(key, out OpenCifsServerKerberosResult? prefetched))
                {
                    return prefetched;
                }
            }

            // Direct host callers that bypass the direct-TCP dispatch validate synchronously here.
            return OpenCifsServerKerberosAcceptance.AcceptAsync(apRequest, Options, _ReceivedClientNetname, RemoteEndPoint, LocalEndPoint, CancellationToken.None)
                .GetAwaiter()
                .GetResult();
        }

        private static string GetKerberosLookupKey(byte[] apRequest)
        {
            return Convert.ToHexString(SHA256.HashData(apRequest));
        }

        /// <summary>
        /// First leg of a Kerberos exchange ([MS-SMB2] 3.3.5.5.1, 3.3.5.5.3): with an AP-REQ (raw, or the optimistic
        /// SPNEGO mechToken) the session is authenticated at once; without one the server selects Kerberos in a
        /// negTokenResp and the AP-REQ follows in the next leg ([RFC4178] 3.2).
        /// </summary>
        private OpenCifsServerSessionSetupResult BeginKerberosSessionSetup(Smb2SessionSetupRequest request, InitialSessionSetupToken initialToken, ServerSessionRecord? reauthenticationTarget)
        {
            CurrentRequest.BeginMechanismName = GetAuthMechanismName(initialToken.Flavor);
            ServerSessionRecord sessionRecord = new ServerSessionRecord
            {
                SessionSetupFlavor = initialToken.Flavor,
                SpnegoMechanismTypes = initialToken.SpnegoInitToken == null
                    ? null
                    : (string[])initialToken.SpnegoInitToken.MechanismTypes.Clone(),
                SelectedMechanismOid = initialToken.SelectedMechanismOid,
                AwaitingKerberosApRequest = initialToken.KerberosApRequest == null
            };
            ulong assignedSessionId = RegisterSessionSetupRecord(sessionRecord, reauthenticationTarget);

            if (initialToken.KerberosApRequest != null)
            {
                return CompleteKerberosSessionSetup(assignedSessionId, request, sessionRecord, initialToken.KerberosApRequest);
            }

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = Smb2SessionFlags.None,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    NegotiationState = SpnegoNegState.AcceptIncomplete,
                    SupportedMechanism = initialToken.SelectedMechanismOid
                })
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            return CreateSessionSetupResult(NtStatus.MoreProcessingRequired, assignedSessionId, response);
        }

        /// <summary>
        /// The leg after <see cref="BeginKerberosSessionSetup" /> selected Kerberos without an AP-REQ: a negTokenResp whose
        /// responseToken is the AP-REQ.
        /// </summary>
        private OpenCifsServerSessionSetupResult ContinueKerberosSessionSetup(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            byte[]? responseToken;

            try
            {
                responseToken = SpnegoTokenCodec.DecodeNegTokenResp(request.SecurityBuffer).ResponseToken;
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.SecInvalidToken, "Kerberos session setup failed with SEC_E_INVALID_TOKEN: the negTokenResp was malformed.");
            }

            if (responseToken == null ||
                !TryUnwrapKerberosToken(responseToken, out string? _, out ushort tokenId, out ReadOnlyMemory<byte> message) ||
                tokenId != KerberosGssToken.TokenIdApRequest)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.SecInvalidToken, "Kerberos session setup failed with SEC_E_INVALID_TOKEN: the negTokenResp did not carry a Kerberos AP-REQ.");
            }

            sessionRecord.AwaitingKerberosApRequest = false;
            return CompleteKerberosSessionSetup(sessionId, request, sessionRecord, message.ToArray());
        }

        private OpenCifsServerSessionSetupResult CompleteKerberosSessionSetup(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord, byte[] apRequest)
        {
            OpenCifsServerKerberosResult result = AcceptKerberosApRequest(apRequest);

            if (!result.IsSuccess || result.Mapping == null || result.SessionKey == null)
            {
                return FailSessionSetup(
                    sessionId,
                    sessionRecord,
                    result.Status,
                    "Kerberos session setup failed with " + FormatStatus(result.Status) + " (" + result.ErrorCode + "): " + result.Diagnostic);
            }

            WriteDiagnostic(result.Diagnostic);
            sessionRecord.IsGuest = false;
            sessionRecord.IsAnonymous = false;
            sessionRecord.Principal = result.Mapping.Principal;
            bool isSpnego = sessionRecord.SessionSetupFlavor == SessionSetupFlavor.SpnegoKerberos;
            byte[]? replyToken = result.ApReply == null
                ? null
                : KerberosGssToken.Wrap(KerberosGssToken.TokenIdApReply, result.ApReply, SpnegoMechanismOid.Kerberos);
            return FinishSessionSetup(
                sessionId,
                request,
                sessionRecord,
                result.Mapping.UserName,
                result.Mapping.UserDomain,
                string.Empty,
                result.SessionKey,
                result.SessionKey,
                mechanismListMic: null,
                encodeSpnegoResponse: isSpnego,
                spnegoMechanismOid: sessionRecord.SelectedMechanismOid ?? SpnegoMechanismOid.Kerberos,
                finalResponseToken: replyToken);
        }

        private static string FormatStatus(NtStatus status)
        {
            switch (status)
            {
                case NtStatus.SecInvalidToken:
                    return "SEC_E_INVALID_TOKEN";
                case NtStatus.SecNoCredentials:
                    return "SEC_E_NO_CREDENTIALS";
                case NtStatus.LogonFailure:
                    return "STATUS_LOGON_FAILURE";
                default:
                    return status.ToString();
            }
        }
    }
}
