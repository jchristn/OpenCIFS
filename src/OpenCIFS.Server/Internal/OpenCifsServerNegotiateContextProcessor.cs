namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Validates an SMB 3.1.1 NEGOTIATE request's context list and builds the response context list exactly as
    /// [MS-SMB2] 3.3.5.4 prescribes. Stateless and thread safe.
    /// </summary>
    /// <remarks>
    /// The server supports SHA-512 preauthentication integrity, the four AES ciphers, and the three signing algorithms.
    /// It does not implement compression, RDMA transforms, or transport-level security, so those contexts are ignored
    /// (no response context) as the specification requires when <c>IsCompressionSupported</c>,
    /// <c>IsRDMATransformSupported</c>, and <c>IsTransportCapabilitiesSupported</c> are <c>FALSE</c>; duplicate
    /// compression and RDMA contexts are still rejected because that check precedes the support check.
    /// </remarks>
    internal static class OpenCifsServerNegotiateContextProcessor
    {
        private const int SaltLength = 32;

        internal static OpenCifsServerNegotiateContextResult Process(Smb2NegotiateRequest request, IReadOnlyList<SmbCipherAlgorithmId> serverCiphers, IReadOnlyList<SigningAlgorithmId> serverSigningAlgorithms)
        {
            OpenCifsServerNegotiateContextResult result = new OpenCifsServerNegotiateContextResult();
            Smb2NegotiateContextEntry[] entries;

            try
            {
                entries = request.DecodeNegotiateContextEntries();
            }
            catch (ProtocolEncodingException exception)
            {
                return Fail(result, NtStatus.InvalidParameter, exception.Message);
            }

            int preauthCount = 0;
            int encryptionCount = 0;
            int compressionCount = 0;
            int rdmaCount = 0;
            int signingCount = 0;

            for (int index = 0; index < entries.Length; index++)
            {
                switch (entries[index].ContextType)
                {
                    case Smb2NegotiateContextType.PreauthIntegrityCapabilities:
                        preauthCount++;
                        break;
                    case Smb2NegotiateContextType.EncryptionCapabilities:
                        encryptionCount++;
                        break;
                    case Smb2NegotiateContextType.CompressionCapabilities:
                        compressionCount++;
                        break;
                    case Smb2NegotiateContextType.RdmaTransformCapabilities:
                        rdmaCount++;
                        break;
                    case Smb2NegotiateContextType.SigningCapabilities:
                        signingCount++;
                        break;
                    default:
                        break;
                }
            }

            if (preauthCount != 1)
            {
                return Fail(result, NtStatus.InvalidParameter, "The negotiate request must carry exactly one SMB2_PREAUTH_INTEGRITY_CAPABILITIES context.");
            }

            if (encryptionCount > 1 || compressionCount > 1 || rdmaCount > 1 || signingCount > 1)
            {
                return Fail(result, NtStatus.InvalidParameter, "The negotiate request carries a duplicate negotiate context.");
            }

            EncryptionCapabilities? clientEncryption = null;
            SigningCapabilities? clientSigning = null;
            bool sawSha512 = false;

            for (int index = 0; index < entries.Length; index++)
            {
                Smb2NegotiateContextEntry entry = entries[index];

                try
                {
                    switch (entry.ContextType)
                    {
                        case Smb2NegotiateContextType.PreauthIntegrityCapabilities:
                            PreauthIntegrityCapabilities preauth = PreauthIntegrityCapabilities.ReadFrom(entry.Payload);
                            sawSha512 = Array.IndexOf(preauth.HashAlgorithms, HashAlgorithmId.Sha512) >= 0;
                            break;
                        case Smb2NegotiateContextType.EncryptionCapabilities:
                            clientEncryption = EncryptionCapabilities.ReadFrom(entry.Payload);
                            break;
                        case Smb2NegotiateContextType.SigningCapabilities:
                            clientSigning = SigningCapabilities.ReadFrom(entry.Payload);
                            break;
                        case Smb2NegotiateContextType.Netname:
                            result.ClientNetname = TryReadNetname(entry.Payload);
                            break;
                        default:
                            break;
                    }
                }
                catch (ProtocolEncodingException exception)
                {
                    return Fail(result, NtStatus.InvalidParameter, exception.Message);
                }
                catch (ArgumentException exception)
                {
                    return Fail(result, NtStatus.InvalidParameter, exception.Message);
                }
            }

            if (!sawSha512)
            {
                return Fail(result, NtStatus.SmbNoPreauthIntegrityHashOverlap, "The client offered no preauthentication integrity hash algorithm the server supports.");
            }

            result.PreauthHashAlgorithm = HashAlgorithmId.Sha512;
            byte[] salt = new byte[SaltLength];
            RandomNumberGenerator.Fill(salt);
            result.ResponseEntries.Add(new Smb2NegotiateContextEntry
            {
                ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities,
                Payload = new PreauthIntegrityCapabilities
                {
                    HashAlgorithms = new HashAlgorithmId[] { HashAlgorithmId.Sha512 },
                    Salt = salt
                }.ToByteArray()
            });

            if (clientEncryption != null)
            {
                result.Cipher = SelectFirstCommon(serverCiphers, clientEncryption.Ciphers);
                result.ResponseEntries.Add(new Smb2NegotiateContextEntry
                {
                    ContextType = Smb2NegotiateContextType.EncryptionCapabilities,
                    Payload = BuildSingleIdPayload((ushort)(result.Cipher ?? 0))
                });
            }

            if (clientSigning != null)
            {
                SigningAlgorithmId? selectedSigning = SelectFirstCommon(serverSigningAlgorithms, clientSigning.SigningAlgorithms);
                result.SigningAlgorithm = selectedSigning ?? SigningAlgorithmId.AesCmac;
                result.ResponseEntries.Add(new Smb2NegotiateContextEntry
                {
                    ContextType = Smb2NegotiateContextType.SigningCapabilities,
                    Payload = new SigningCapabilities
                    {
                        SigningAlgorithms = new SigningAlgorithmId[] { result.SigningAlgorithm }
                    }.ToByteArray()
                });
            }
            else
            {
                result.SigningAlgorithm = SigningAlgorithmId.AesCmac;
            }

            return result;
        }

        private static T? SelectFirstCommon<T>(IReadOnlyList<T> serverPreference, T[] clientOffer)
            where T : struct, Enum
        {
            for (int serverIndex = 0; serverIndex < serverPreference.Count; serverIndex++)
            {
                if (Array.IndexOf(clientOffer, serverPreference[serverIndex]) >= 0)
                {
                    return serverPreference[serverIndex];
                }
            }

            return null;
        }

        private static byte[] BuildSingleIdPayload(ushort identifier)
        {
            byte[] payload = new byte[4];
            payload[0] = 1;
            payload[1] = 0;
            payload[2] = (byte)(identifier & 0xFF);
            payload[3] = (byte)(identifier >> 8);
            return payload;
        }

        private static string? TryReadNetname(byte[] payload)
        {
            try
            {
                return NetnameNegotiateContext.ReadFrom(payload).ServerName;
            }
            catch (ProtocolEncodingException)
            {
                return null;
            }
        }

        private static OpenCifsServerNegotiateContextResult Fail(OpenCifsServerNegotiateContextResult result, NtStatus status, string reason)
        {
            result.Status = status;
            result.FailureReason = reason;
            return result;
        }
    }
}
