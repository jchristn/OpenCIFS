namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// The protocol and security parsers the server runs on received bytes, each with a valid seed: every SMB2
    /// request body (trimmed as the server trims it, decoded, validated, and its nested structures decoded: CREATE
    /// context chains, NEGOTIATE context lists, IOCTL inputs, SET_INFO buffers), SMB2 headers and compound chains,
    /// the SMB3 TRANSFORM_HEADER and decryption, the SMB1 negotiate, and NTLM and SPNEGO tokens with their AV pairs.
    /// </summary>
    internal static class HardeningCodecTargets
    {
        internal static List<HardeningCodecTarget> Create()
        {
            List<HardeningCodecTarget> targets = new List<HardeningCodecTarget>();
            Guid clientGuid = new Guid("0f6b9d38-4a3c-4f0e-8e1b-7d2c5a9e1b40");
            List<HardeningSeed> seeds = HardeningSeeds.TreeRequests(0x11, 0x22, 0x33, 0x44, clientGuid);
            seeds.Add(new HardeningSeed("negotiate-311", Smb2Command.Negotiate, HardeningSeeds.Negotiate311()));
            seeds.Add(new HardeningSeed("negotiate-legacy", Smb2Command.Negotiate, HardeningSeeds.NegotiateLegacy()));

            foreach (HardeningSeed seed in seeds)
            {
                Smb2Command command = seed.Command;
                targets.Add(new HardeningCodecTarget("body-" + seed.Name, seed.Body, body => ParseRequestBody(command, body)));
            }

            targets.Add(new HardeningCodecTarget("smb2-header", BuildMessage(Smb2Command.Echo, new byte[] { 4, 0, 0, 0 }, 0), message => Smb2Header.ReadFrom(message)));
            targets.Add(new HardeningCodecTarget("compound-chain", BuildCompound(), message => Smb2CompoundPacket.ReadFrom(message)));
            targets.Add(new HardeningCodecTarget("ntlm-negotiate", HardeningSeeds.NtlmNegotiateToken(), ParseNtlmNegotiate));
            targets.Add(new HardeningCodecTarget("ntlm-challenge", HardeningSeeds.NtlmChallengeToken(), ParseNtlmChallenge));
            targets.Add(new HardeningCodecTarget("ntlm-authenticate", HardeningSeeds.NtlmAuthenticateToken(), ParseNtlmAuthenticate));
            targets.Add(new HardeningCodecTarget("opencifs-ntlm-negotiate", new OpenCifsNtlmNegotiateToken { UserName = "user", UserDomain = "DOMAIN" }.ToByteArray(), buffer => OpenCifsNtlmNegotiateToken.ReadFrom(buffer)));
            targets.Add(new HardeningCodecTarget("opencifs-ntlm-authenticate", new OpenCifsNtlmAuthenticateToken { UserName = "user", UserDomain = "DOMAIN", NtChallengeResponse = new byte[48], LmChallengeResponse = new byte[24] }.ToByteArray(), buffer => OpenCifsNtlmAuthenticateToken.ReadFrom(buffer)));
            targets.Add(new HardeningCodecTarget("ntlmv2-client-challenge", BuildClientChallenge(), buffer => NtlmV2ClientChallenge.ReadFrom(buffer)));
            targets.Add(new HardeningCodecTarget("spnego-init", HardeningSeeds.SpnegoInit(), ParseSpnegoInit));
            targets.Add(new HardeningCodecTarget("spnego-resp", HardeningSeeds.SpnegoResp(HardeningSeeds.NtlmAuthenticateToken()), ParseSpnegoResp));
            targets.Add(new HardeningCodecTarget("smb1-negotiate", BuildSmb1Negotiate(), buffer => Smb1NegotiateRequest.ReadFrom(buffer)));
            AddTransformTargets(targets);
            return targets;
        }

        internal static void ParseRequestBody(Smb2Command command, byte[] body)
        {
            byte[] trimmed = Smb2CompoundPayloadHelper.TrimRequestPayload(command, body);

            switch (command)
            {
                case Smb2Command.Negotiate:
                    {
                        Smb2NegotiateRequest request = Smb2NegotiateRequest.ReadFrom(trimmed);
                        Smb2NegotiateRequestValidator.Validate(request);

                        foreach (Smb2NegotiateContextEntry entry in request.DecodeNegotiateContextEntries())
                        {
                            ParseNegotiateContext(entry);
                        }

                        break;
                    }

                case Smb2Command.SessionSetup:
                    {
                        Smb2SessionSetupRequest request = Smb2SessionSetupRequest.ReadFrom(trimmed);
                        Smb2SessionSetupRequestValidator.Validate(request);
                        ParseSpnegoInit(request.SecurityBuffer);
                        break;
                    }

                case Smb2Command.Logoff:
                    Smb2LogoffRequestValidator.Validate(Smb2LogoffRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.TreeConnect:
                    Smb2TreeConnectRequestValidator.Validate(Smb2TreeConnectRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.TreeDisconnect:
                    Smb2TreeDisconnectRequestValidator.Validate(Smb2TreeDisconnectRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Create:
                    {
                        Smb2CreateRequest request = Smb2CreateRequest.ReadFrom(trimmed);
                        Smb2CreateRequestValidator.Validate(request);
                        Smb2CreateRequestValidator.ValidateCreateContexts(request);

                        foreach (Smb2CreateContext context in Smb2CreateContextCodec.Decode(request.CreateContexts))
                        {
                            ParseCreateContext(context);
                        }

                        break;
                    }

                case Smb2Command.Close:
                    Smb2CloseRequestValidator.Validate(Smb2CloseRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Flush:
                    Smb2FlushRequestValidator.Validate(Smb2FlushRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Read:
                    Smb2ReadRequestValidator.Validate(Smb2ReadRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Write:
                    Smb2WriteRequestValidator.Validate(Smb2WriteRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Lock:
                    Smb2LockRequestValidator.Validate(Smb2LockRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Ioctl:
                    {
                        Smb2IoctlRequest request = Smb2IoctlRequest.ReadFrom(trimmed);
                        Smb2IoctlRequestValidator.Validate(request);

                        if (request.CtlCode == HardeningSeeds.FsctlValidateNegotiateInfo)
                        {
                            ValidateNegotiateInfoRequest.ReadFrom(request.InputBuffer);
                        }
                        else if (request.CtlCode == HardeningSeeds.FsctlDfsGetReferrals)
                        {
                            DfsReferralRequest.ReadFrom(request.InputBuffer);
                        }
                        else if (request.CtlCode == HardeningSeeds.FsctlDfsGetReferralsEx)
                        {
                            DfsReferralRequestEx.ReadFrom(request.InputBuffer);
                        }

                        break;
                    }

                case Smb2Command.Cancel:
                    Smb2CancelRequestValidator.Validate(Smb2CancelRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.Echo:
                    Smb2EchoRequestValidator.Validate(Smb2EchoRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.QueryDirectory:
                    Smb2QueryDirectoryRequestValidator.Validate(Smb2QueryDirectoryRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.ChangeNotify:
                    Smb2ChangeNotifyRequestValidator.Validate(Smb2ChangeNotifyRequest.ReadFrom(trimmed));
                    break;
                case Smb2Command.QueryInfo:
                    Smb2QueryInfoRequest.ReadFrom(trimmed);
                    break;
                case Smb2Command.SetInfo:
                    {
                        Smb2SetInfoRequest request = Smb2SetInfoRequest.ReadFrom(trimmed);

                        if (request.InfoType == Smb2InfoType.File)
                        {
                            ParseFileInformation(request.FileInfoClass, request.Buffer);
                        }

                        break;
                    }

                case Smb2Command.OplockBreak:
                    if (trimmed.Length >= 36 || (trimmed.Length >= 2 && trimmed[0] == 36))
                    {
                        Smb2LeaseBreakAcknowledgmentValidator.Validate(Smb2LeaseBreakAcknowledgment.ReadFrom(trimmed));
                    }
                    else
                    {
                        Smb2OplockBreakAcknowledgmentValidator.Validate(Smb2OplockBreakAcknowledgment.ReadFrom(trimmed));
                    }

                    break;
                default:
                    break;
            }
        }

        private static void ParseNegotiateContext(Smb2NegotiateContextEntry entry)
        {
            switch (entry.ContextType)
            {
                case Smb2NegotiateContextType.PreauthIntegrityCapabilities:
                    PreauthIntegrityCapabilities.ReadFrom(entry.Payload);
                    break;
                case Smb2NegotiateContextType.EncryptionCapabilities:
                    EncryptionCapabilities.ReadFrom(entry.Payload);
                    break;
                case Smb2NegotiateContextType.SigningCapabilities:
                    SigningCapabilities.ReadFrom(entry.Payload);
                    break;
                case Smb2NegotiateContextType.Netname:
                    NetnameNegotiateContext.ReadFrom(entry.Payload);
                    break;
                default:
                    break;
            }
        }

        private static void ParseCreateContext(Smb2CreateContext context)
        {
            string name = System.Text.Encoding.ASCII.GetString(context.Name);

            switch (name)
            {
                case "RqLs":
                    if (context.Data.Length >= 52)
                    {
                        Smb2CreateRequestLeaseV2Context.ReadFrom(context);
                    }
                    else
                    {
                        Smb2CreateRequestLeaseContext.ReadFrom(context);
                    }

                    break;
                case "DHnC":
                    Smb2DurableHandleReconnectContext.ReadFrom(context);
                    break;
                case "DH2Q":
                    Smb2DurableHandleRequestV2Context.ReadFrom(context);
                    break;
                case "DH2C":
                    Smb2DurableHandleReconnectV2Context.ReadFrom(context);
                    break;
                default:
                    break;
            }
        }

        private static void ParseFileInformation(FileInformationClass informationClass, byte[] buffer)
        {
            switch (informationClass)
            {
                case FileInformationClass.BasicInformation:
                    FileBasicInformation.ReadFrom(buffer);
                    break;
                case FileInformationClass.RenameInformation:
                    FileRenameInformationType2.ReadFrom(buffer);
                    break;
                case FileInformationClass.EndOfFileInformation:
                    FileEndOfFileInformation.ReadFrom(buffer);
                    break;
                case FileInformationClass.AllocationInformation:
                    FileAllocationInformation.ReadFrom(buffer);
                    break;
                case FileInformationClass.DispositionInformation:
                    FileDispositionInformation.ReadFrom(buffer);
                    break;
                default:
                    break;
            }
        }

        private static void ParseNtlmNegotiate(byte[] token)
        {
            NtlmNegotiateMessage.ReadFrom(token);
        }

        private static void ParseNtlmChallenge(byte[] token)
        {
            NtlmChallengeMessage.ReadFrom(token);
        }

        private static void ParseNtlmAuthenticate(byte[] token)
        {
            NtlmAuthenticateMessage message = NtlmAuthenticateMessage.ReadFrom(token);

            if (message.NtChallengeResponse.Length > 16)
            {
                NtlmV2Response.ReadFrom(message.NtChallengeResponse);
                NtlmV2ClientChallenge.ReadFrom(message.NtChallengeResponse.AsMemory(16));
            }
        }

        private static void ParseSpnegoInit(byte[] token)
        {
            SpnegoNegTokenInit init = SpnegoTokenCodec.DecodeNegTokenInit(token);

            if (init.MechanismToken != null && init.MechanismToken.Length > 0)
            {
                ParseNtlmNegotiate(init.MechanismToken);
            }
        }

        private static void ParseSpnegoResp(byte[] token)
        {
            SpnegoNegTokenResp response = SpnegoTokenCodec.DecodeNegTokenResp(token);

            if (response.ResponseToken != null && response.ResponseToken.Length > 0)
            {
                ParseNtlmAuthenticate(response.ResponseToken);
            }
        }

        private static byte[] BuildClientChallenge()
        {
            NtlmV2ClientChallenge challenge = new NtlmV2ClientChallenge
            {
                Timestamp = 0x01D9000000000000UL,
                ClientChallenge = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 },
                AvPairs = HardeningSeeds.TargetInfo(),
                TrailingBytes = new byte[4]
            };
            return challenge.ToByteArray();
        }

        internal static byte[] BuildMessage(Smb2Command command, byte[] body, ulong messageId, uint nextCommand = 0, uint flags = 0, ulong sessionId = 0, uint treeId = 0)
        {
            byte[] message = new byte[64 + body.Length];
            Smb2Header header = new Smb2Header
            {
                Command = command,
                CreditRequest = 1,
                MessageId = messageId,
                NextCommand = nextCommand,
                Flags = (Smb2HeaderFlags)flags,
                SessionId = sessionId,
                TreeId = treeId,
                Signature = new byte[16]
            };
            Buffer.BlockCopy(header.ToByteArray(), 0, message, 0, 64);
            Buffer.BlockCopy(body, 0, message, 64, body.Length);
            return message;
        }

        private static byte[] BuildCompound()
        {
            byte[] echo = new byte[] { 4, 0, 0, 0, 0, 0, 0, 0 };
            byte[] first = BuildMessage(Smb2Command.Echo, echo, 1, 72);
            byte[] second = BuildMessage(Smb2Command.Echo, echo, 2, 72, 0x00000004U);
            byte[] third = BuildMessage(Smb2Command.Echo, new byte[] { 4, 0, 0, 0 }, 3, 0, 0x00000004U);
            byte[] packet = new byte[first.Length + second.Length + third.Length];
            Buffer.BlockCopy(first, 0, packet, 0, first.Length);
            Buffer.BlockCopy(second, 0, packet, first.Length, second.Length);
            Buffer.BlockCopy(third, 0, packet, first.Length + second.Length, third.Length);
            return packet;
        }

        private static byte[] BuildSmb1Negotiate()
        {
            byte[] dialects = System.Text.Encoding.ASCII.GetBytes("\u0002NT LM 0.12\0\u0002SMB 2.002\0\u0002SMB 2.???\0");
            byte[] packet = new byte[32 + 3 + dialects.Length];
            packet[0] = 0xFF;
            packet[1] = (byte)'S';
            packet[2] = (byte)'M';
            packet[3] = (byte)'B';
            packet[4] = 0x72;
            packet[13] = 0x18;
            packet[32] = 0;
            packet[33] = (byte)dialects.Length;
            packet[34] = (byte)(dialects.Length >> 8);
            Buffer.BlockCopy(dialects, 0, packet, 35, dialects.Length);
            return packet;
        }

        private static void AddTransformTargets(List<HardeningCodecTarget> targets)
        {
            SmbCipherAlgorithmId[] ciphers = new SmbCipherAlgorithmId[] { SmbCipherAlgorithmId.Aes128Ccm, SmbCipherAlgorithmId.Aes128Gcm, SmbCipherAlgorithmId.Aes256Gcm };

            foreach (SmbCipherAlgorithmId cipher in ciphers)
            {
                byte[] key = new byte[cipher == SmbCipherAlgorithmId.Aes256Gcm ? 32 : 16];

                for (int index = 0; index < key.Length; index++)
                {
                    key[index] = (byte)(index * 7 + 3);
                }

                byte[] plain = BuildMessage(Smb2Command.Echo, new byte[] { 4, 0, 0, 0 }, 5, 0, 0, 0x1234);
                byte[] transformed = Smb3MessageTransform.EncryptPacket(plain, 0x1234, key, cipher);
                SmbCipherAlgorithmId captured = cipher;
                targets.Add(new HardeningCodecTarget("transform-" + cipher, transformed, packet =>
                {
                    Smb2TransformHeader.ReadFrom(packet);
                    byte[] decrypted = Smb3MessageTransform.DecryptPacket(packet, key, 0x1234, captured);
                    Smb2CompoundPacket.ReadFrom(decrypted);
                }));
            }
        }
    }
}
