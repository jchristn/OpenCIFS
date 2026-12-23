namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Valid request bodies for every SMB2 command, built from the [MS-SMB2] section 2 layouts by the compliance
    /// wire writer, and valid NTLM and SPNEGO tokens. The fuzz targets mutate these.
    /// </summary>
    internal static class HardeningSeeds
    {
        internal const uint FsctlValidateNegotiateInfo = 0x00140204U;
        internal const uint FsctlDfsGetReferrals = 0x00060194U;
        internal const uint FsctlDfsGetReferralsEx = 0x000601B0U;
        internal const uint FsctlSrvEnumerateSnapshots = 0x00144064U;
        internal const uint FsctlPipeTransceive = 0x0011C017U;
        internal const uint FsctlSrvRequestResumeKey = 0x00140078U;

        internal static byte[] Negotiate311()
        {
            List<ComplianceNegotiateContext> contexts = ComplianceSteps.DefaultContexts();
            contexts.Add(ComplianceRequests.CompressionContext(0x0001, 0x0002));
            contexts.Add(ComplianceRequests.NetnameContext("fuzz-host"));
            contexts.Add(ComplianceRequests.TransportContext(0));
            contexts.Add(ComplianceRequests.RdmaTransformContext(0x0001));
            return ComplianceRequests.Negotiate(new ushort[] { 0x0202, 0x0210, 0x0300, 0x0302, 0x0311 }, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(SmbDialect.Smb311), Guid.NewGuid(), contexts);
        }

        internal static byte[] NegotiateLegacy()
        {
            return ComplianceRequests.Negotiate(new ushort[] { 0x0202, 0x0210 }, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(SmbDialect.Smb21), Guid.NewGuid(), null);
        }

        internal static byte[] NtlmNegotiateToken()
        {
            NtlmNegotiateMessage negotiateMessage = new NtlmNegotiateMessage
            {
                Flags = NtlmNegotiateFlags.Unicode | NtlmNegotiateFlags.RequestTarget | NtlmNegotiateFlags.Sign | NtlmNegotiateFlags.Seal |
                    NtlmNegotiateFlags.AlwaysSign | NtlmNegotiateFlags.Ntlm | NtlmNegotiateFlags.ExtendedSessionSecurity |
                    NtlmNegotiateFlags.Key128 | NtlmNegotiateFlags.Key56,
                DomainName = ComplianceServer.UserDomain,
                Workstation = "FUZZ"
            };
            return negotiateMessage.ToByteArray();
        }

        internal static byte[] SpnegoInit()
        {
            return SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                MechanismToken = NtlmNegotiateToken(),
                MechanismListMic = new byte[16]
            });
        }

        internal static NtlmAvPair[] TargetInfo()
        {
            return new NtlmAvPair[]
            {
                new NtlmAvPair { AvId = NtlmAvPairId.NetBiosDomainName, Value = Encoding.Unicode.GetBytes("DOMAIN") },
                new NtlmAvPair { AvId = NtlmAvPairId.NetBiosComputerName, Value = Encoding.Unicode.GetBytes("SERVER") },
                new NtlmAvPair { AvId = NtlmAvPairId.DnsDomainName, Value = Encoding.Unicode.GetBytes("domain.test") },
                new NtlmAvPair { AvId = NtlmAvPairId.DnsComputerName, Value = Encoding.Unicode.GetBytes("server.domain.test") },
                new NtlmAvPair { AvId = NtlmAvPairId.Timestamp, Value = BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()) },
                new NtlmAvPair { AvId = NtlmAvPairId.Flags, Value = new byte[] { 2, 0, 0, 0 } }
            };
        }

        internal static byte[] NtlmChallengeToken()
        {
            NtlmChallengeMessage challenge = new NtlmChallengeMessage
            {
                Flags = NtlmNegotiateFlags.Unicode | NtlmNegotiateFlags.Ntlm | NtlmNegotiateFlags.ExtendedSessionSecurity | NtlmNegotiateFlags.TargetInfo,
                ServerChallenge = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 },
                TargetName = "DOMAIN",
                TargetInfo = TargetInfo(),
                Version = new byte[] { 10, 0, 0x61, 0x58, 0, 0, 0, 15 }
            };
            return challenge.ToByteArray();
        }

        internal static byte[] NtlmAuthenticateToken()
        {
            NtlmV2ClientChallenge clientChallenge = new NtlmV2ClientChallenge
            {
                Timestamp = (ulong)DateTime.UtcNow.ToFileTimeUtc(),
                ClientChallenge = new byte[] { 9, 8, 7, 6, 5, 4, 3, 2 },
                AvPairs = TargetInfo(),
                TrailingBytes = new byte[4]
            };
            NtlmV2ChallengeResponseSet responseSet = NtlmV2Authentication.CreateChallengeResponseSet(ComplianceServer.Password, ComplianceServer.UserName, ComplianceServer.UserDomain, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, clientChallenge);
            NtlmAuthenticateMessage authenticate = new NtlmAuthenticateMessage
            {
                Flags = NtlmNegotiateFlags.Unicode | NtlmNegotiateFlags.Ntlm | NtlmNegotiateFlags.ExtendedSessionSecurity | NtlmNegotiateFlags.KeyExchange,
                DomainName = ComplianceServer.UserDomain,
                UserName = ComplianceServer.UserName,
                Workstation = "FUZZ",
                NtChallengeResponse = responseSet.NtChallengeResponse.ToByteArray(),
                LmChallengeResponse = responseSet.LmChallengeResponse,
                EncryptedRandomSessionKey = new byte[16],
                IncludeMessageIntegrityCodeField = true
            };
            return authenticate.ToByteArray();
        }

        internal static byte[] SpnegoResp(byte[] responseToken)
        {
            return SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
            {
                NegotiationState = SpnegoNegState.AcceptIncomplete,
                SupportedMechanism = SpnegoMechanismOid.Ntlm,
                ResponseToken = responseToken,
                MechanismListMic = new byte[16]
            });
        }

        /// <summary>
        /// Request bodies of every command that runs on an authenticated tree with an open file, using that file's
        /// identifiers so the unmutated request succeeds.
        /// </summary>
        internal static List<HardeningSeed> TreeRequests(ulong persistentFileId, ulong volatileFileId, ulong directoryPersistentFileId, ulong directoryVolatileFileId, Guid clientGuid)
        {
            Guid leaseKey = new Guid("8e5f2c1a-0b7d-4c3e-9a61-2f0d4b8c7e19");
            List<HardeningSeed> seeds = new List<HardeningSeed>
            {
                new HardeningSeed("create-plain", Smb2Command.Create, ComplianceRequests.Create("fuzz\\plain.bin", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile)),
                new HardeningSeed("create-contexts", Smb2Command.Create, ComplianceRequests.Create(
                    "fuzz\\contexts.bin",
                    ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite,
                    ComplianceRequests.ShareAll,
                    ComplianceRequests.DispositionOpenIf,
                    ComplianceRequests.OptionNonDirectoryFile,
                    oplock: ComplianceRequests.OplockLease,
                    contexts: new List<ComplianceCreateContext>
                    {
                        ComplianceRequests.LeaseV2(leaseKey, 0x07, Guid.Empty),
                        ComplianceRequests.DurableV2Request(Guid.NewGuid(), 0, 0),
                        new ComplianceCreateContext("MxAc", Array.Empty<byte>()),
                        new ComplianceCreateContext("QFid", Array.Empty<byte>()),
                        new ComplianceCreateContext("AlSi", BitConverter.GetBytes(4096L)),
                        new ComplianceCreateContext("TWrp", BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()))
                    })),
                new HardeningSeed("create-durable-v1", Smb2Command.Create, ComplianceRequests.Create(
                    "fuzz\\durable.bin",
                    ComplianceRequests.GenericRead,
                    ComplianceRequests.ShareAll,
                    ComplianceRequests.DispositionOpenIf,
                    ComplianceRequests.OptionNonDirectoryFile,
                    oplock: ComplianceRequests.OplockBatch,
                    contexts: new List<ComplianceCreateContext> { ComplianceRequests.DurableV1Request(), ComplianceRequests.DurableV1Reconnect(persistentFileId, volatileFileId) })),
                new HardeningSeed("read", Smb2Command.Read, ComplianceRequests.Read(persistentFileId, volatileFileId, 0, 4096)),
                new HardeningSeed("write", Smb2Command.Write, ComplianceRequests.Write(persistentFileId, volatileFileId, 0, Encoding.ASCII.GetBytes("fuzz write payload 0123456789"))),
                new HardeningSeed("flush", Smb2Command.Flush, ComplianceRequests.Flush(persistentFileId, volatileFileId)),
                new HardeningSeed("lock", Smb2Command.Lock, ComplianceRequests.Lock(persistentFileId, volatileFileId, 0, new List<ComplianceLockElement>
                {
                    new ComplianceLockElement(0, 16, 0x00000012U),
                    new ComplianceLockElement(32, 16, 0x00000011U)
                })),
                new HardeningSeed("unlock", Smb2Command.Lock, ComplianceRequests.Lock(persistentFileId, volatileFileId, 0, new List<ComplianceLockElement> { new ComplianceLockElement(0, 16, 0x00000004U) })),
                new HardeningSeed("ioctl-validate-negotiate", Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlValidateNegotiateInfo, ulong.MaxValue, ulong.MaxValue, ComplianceRequests.ValidateNegotiateInfo(ComplianceSteps.DefaultCapabilities(SmbDialect.Smb21), clientGuid, ComplianceSteps.SigningEnabled, new ushort[] { 0x0202, 0x0210 }), 24)),
                new HardeningSeed("ioctl-dfs", Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDfsGetReferrals, ulong.MaxValue, ulong.MaxValue, DfsReferralInput(), 4096)),
                new HardeningSeed("ioctl-dfs-ex", Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDfsGetReferralsEx, ulong.MaxValue, ulong.MaxValue, DfsReferralExInput(), 4096)),
                new HardeningSeed("ioctl-snapshots", Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, persistentFileId, volatileFileId, Array.Empty<byte>(), 4096)),
                new HardeningSeed("ioctl-resume-key", Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvRequestResumeKey, persistentFileId, volatileFileId, Array.Empty<byte>(), 32)),
                new HardeningSeed("query-directory", Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directoryPersistentFileId, directoryVolatileFileId, 0x25, 0x01, "*", 8192)),
                new HardeningSeed("change-notify", Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(directoryPersistentFileId, directoryVolatileFileId, 0, 4096, 0x17)),
                new HardeningSeed("query-info-all", Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(0x01, 0x12, persistentFileId, volatileFileId, 4096)),
                new HardeningSeed("query-info-ea", Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(0x01, 0x0F, persistentFileId, volatileFileId, 4096, 0, 0, new byte[] { 0, 0, 0, 0, 4, 0x41, 0x42, 0x43, 0x44, 0 })),
                new HardeningSeed("query-info-fs", Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(0x02, 0x05, persistentFileId, volatileFileId, 4096)),
                new HardeningSeed("query-info-security", Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(0x03, 0x00, persistentFileId, volatileFileId, 4096, 0x00000007U)),
                new HardeningSeed("query-info-quota", Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(0x04, 0x00, persistentFileId, volatileFileId, 4096, 0, 0, new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 })),
                new HardeningSeed("set-info-basic", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x01, 0x04, persistentFileId, volatileFileId, new byte[40])),
                new HardeningSeed("set-info-eof", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x01, 0x14, persistentFileId, volatileFileId, BitConverter.GetBytes(128L))),
                new HardeningSeed("set-info-rename", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x01, 0x0A, persistentFileId, volatileFileId, RenameInformation("fuzz\\renamed.bin"))),
                new HardeningSeed("set-info-link", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x01, 0x0B, persistentFileId, volatileFileId, RenameInformation("fuzz\\link.bin"))),
                new HardeningSeed("set-info-position", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x01, 0x0E, persistentFileId, volatileFileId, BitConverter.GetBytes(16L))),
                new HardeningSeed("set-info-security", Smb2Command.SetInfo, ComplianceRequests.SetInfo(0x03, 0x00, persistentFileId, volatileFileId, new byte[] { 1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 0x00000004U)),
                new HardeningSeed("oplock-break-ack", Smb2Command.OplockBreak, ComplianceRequests.OplockBreakAck(persistentFileId, volatileFileId, 0)),
                new HardeningSeed("lease-break-ack", Smb2Command.OplockBreak, ComplianceRequests.LeaseBreakAck(leaseKey, 0x01)),
                new HardeningSeed("echo", Smb2Command.Echo, ComplianceRequests.Empty4()),
                new HardeningSeed("cancel", Smb2Command.Cancel, ComplianceRequests.Empty4()),
                new HardeningSeed("tree-connect", Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + ComplianceServer.ShareName)),
                new HardeningSeed("tree-connect-ipc", Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\IPC$")),
                new HardeningSeed("close", Smb2Command.Close, ComplianceRequests.Close(persistentFileId, volatileFileId, 1)),
                new HardeningSeed("tree-disconnect", Smb2Command.TreeDisconnect, ComplianceRequests.Empty4()),
                new HardeningSeed("logoff", Smb2Command.Logoff, ComplianceRequests.Empty4()),
                new HardeningSeed("session-setup", Smb2Command.SessionSetup, ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, SpnegoInit()))
            };
            return seeds;
        }

        internal static byte[] RenameInformation(string target)
        {
            byte[] name = Encoding.Unicode.GetBytes(target);
            ComplianceWriter writer = new ComplianceWriter();
            writer.U8(1).Zeros(7).U64(0).U32((uint)name.Length).Bytes(name);
            return writer.ToArray();
        }

        internal static byte[] DfsReferralInput()
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(4).Utf16("\\127.0.0.1\\" + ComplianceServer.ShareName).U16(0);
            return writer.ToArray();
        }

        internal static byte[] DfsReferralExInput()
        {
            byte[] path = Encoding.Unicode.GetBytes("\\127.0.0.1\\" + ComplianceServer.ShareName + "\0");
            byte[] site = Encoding.Unicode.GetBytes("site\0");
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(4).U16(1).U32((uint)(2 + path.Length + 2 + site.Length));
            writer.U16((ushort)path.Length).Bytes(path).U16((ushort)site.Length).Bytes(site);
            return writer.ToArray();
        }
    }
}
