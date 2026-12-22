namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// SMB2 IOCTL and the FSCTLs of [MS-SMB2] 2.2.31 and 3.3.5.15.
    /// </summary>
    internal static class ComplianceIoctlCases
    {
        private const ulong Wildcard = UInt64.MaxValue;
        private const uint FsctlDfsGetReferrals = 0x00060194U;
        private const uint FsctlDfsGetReferralsEx = 0x000601B0U;
        private const uint FsctlPipePeek = 0x0011400CU;
        private const uint FsctlPipeWait = 0x00110018U;
        private const uint FsctlPipeTransceive = 0x0011C017U;
        private const uint FsctlSrvCopyChunk = 0x001440F2U;
        private const uint FsctlSrvCopyChunkWrite = 0x001480F2U;
        private const uint FsctlSrvEnumerateSnapshots = 0x00144064U;
        private const uint FsctlSrvRequestResumeKey = 0x00140078U;
        private const uint FsctlSrvReadHash = 0x001441BBU;
        private const uint FsctlLmrRequestResiliency = 0x001401D4U;
        private const uint FsctlQueryNetworkInterfaceInfo = 0x001401FCU;
        private const uint FsctlSetReparsePoint = 0x000900A4U;
        private const uint FsctlFileLevelTrim = 0x00098208U;
        private const uint FsctlValidateNegotiateInfo = 0x00140204U;
        private const uint FsctlDuplicateExtentsToFile = 0x00098344U;
        private const uint FsctlDuplicateExtentsToFileEx = 0x000983E8U;
        private const uint FsctlQuerySharedVirtualDiskSupport = 0x00090300U;
        private const uint FsctlSvhdxSyncTunnelRequest = 0x00090304U;
        private const uint FsctlSvhdxAsyncTunnelRequest = 0x00090364U;
        private const uint FsctlSetReadCopyNumber = 0x00098380U;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Ioctl.NotFsctl", "IOCTL whose Flags is not SMB2_0_IOCTL_IS_FSCTL fails with STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.15)",
                    ComplianceCase.Ids("CMD.IOCTL", "STATUS.IOCTL.NOT_FSCTL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("ioctl.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 64, flags: 0), NtStatus.NotSupported, "Flags 0", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.ConnectionScopedNeedsWildcardFileId", "FSCTL_VALIDATE_NEGOTIATE_INFO, FSCTL_QUERY_NETWORK_INTERFACE_INFO, FSCTL_DFS_GET_REFERRALS(_EX) and FSCTL_PIPE_WAIT with a FileId that is not the wildcard fail with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.15)",
                    ComplianceCase.Ids("STATUS.IOCTL.WILDCARD_FILE_ID"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("scoped.txt", token).ConfigureAwait(false);
                        uint[] codes = new uint[] { FsctlDfsGetReferrals, FsctlDfsGetReferralsEx, FsctlQueryNetworkInterfaceInfo, FsctlValidateNegotiateInfo, FsctlPipeWait };

                        for (int index = 0; index < codes.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(codes[index], open.PersistentFileId, open.VolatileFileId, new byte[24], 64), NtStatus.InvalidParameter, "CtlCode 0x" + codes[index].ToString("X8") + " on a real FileId", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.FileClosed", "An FSCTL on an open that does not exist fails with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.15)",
                    ComplianceCase.Ids("STATUS.IOCTL.FILE_CLOSED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, 0x61, 0x62, Array.Empty<byte>(), 64), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, Wildcard, Wildcard, Array.Empty<byte>(), 64), NtStatus.FileClosed, "The wildcard FileId for an FSCTL that needs an open", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.BufferLimits", "IOCTL InputCount, MaxInputResponse or MaxOutputResponse above MaxTransactSize, an InputOffset that is not 8-byte aligned or inside the fixed part, and input beyond the message fail with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.15)",
                    ComplianceCase.Ids("STATUS.IOCTL.INVALID_PARAMETER", "STATUS.STRUCTURE_SIZE.IOCTL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("limits.txt", token).ConfigureAwait(false);
                        uint over = tree.Connection.MaxTransactSize + 1;
                        ushort charge = dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)((over + 65535) / 65536);
                        ComplianceRequest bigOutput = tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), over));
                        bigOutput.CreditCharge = charge;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, bigOutput, NtStatus.InvalidParameter, dialect, "MaxOutputResponse = MaxTransactSize + 1", token).ConfigureAwait(false);
                        ComplianceRequest bigInput = tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 64, maxInputResponse: over));
                        bigInput.CreditCharge = charge;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, bigInput, NtStatus.InvalidParameter, dialect, "MaxInputResponse = MaxTransactSize + 1", token).ConfigureAwait(false);
                        byte[] unaligned = ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, new byte[16], 64);
                        BinaryPrimitives.WriteUInt32LittleEndian(unaligned.AsSpan(24, 4), 0x7A);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, unaligned, NtStatus.InvalidParameter, "InputOffset 0x7A", token).ConfigureAwait(false);
                        byte[] inside = ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, new byte[16], 64);
                        BinaryPrimitives.WriteUInt32LittleEndian(inside.AsSpan(24, 4), 0x40);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, inside, NtStatus.InvalidParameter, "InputOffset 0x40, inside the fixed part", token).ConfigureAwait(false);
                        byte[] beyond = ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, new byte[16], 64);
                        BinaryPrimitives.WriteUInt32LittleEndian(beyond.AsSpan(28, 4), 4096);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, beyond, NtStatus.InvalidParameter, "InputOffset + InputCount beyond the message", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 64, structureSize: 56), NtStatus.InvalidParameter, "StructureSize 56", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.EnumerateSnapshots", "FSCTL_SRV_ENUMERATE_SNAPSHOTS returns an empty SRV_SNAPSHOT_ARRAY, and MaxOutputResponse below 16 fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.32.2, 3.3.5.15.1)",
                    ComplianceCase.Ids("FSCTL.SRV_ENUMERATE_SNAPSHOTS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("snapshots.txt", token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 64), 49, "FSCTL_SRV_ENUMERATE_SNAPSHOTS", token).ConfigureAwait(false);
                        AssertIoctlResponse(response, FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId);
                        uint outputOffset = ComplianceReader.U32(response.Body, 32, "OutputOffset");
                        uint outputCount = ComplianceReader.U32(response.Body, 36, "OutputCount");
                        TestAssertions.True(outputCount >= 12, "SRV_SNAPSHOT_ARRAY is returned.");
                        int start = (int)outputOffset - 64;
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, start, "NumberOfSnapShots"), "NumberOfSnapShots is 0 without snapshots.");
                        TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, start + 4, "NumberOfSnapShotsReturned"), "NumberOfSnapShotsReturned is 0.");
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 15), NtStatus.InvalidParameter, "MaxOutputResponse 15", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.DfsReferralsWithoutDfs", "FSCTL_DFS_GET_REFERRALS on a server without a DFS namespace fails with STATUS_FS_DRIVER_REQUIRED ([MS-SMB2] 3.3.5.15.2)",
                    ComplianceCase.Ids("FSCTL.DFS_GET_REFERRALS", "FSCTL.DFS_GET_REFERRALS_EX"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceWriter referral = new ComplianceWriter();
                        referral.U16(4).Bytes(System.Text.Encoding.Unicode.GetBytes("\\127.0.0.1\\share\0"));
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDfsGetReferrals, Wildcard, Wildcard, referral.ToArray(), 4096), NtStatus.FsDriverRequired, "FSCTL_DFS_GET_REFERRALS", token).ConfigureAwait(false);
                        ComplianceWriter referralEx = new ComplianceWriter();
                        byte[] path = System.Text.Encoding.Unicode.GetBytes("\\127.0.0.1\\share\0");
                        referralEx.U16(4).U16(0).U32((uint)(path.Length + 2)).U16((ushort)path.Length).Bytes(path);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDfsGetReferralsEx, Wildcard, Wildcard, referralEx.ToArray(), 4096), NtStatus.FsDriverRequired, "FSCTL_DFS_GET_REFERRALS_EX", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.PipeFsctlsOnFile", "FSCTL_PIPE_TRANSCEIVE and FSCTL_PIPE_PEEK on an open that is not a named pipe fail with STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.15.3, 3.3.5.15.4)",
                    ComplianceCase.Ids("FSCTL.PIPE_TRANSCEIVE", "FSCTL.PIPE_PEEK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("not-a-pipe.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlPipeTransceive, open.PersistentFileId, open.VolatileFileId, new byte[8], 1024), NtStatus.NotSupported, "FSCTL_PIPE_TRANSCEIVE on a file", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlPipePeek, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 1024), NtStatus.NotSupported, "FSCTL_PIPE_PEEK on a file", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Ioctl.DeclinedFsctls", "FSCTLs the server does not offer fail with STATUS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_REQUEST, and never with success ([MS-SMB2] 3.3.5.15)",
                    ComplianceCase.Ids("FSCTL.PIPE_WAIT", "FSCTL.SRV_REQUEST_RESUME_KEY", "FSCTL.SRV_COPYCHUNK", "FSCTL.SRV_COPYCHUNK_WRITE", "FSCTL.SRV_READ_HASH", "FSCTL.LMR_REQUEST_RESILIENCY", "FSCTL.QUERY_NETWORK_INTERFACE_INFO", "FSCTL.SET_REPARSE_POINT", "FSCTL.FILE_LEVEL_TRIM", "FSCTL.DUPLICATE_EXTENTS_TO_FILE", "FSCTL.DUPLICATE_EXTENTS_TO_FILE_EX", "FSCTL.SET_READ_COPY_NUMBER", "FSCTL.SVHDX", "STATUS.IOCTL.UNKNOWN_FSCTL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("declined.txt", token, desiredAccess: ComplianceRequests.GenericAll).ConfigureAwait(false);
                        uint[] fileCodes = new uint[] { FsctlSrvRequestResumeKey, FsctlSrvCopyChunk, FsctlSrvCopyChunkWrite, FsctlSrvReadHash, FsctlLmrRequestResiliency, FsctlSetReparsePoint, FsctlFileLevelTrim, FsctlDuplicateExtentsToFile, FsctlDuplicateExtentsToFileEx, FsctlSetReadCopyNumber, 0x00FF0000U };

                        for (int index = 0; index < fileCodes.Length; index++)
                        {
                            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(fileCodes[index], open.PersistentFileId, open.VolatileFileId, new byte[32], 1024), token).ConfigureAwait(false);
                            TestAssertions.True(response.Status == NtStatus.NotSupported || response.Status == NtStatus.InvalidDeviceRequest, "CtlCode 0x" + fileCodes[index].ToString("X8") + " fails with STATUS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_REQUEST; got " + response.Status + ".");
                            ComplianceAssert.StructureSize(9, response, "Error response for CtlCode 0x" + fileCodes[index].ToString("X8"));
                        }

                        uint[] svhdx = new uint[] { FsctlQuerySharedVirtualDiskSupport, FsctlSvhdxSyncTunnelRequest, FsctlSvhdxAsyncTunnelRequest };

                        for (int index = 0; index < svhdx.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(svhdx[index], open.PersistentFileId, open.VolatileFileId, new byte[32], 1024), NtStatus.InvalidDeviceRequest, "Shared virtual disk CtlCode 0x" + svhdx[index].ToString("X8") + " with IsSharedVHDSupported FALSE", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        ComplianceMessage wait = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlPipeWait, Wildcard, Wildcard, new byte[16], 0), token).ConfigureAwait(false);
                        TestAssertions.True(wait.Status == NtStatus.NotSupported || wait.Status == NtStatus.InvalidDeviceRequest || wait.Status == NtStatus.ObjectNameNotFound, "FSCTL_PIPE_WAIT on a disk share fails; got " + wait.Status + ".");
                        ComplianceMessage interfaces = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlQueryNetworkInterfaceInfo, Wildcard, Wildcard, Array.Empty<byte>(), 4096), token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.NotSupported, interfaces, dialect, "FSCTL_QUERY_NETWORK_INTERFACE_INFO on a server without SMB2_GLOBAL_CAP_MULTI_CHANNEL ([MS-SMB2] 3.3.5.15.11)");
                    })
            };

            if (dialect != SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "Ioctl.ValidateNegotiateInfo", "FSCTL_VALIDATE_NEGOTIATE_INFO returns the connection's Capabilities, ServerGuid, SecurityMode and Dialect ([MS-SMB2] 2.2.32.6, 3.3.5.15.12)",
                    ComplianceCase.Ids("FSCTL.VALIDATE_NEGOTIATE_INFO"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceConnection connection = tree.Connection;
                        byte[] input = ComplianceRequests.ValidateNegotiateInfo(connection.ClientCapabilities, connection.ClientGuid, connection.ClientSecurityMode, connection.OfferedDialects);
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlValidateNegotiateInfo, Wildcard, Wildcard, input, 24), 49, "FSCTL_VALIDATE_NEGOTIATE_INFO", token).ConfigureAwait(false);
                        AssertIoctlResponse(response, FsctlValidateNegotiateInfo, Wildcard, Wildcard);
                        int start = (int)ComplianceReader.U32(response.Body, 32, "OutputOffset") - 64;
                        TestAssertions.Equal(24U, ComplianceReader.U32(response.Body, 36, "OutputCount"), "OutputCount is the size of VALIDATE_NEGOTIATE_INFO Response.");
                        TestAssertions.Equal(connection.ServerCapabilities, ComplianceReader.U32(response.Body, start, "Capabilities"), "Capabilities is Connection.ServerCapabilities.");
                        ushort securityMode = ComplianceReader.U16(response.Body, start + 20, "SecurityMode");
                        TestAssertions.Equal(connection.ServerRequiresSigning, (securityMode & 0x0002) != 0, "SecurityMode is Connection.ServerSecurityMode.");
                        TestAssertions.Equal(connection.DialectRevision, ComplianceReader.U16(response.Body, start + 22, "Dialect"), "Dialect is Connection.Dialect.");
                    }));

                string[] mismatches = new string[] { "Dialects", "Guid", "SecurityMode", "Capabilities", "MaxOutputResponse" };

                for (int index = 0; index < mismatches.Length; index++)
                {
                    string field = mismatches[index];
                    cases.Add(ComplianceCase.Create(dialect, "Ioctl.ValidateNegotiateInfoMismatch." + field, "FSCTL_VALIDATE_NEGOTIATE_INFO with a different " + field + " terminates the connection ([MS-SMB2] 3.3.5.15.12)",
                        ComplianceCase.Ids("FSCTL.VALIDATE_NEGOTIATE_INFO.MISMATCH"),
                        async token =>
                        {
                            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                            ComplianceConnection connection = tree.Connection;
                            List<ushort> dialects = new List<ushort>(connection.OfferedDialects);
                            Guid guid = connection.ClientGuid;
                            ushort securityMode = connection.ClientSecurityMode;
                            uint capabilities = connection.ClientCapabilities;
                            uint maxOutput = 24;

                            switch (field)
                            {
                                case "Dialects":
                                    dialects.Add(dialects[0]);
                                    break;
                                case "Guid":
                                    guid = Guid.NewGuid();
                                    break;
                                case "SecurityMode":
                                    securityMode ^= 0x0002;
                                    break;
                                case "Capabilities":
                                    capabilities ^= 0x00000001U;
                                    break;
                                default:
                                    maxOutput = 23;
                                    break;
                            }

                            byte[] input = ComplianceRequests.ValidateNegotiateInfo(capabilities, guid, securityMode, dialects);
                            await connection.SendAsync(tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlValidateNegotiateInfo, Wildcard, Wildcard, input, maxOutput)), token).ConfigureAwait(false);
                            TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server terminates the connection.");
                        }));
                }
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "Ioctl.ValidateNegotiateInfoTerminates", "FSCTL_VALIDATE_NEGOTIATE_INFO on a 3.1.1 connection terminates it ([MS-SMB2] 3.3.5.15.12)",
                    ComplianceCase.Ids("FSCTL.VALIDATE_NEGOTIATE_INFO.SMB311"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceConnection connection = tree.Connection;
                        byte[] input = ComplianceRequests.ValidateNegotiateInfo(connection.ClientCapabilities, connection.ClientGuid, connection.ClientSecurityMode, connection.OfferedDialects);
                        await connection.SendAsync(tree.Request(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlValidateNegotiateInfo, Wildcard, Wildcard, input, 24)), token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server terminates the connection.");
                    }));
            }

            return cases;
        }

        private static void AssertIoctlResponse(ComplianceMessage response, uint ctlCode, ulong persistentFileId, ulong volatileFileId)
        {
            TestAssertions.Equal(ctlCode, ComplianceReader.U32(response.Body, 4, "CtlCode"), "CtlCode echoes the request.");
            TestAssertions.Equal(persistentFileId, ComplianceReader.U64(response.Body, 8, "FileId.Persistent"), "FileId.Persistent echoes the request.");
            TestAssertions.Equal(volatileFileId, ComplianceReader.U64(response.Body, 16, "FileId.Volatile"), "FileId.Volatile echoes the request.");
            uint inputOffset = ComplianceReader.U32(response.Body, 24, "InputOffset");
            uint inputCount = ComplianceReader.U32(response.Body, 28, "InputCount");
            uint outputOffset = ComplianceReader.U32(response.Body, 32, "OutputOffset");
            TestAssertions.Equal(0U, inputCount, "InputCount is 0 (SHOULD).");
            TestAssertions.Equal((inputOffset + inputCount + 7U) & ~7U, outputOffset, "OutputOffset is InputOffset + InputCount rounded up to 8.");
            TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 40, "Flags"), "Flags is 0.");
        }
    }
}
