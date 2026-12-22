namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// IOCTL request and response ([MS-SMB2] 2.2.31, 2.2.32), VALIDATE_NEGOTIATE_INFO (2.2.31.4, 2.2.32.6),
    /// SRV_SNAPSHOT_ARRAY (2.2.32.2) and the DFS referral structures carried by FSCTL_DFS_GET_REFERRALS and
    /// FSCTL_DFS_GET_REFERRALS_EX ([MS-DFSC] 2.2.2, 2.2.3, 2.2.4, 2.2.5.2, 2.2.5.3).
    /// </summary>
    internal static class ComplianceEncodingIoctl
    {
        private static readonly Guid Guid1 = new Guid("11111111-2222-3333-4444-555555555555");

        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.IOCTL_REQUEST", "IoctlRequest", "SMB2 IOCTL request (StructureSize 57, InputOffset 0x78, OutputOffset/OutputCount 0, SMB2_0_IOCTL_IS_FSCTL)", "[MS-SMB2] 2.2.31", ComplianceCatalog.AllDialects, dialect => IoctlRequest()));
            items.Add(new ComplianceEncodingItem("ENC.IOCTL_RESPONSE", "IoctlResponse", "SMB2 IOCTL response (StructureSize 49, OutputOffset = InputOffset + InputCount rounded up to 8)", "[MS-SMB2] 2.2.32", ComplianceCatalog.AllDialects, dialect => IoctlResponse()));
            items.Add(new ComplianceEncodingItem("ENC.VALIDATE_NEGOTIATE_INFO", "ValidateNegotiateInfo", "VALIDATE_NEGOTIATE_INFO request and response", "[MS-SMB2] 2.2.31.4, 2.2.32.6", ComplianceCatalog.Smb3x, ValidateNegotiateInfo));
            items.Add(new ComplianceEncodingItem("ENC.SRV_SNAPSHOT_ARRAY", "SrvSnapshotArray", "SRV_SNAPSHOT_ARRAY (NumberOfSnapShots, NumberOfSnapShotsReturned, SnapShotArraySize, @GMT tokens with the final double null)", "[MS-SMB2] 2.2.32.2", ComplianceCatalog.AllDialects, dialect => SnapshotArray()));
            items.Add(new ComplianceEncodingItem("ENC.DFS_REFERRAL", "DfsReferral", "REQ_GET_DFS_REFERRAL, REQ_GET_DFS_REFERRAL_EX and RESP_GET_DFS_REFERRAL with DFS_REFERRAL_V2 and V3 entries (offsets from the entry start)", "[MS-DFSC] 2.2.2, 2.2.3, 2.2.4, 2.2.5.2, 2.2.5.3", ComplianceCatalog.AllDialects, dialect => DfsReferral()));
        }

        private static void IoctlRequest()
        {
            const string What = "IOCTL request";
            byte[] input = ComplianceEncodingAssert.Sequence(5, 0x01);
            byte[] expected = new ComplianceWriter()
                .U16(57).U16(0).U32(0x00140204U).U64(0xFFFFFFFFFFFFFFFFUL).U64(0xFFFFFFFFFFFFFFFFUL)
                .U32(0x78).U32(5).U32(0).U32(0).U32(0).U32(65536).U32(0x00000001U).U32(0).Bytes(input)
                .ToArray();
            Smb2IoctlRequest request = new Smb2IoctlRequest
            {
                CtlCode = 0x00140204U,
                PersistentFileId = 0xFFFFFFFFFFFFFFFFUL,
                VolatileFileId = 0xFFFFFFFFFFFFFFFFUL,
                MaxInputResponse = 0,
                MaxOutputResponse = 65536,
                Flags = (Smb2IoctlFlags)0x1U,
                InputBuffer = input
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2IoctlRequest parsed = Smb2IoctlRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(0x00140204U, parsed.CtlCode, What, "CtlCode (FSCTL_VALIDATE_NEGOTIATE_INFO)");
            ComplianceEncodingAssert.Field(0xFFFFFFFFFFFFFFFFUL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(65536U, parsed.MaxOutputResponse, What, "MaxOutputResponse");
            ComplianceEncodingAssert.Field((Smb2IoctlFlags)0x1U, parsed.Flags, What, "Flags (SMB2_0_IOCTL_IS_FSCTL)");
            ComplianceEncodingAssert.FieldBytes(input, parsed.InputBuffer, What, "input buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void IoctlResponse()
        {
            const string What = "IOCTL response";
            byte[] output = ComplianceEncodingAssert.Sequence(24, 0x40);
            byte[] expected = new ComplianceWriter()
                .U16(49).U16(0).U32(0x00140204U).U64(0xFFFFFFFFFFFFFFFFUL).U64(0xFFFFFFFFFFFFFFFFUL)
                .U32(0x70).U32(0).U32(0x70).U32(24).U32(0).U32(0).Bytes(output)
                .ToArray();
            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = 0x00140204U,
                PersistentFileId = 0xFFFFFFFFFFFFFFFFUL,
                VolatileFileId = 0xFFFFFFFFFFFFFFFFUL,
                OutputBuffer = output
            };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2IoctlResponse parsed = Smb2IoctlResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field(0x00140204U, parsed.CtlCode, What, "CtlCode");
            ComplianceEncodingAssert.FieldBytes(output, parsed.OutputBuffer, What, "output buffer");
            ComplianceEncodingAssert.Field(0, parsed.InputBuffer.Length, What, "InputCount 0");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            // Pass-through form: 3 input bytes, so the output starts at 0x70 + 3 rounded up to 0x78.
            byte[] input = new byte[] { 0x0A, 0x0B, 0x0C };
            byte[] withInput = new ComplianceWriter()
                .U16(49).U16(0).U32(0x0011C017U).U64(1).U64(2)
                .U32(0x70).U32(3).U32(0x78).U32(24).U32(0).U32(0).Bytes(input).Zeros(5).Bytes(output)
                .ToArray();
            Smb2IoctlResponse passThrough = new Smb2IoctlResponse { CtlCode = 0x0011C017U, PersistentFileId = 1, VolatileFileId = 2, InputBuffer = input, OutputBuffer = output };
            ComplianceEncodingAssert.Bytes(withInput, passThrough.ToByteArray(), What + " with input and output (OutputOffset aligned to 8)");
            Smb2IoctlResponse parsedPassThrough = Smb2IoctlResponse.ReadFrom(withInput);
            ComplianceEncodingAssert.FieldBytes(input, parsedPassThrough.InputBuffer, What, "input buffer");
            ComplianceEncodingAssert.FieldBytes(output, parsedPassThrough.OutputBuffer, What, "output buffer");
        }

        private static void ValidateNegotiateInfo(SmbDialect dialect)
        {
            const string What = "VALIDATE_NEGOTIATE_INFO request";
            byte[] expected = new ComplianceWriter().U32(0x0000007FU).Guid(Guid1).U16(0x0001).U16(3).U16(0x0202).U16(0x0210).U16(0x0300).ToArray();
            ValidateNegotiateInfoRequest request = new ValidateNegotiateInfoRequest
            {
                Capabilities = (Smb2GlobalCapabilities)0x7FU,
                ClientGuid = Guid1,
                SecurityMode = (Smb2SecurityMode)0x0001,
                Dialects = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30 }
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            ValidateNegotiateInfoRequest parsed = ValidateNegotiateInfoRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2GlobalCapabilities)0x7FU, parsed.Capabilities, What, "Capabilities");
            ComplianceEncodingAssert.Field(Guid1, parsed.ClientGuid, What, "Guid");
            ComplianceEncodingAssert.Field((Smb2SecurityMode)0x0001, parsed.SecurityMode, What, "SecurityMode");
            ComplianceEncodingAssert.Field(3, parsed.Dialects.Length, What, "DialectCount");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            const string Response = "VALIDATE_NEGOTIATE_INFO response";
            byte[] responseBytes = new ComplianceWriter().U32(0x00000045U).Guid(Guid1).U16(0x0001).U16(ComplianceDialects.Revision(dialect == SmbDialect.Smb311 ? SmbDialect.Smb302 : dialect)).ToArray();
            ValidateNegotiateInfoResponse validateResponse = new ValidateNegotiateInfoResponse
            {
                Capabilities = (Smb2GlobalCapabilities)0x45U,
                ServerGuid = Guid1,
                SecurityMode = (Smb2SecurityMode)0x0001,
                Dialect = dialect == SmbDialect.Smb311 ? SmbDialect.Smb302 : dialect
            };
            ComplianceEncodingAssert.Field(24, responseBytes.Length, Response, "the response is 24 bytes");
            ComplianceEncodingAssert.Bytes(responseBytes, validateResponse.ToByteArray(), Response + " encoding");
            ValidateNegotiateInfoResponse parsedResponse = ValidateNegotiateInfoResponse.ReadFrom(responseBytes);
            ComplianceEncodingAssert.Field(validateResponse.Dialect, parsedResponse.Dialect, Response, "Dialect");
            ComplianceEncodingAssert.Field(Guid1, parsedResponse.ServerGuid, Response, "Guid");
            ComplianceEncodingAssert.Bytes(responseBytes, parsedResponse.ToByteArray(), Response + " round trip");
        }

        private static void SnapshotArray()
        {
            const string What = "SRV_SNAPSHOT_ARRAY";
            string first = "@GMT-2024.01.02-03.04.05";
            string second = "@GMT-2023.12.31-23.59.59";
            byte[] tokens = Encoding.Unicode.GetBytes(first + "\0" + second + "\0\0");
            byte[] expected = new ComplianceWriter().U32(3).U32(2).U32((uint)tokens.Length).Bytes(tokens).ToArray();
            SrvSnapshotArray array = new SrvSnapshotArray { NumberOfSnapshots = 3, Snapshots = new string[] { first, second } };
            ComplianceEncodingAssert.Bytes(expected, array.ToByteArray(), What + " encoding");
            SrvSnapshotArray parsed = SrvSnapshotArray.ReadFrom(expected);
            ComplianceEncodingAssert.Field(3U, parsed.NumberOfSnapshots, What, "NumberOfSnapShots");
            ComplianceEncodingAssert.Field(2, parsed.Snapshots.Length, What, "NumberOfSnapShotsReturned");
            ComplianceEncodingAssert.Field(second, parsed.Snapshots[1], What, "SnapShots[1]");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            byte[] noDoubleNull = new ComplianceWriter().U32(1).U32(1).U32(50).Bytes(Encoding.Unicode.GetBytes(first + "\0")).ToArray();
            ComplianceEncodingAssert.Rejects(() => SrvSnapshotArray.ReadFrom(noDoubleNull), What, "a SnapShots array without the final null terminator");
        }

        private static void DfsReferral()
        {
            const string RequestPath = "\\contoso\\dfs\\docs";
            byte[] request = new ComplianceWriter().U16(4).Utf16(RequestPath + "\0").ToArray();
            ComplianceEncodingAssert.Bytes(request, new DfsReferralRequest { MaxReferralLevel = 4, RequestPath = RequestPath }.ToByteArray(), "REQ_GET_DFS_REFERRAL encoding (null-terminated RequestFileName)");
            DfsReferralRequest parsedRequest = DfsReferralRequest.ReadFrom(request);
            ComplianceEncodingAssert.Field((ushort)4, parsedRequest.MaxReferralLevel, "REQ_GET_DFS_REFERRAL", "MaxReferralLevel");
            ComplianceEncodingAssert.Field(RequestPath, parsedRequest.RequestPath, "REQ_GET_DFS_REFERRAL", "RequestFileName");

            byte[] fileName = Encoding.Unicode.GetBytes(RequestPath + "\0");
            byte[] siteName = Encoding.Unicode.GetBytes("Site-A\0");
            byte[] requestData = new ComplianceWriter().U16((ushort)fileName.Length).Bytes(fileName).U16((ushort)siteName.Length).Bytes(siteName).ToArray();
            byte[] requestEx = new ComplianceWriter().U16(4).U16(0x0001).U32((uint)requestData.Length).Bytes(requestData).ToArray();
            DfsReferralRequestEx ex = new DfsReferralRequestEx { MaxReferralLevel = 4, IncludeSiteName = true, RequestFileName = RequestPath, SiteName = "Site-A" };
            ComplianceEncodingAssert.Bytes(requestEx, ex.ToByteArray(), "REQ_GET_DFS_REFERRAL_EX encoding (RequestData is RequestFileNameLength, RequestFileName, SiteNameLength, SiteName)");
            DfsReferralRequestEx parsedEx = DfsReferralRequestEx.ReadFrom(requestEx);
            ComplianceEncodingAssert.Field(RequestPath, parsedEx.RequestFileName, "REQ_GET_DFS_REFERRAL_EX", "RequestFileName");
            ComplianceEncodingAssert.Field("Site-A", parsedEx.SiteName, "REQ_GET_DFS_REFERRAL_EX", "SiteName");
            ComplianceEncodingAssert.Field(true, parsedEx.IncludeSiteName, "REQ_GET_DFS_REFERRAL_EX", "RequestFlags SiteName");
            byte[] noSite = new ComplianceWriter().U16(4).U16(0).U32((uint)(2 + fileName.Length)).U16((ushort)fileName.Length).Bytes(fileName).ToArray();
            ComplianceEncodingAssert.Bytes(noSite, new DfsReferralRequestEx { MaxReferralLevel = 4, RequestFileName = RequestPath }.ToByteArray(), "REQ_GET_DFS_REFERRAL_EX without SiteName");
            ComplianceEncodingAssert.Field(RequestPath, DfsReferralRequestEx.ReadFrom(noSite).RequestFileName, "REQ_GET_DFS_REFERRAL_EX", "RequestFileName without SiteName");

            // RESP_GET_DFS_REFERRAL with one DFS_REFERRAL_V3 entry: 34-byte fixed part, then the three strings,
            // each offset measured from the start of the entry.
            const string DfsPath = "\\contoso\\dfs";
            const string Target = "\\server1\\share";
            byte[] pathBytes = Encoding.Unicode.GetBytes(DfsPath + "\0");
            byte[] targetBytes = Encoding.Unicode.GetBytes(Target + "\0");
            int alternateOffset = 34 + pathBytes.Length;
            int targetOffset = alternateOffset + pathBytes.Length;
            int size = targetOffset + targetBytes.Length;
            byte[] v3 = new ComplianceWriter()
                .U16(24).U16(1).U32(0x00000003U)
                .U16(3).U16((ushort)size).U16(0x0001).U16(0).U32(600).U16(34).U16((ushort)alternateOffset).U16((ushort)targetOffset).Zeros(16)
                .Bytes(pathBytes).Bytes(pathBytes).Bytes(targetBytes)
                .ToArray();
            DfsReferralResponse response = new DfsReferralResponse { PathConsumed = 24, HeaderFlags = (DfsReferralHeaderFlags)0x3U };
            response.EntriesV3.Add(new DfsReferralEntryV3 { VersionNumber = 3, IsRootTarget = true, TimeToLive = 600, DfsPath = DfsPath, DfsAlternatePath = DfsPath, NetworkAddress = Target });
            ComplianceEncodingAssert.Bytes(v3, response.ToByteArray(), "RESP_GET_DFS_REFERRAL with a DFS_REFERRAL_V3 entry");
            DfsReferralResponse parsed = DfsReferralResponse.ReadFrom(v3);
            ComplianceEncodingAssert.Field((ushort)24, parsed.PathConsumed, "RESP_GET_DFS_REFERRAL", "PathConsumed");
            ComplianceEncodingAssert.Field((DfsReferralHeaderFlags)0x3U, parsed.HeaderFlags, "RESP_GET_DFS_REFERRAL", "ReferralHeaderFlags");
            ComplianceEncodingAssert.Field(1, parsed.EntriesV3.Count, "RESP_GET_DFS_REFERRAL", "NumberOfReferrals");
            ComplianceEncodingAssert.Field(true, parsed.EntriesV3[0].IsRootTarget, "DFS_REFERRAL_V3", "ServerType 0x0001 (root target)");
            ComplianceEncodingAssert.Field(600U, parsed.EntriesV3[0].TimeToLive, "DFS_REFERRAL_V3", "TimeToLive");
            ComplianceEncodingAssert.Field(DfsPath, parsed.EntriesV3[0].DfsPath, "DFS_REFERRAL_V3", "DFSPath");
            ComplianceEncodingAssert.Field(Target, parsed.EntriesV3[0].NetworkAddress, "DFS_REFERRAL_V3", "NetworkAddress");
            ComplianceEncodingAssert.Bytes(v3, parsed.ToByteArray(), "RESP_GET_DFS_REFERRAL round trip");

            int v2Alternate = 22 + pathBytes.Length;
            int v2Target = v2Alternate + pathBytes.Length;
            byte[] v2 = new ComplianceWriter()
                .U16(24).U16(1).U32(0)
                .U16(2).U16((ushort)(v2Target + targetBytes.Length)).U16(0).U16(0).U32(0).U32(300).U16(22).U16((ushort)v2Alternate).U16((ushort)v2Target)
                .Bytes(pathBytes).Bytes(pathBytes).Bytes(targetBytes)
                .ToArray();
            DfsReferralResponse responseV2 = new DfsReferralResponse { PathConsumed = 24 };
            responseV2.EntriesV2.Add(new DfsReferralEntryV2 { IsRootTarget = false, TimeToLive = 300, DfsPath = DfsPath, DfsAlternatePath = DfsPath, NetworkAddress = Target });
            ComplianceEncodingAssert.Bytes(v2, responseV2.ToByteArray(), "RESP_GET_DFS_REFERRAL with a DFS_REFERRAL_V2 entry (Proximity 0, ReferralEntryFlags 0)");
            DfsReferralResponse parsedV2 = DfsReferralResponse.ReadFrom(v2);
            ComplianceEncodingAssert.Field(Target, parsedV2.EntriesV2[0].NetworkAddress, "DFS_REFERRAL_V2", "NetworkAddress");
            ComplianceEncodingAssert.Field(300U, parsedV2.EntriesV2[0].TimeToLive, "DFS_REFERRAL_V2", "TimeToLive");
        }
    }
}
