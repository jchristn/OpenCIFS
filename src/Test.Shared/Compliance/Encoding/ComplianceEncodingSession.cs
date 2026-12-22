namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, ECHO and CANCEL ([MS-SMB2] 2.2.5 to 2.2.11, 2.2.28,
    /// 2.2.29, 2.2.30).
    /// </summary>
    internal static class ComplianceEncodingSession
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.SESSION_SETUP_REQUEST", "SessionSetupRequest", "SMB2 SESSION_SETUP request (StructureSize 25, SecurityBufferOffset 0x58 from the header)", "[MS-SMB2] 2.2.5", ComplianceCatalog.AllDialects, SessionSetupRequest));
            items.Add(new ComplianceEncodingItem("ENC.SESSION_SETUP_RESPONSE", "SessionSetupResponse", "SMB2 SESSION_SETUP response (StructureSize 9, SessionFlags, SecurityBufferOffset 0x48)", "[MS-SMB2] 2.2.6", ComplianceCatalog.AllDialects, dialect => SessionSetupResponse()));
            items.Add(new ComplianceEncodingItem("ENC.LOGOFF", "Logoff", "SMB2 LOGOFF request and response (StructureSize 4, Reserved)", "[MS-SMB2] 2.2.7, 2.2.8", ComplianceCatalog.AllDialects, dialect => Fixed4()));
            items.Add(new ComplianceEncodingItem("ENC.TREE_CONNECT_REQUEST", "TreeConnectRequest", "SMB2 TREE_CONNECT request (StructureSize 9, Flags in 3.1.1, PathOffset 0x48, Unicode path)", "[MS-SMB2] 2.2.9", ComplianceCatalog.AllDialects, TreeConnectRequest));
            items.Add(new ComplianceEncodingItem("ENC.TREE_CONNECT_RESPONSE", "TreeConnectResponse", "SMB2 TREE_CONNECT response (StructureSize 16, ShareType, ShareFlags, Capabilities, MaximalAccess)", "[MS-SMB2] 2.2.10", ComplianceCatalog.AllDialects, TreeConnectResponse));
            items.Add(new ComplianceEncodingItem("ENC.TREE_DISCONNECT", "TreeDisconnect", "SMB2 TREE_DISCONNECT request and response (StructureSize 4)", "[MS-SMB2] 2.2.11, 2.2.12", ComplianceCatalog.AllDialects, dialect => Fixed4()));
            items.Add(new ComplianceEncodingItem("ENC.ECHO", "Echo", "SMB2 ECHO request and response (StructureSize 4)", "[MS-SMB2] 2.2.28, 2.2.29", ComplianceCatalog.AllDialects, dialect => Fixed4()));
            items.Add(new ComplianceEncodingItem("ENC.CANCEL", "Cancel", "SMB2 CANCEL request (StructureSize 4)", "[MS-SMB2] 2.2.30", ComplianceCatalog.AllDialects, dialect => Fixed4()));
        }

        private static void SessionSetupRequest(SmbDialect dialect)
        {
            const string What = "SESSION_SETUP request";
            byte flags = ComplianceDialects.IsSmb3(dialect) ? (byte)0x01 : (byte)0x00;
            byte[] token = new byte[] { 0x60, 0x48, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0 };
            byte[] expected = new ComplianceWriter()
                .U16(25)
                .U8(flags)
                .U8(0x02)
                .U32(0x00000001U)
                .U32(0)
                .U16(0x58)
                .U16((ushort)token.Length)
                .U64(0x0000123400005678UL)
                .Bytes(token)
                .ToArray();
            Smb2SessionSetupRequest request = new Smb2SessionSetupRequest
            {
                Flags = flags,
                SecurityMode = (Smb2SecurityMode)0x02,
                Capabilities = (Smb2GlobalCapabilities)0x01U,
                Channel = 0,
                PreviousSessionId = 0x0000123400005678UL,
                SecurityBuffer = token
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2SessionSetupRequest parsed = Smb2SessionSetupRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(flags, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Field((Smb2SecurityMode)0x02, parsed.SecurityMode, What, "SecurityMode (one byte here)");
            ComplianceEncodingAssert.Field((Smb2GlobalCapabilities)0x01U, parsed.Capabilities, What, "Capabilities");
            ComplianceEncodingAssert.Field(0U, parsed.Channel, What, "Channel");
            ComplianceEncodingAssert.Field(0x0000123400005678UL, parsed.PreviousSessionId, What, "PreviousSessionId");
            ComplianceEncodingAssert.FieldBytes(token, parsed.SecurityBuffer, What, "SecurityBuffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            byte[] badOffset = (byte[])expected.Clone();
            badOffset[12] = 0x50;
            ComplianceEncodingAssert.Rejects(() => Smb2SessionSetupRequest.ReadFrom(badOffset), What, "a SecurityBufferOffset inside the fixed part");
        }

        private static void SessionSetupResponse()
        {
            const string What = "SESSION_SETUP response";
            byte[] token = new byte[] { 0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00 };
            byte[] expected = new ComplianceWriter().U16(9).U16(0x0001).U16(0x48).U16((ushort)token.Length).Bytes(token).ToArray();
            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse { SessionFlags = (Smb2SessionFlags)0x0001, SecurityBuffer = token };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2SessionSetupResponse parsed = Smb2SessionSetupResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2SessionFlags)0x0001, parsed.SessionFlags, What, "SessionFlags (SMB2_SESSION_FLAG_IS_GUEST)");
            ComplianceEncodingAssert.FieldBytes(token, parsed.SecurityBuffer, What, "SecurityBuffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            // A final response may carry no security token; the body still has the 8 fixed bytes plus the
            // one-byte Buffer that StructureSize 9 counts, or just the fixed part when SecurityBufferLength is 0.
            Smb2SessionSetupResponse emptyParsed = Smb2SessionSetupResponse.ReadFrom(new ComplianceWriter().U16(9).U16(0x0004).U16(0x48).U16(0).U8(0).ToArray());
            ComplianceEncodingAssert.Field((Smb2SessionFlags)0x0004, emptyParsed.SessionFlags, What, "SessionFlags (SMB2_SESSION_FLAG_ENCRYPT_DATA)");
            ComplianceEncodingAssert.Field(0, emptyParsed.SecurityBuffer.Length, What, "SecurityBufferLength 0");
        }

        private static void Fixed4()
        {
            byte[] expected = new ComplianceWriter().U16(4).U16(0).ToArray();
            Check4(expected, new Smb2LogoffRequest().ToByteArray(), () => Smb2LogoffRequest.ReadFrom(expected).ToByteArray(), "LOGOFF request");
            Check4(expected, new Smb2LogoffResponse().ToByteArray(), () => Smb2LogoffResponse.ReadFrom(expected).ToByteArray(), "LOGOFF response");
            Check4(expected, new Smb2TreeDisconnectRequest().ToByteArray(), () => Smb2TreeDisconnectRequest.ReadFrom(expected).ToByteArray(), "TREE_DISCONNECT request");
            Check4(expected, new Smb2TreeDisconnectResponse().ToByteArray(), () => Smb2TreeDisconnectResponse.ReadFrom(expected).ToByteArray(), "TREE_DISCONNECT response");
            Check4(expected, new Smb2EchoRequest().ToByteArray(), () => Smb2EchoRequest.ReadFrom(expected).ToByteArray(), "ECHO request");
            Check4(expected, new Smb2EchoResponse().ToByteArray(), () => Smb2EchoResponse.ReadFrom(expected).ToByteArray(), "ECHO response");
            Check4(expected, new Smb2CancelRequest().ToByteArray(), () => Smb2CancelRequest.ReadFrom(expected).ToByteArray(), "CANCEL request");
            Check4(expected, new Smb2FlushResponse().ToByteArray(), () => Smb2FlushResponse.ReadFrom(expected).ToByteArray(), "FLUSH response");
            Check4(expected, new Smb2LockResponse().ToByteArray(), () => Smb2LockResponse.ReadFrom(expected).ToByteArray(), "LOCK response");
            byte[] wrong = new ComplianceWriter().U16(5).U16(0).ToArray();
            ComplianceEncodingAssert.Rejects(() => Smb2EchoRequest.ReadFrom(wrong), "ECHO request", "a StructureSize other than 4");
            ComplianceEncodingAssert.Rejects(() => Smb2LogoffRequest.ReadFrom(wrong), "LOGOFF request", "a StructureSize other than 4");
        }

        private static void Check4(byte[] expected, byte[] actual, Func<byte[]> roundTrip, string what)
        {
            ComplianceEncodingAssert.Bytes(expected, actual, what + " encoding");
            ComplianceEncodingAssert.Bytes(expected, roundTrip(), what + " round trip");
        }

        private static void TreeConnectRequest(SmbDialect dialect)
        {
            const string What = "TREE_CONNECT request";
            const string Path = "\\\\server\\share";
            ushort flags = dialect == SmbDialect.Smb311 ? (ushort)0x0002 : (ushort)0;
            byte[] path = System.Text.Encoding.Unicode.GetBytes(Path);
            byte[] expected = new ComplianceWriter().U16(9).U16(flags).U16(0x48).U16((ushort)path.Length).Bytes(path).ToArray();
            Smb2TreeConnectRequest request = new Smb2TreeConnectRequest { Flags = flags, Path = Path };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2TreeConnectRequest parsed = Smb2TreeConnectRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(flags, parsed.Flags, What, "Flags/Reserved");
            ComplianceEncodingAssert.Field(Path, parsed.Path, What, "PathName");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void TreeConnectResponse(SmbDialect dialect)
        {
            const string What = "TREE_CONNECT response";
            uint shareFlags = ComplianceDialects.IsSmb3(dialect) ? 0x00008830U : 0x00000830U;
            uint capabilities = ComplianceDialects.IsSmb3(dialect) ? 0x00000008U : 0U;
            byte[] expected = new ComplianceWriter().U16(16).U8(0x01).U8(0).U32(shareFlags).U32(capabilities).U32(0x001F01FFU).ToArray();
            Smb2TreeConnectResponse response = new Smb2TreeConnectResponse { ShareType = (Smb2ShareType)0x01, ShareFlags = shareFlags, Capabilities = capabilities, MaximalAccess = 0x001F01FFU };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), What + " encoding");
            Smb2TreeConnectResponse parsed = Smb2TreeConnectResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2ShareType)0x01, parsed.ShareType, What, "ShareType (SMB2_SHARE_TYPE_DISK)");
            ComplianceEncodingAssert.Field(shareFlags, parsed.ShareFlags, What, "ShareFlags");
            ComplianceEncodingAssert.Field(capabilities, parsed.Capabilities, What, "Capabilities");
            ComplianceEncodingAssert.Field(0x001F01FFU, parsed.MaximalAccess, What, "MaximalAccess");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Rejects(() => Smb2TreeConnectResponse.ReadFrom(expected.AsMemory(0, 15)), What, "a body shorter than 16 bytes");
        }
    }
}
