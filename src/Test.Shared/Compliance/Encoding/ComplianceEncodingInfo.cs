namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// QUERY_DIRECTORY, CHANGE_NOTIFY (with FILE_NOTIFY_INFORMATION), QUERY_INFO and SET_INFO ([MS-SMB2] 2.2.33 to
    /// 2.2.40, [MS-FSCC] 2.7.1).
    /// </summary>
    internal static class ComplianceEncodingInfo
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.QUERY_DIRECTORY_REQUEST", "QueryDirectoryRequest", "SMB2 QUERY_DIRECTORY request (StructureSize 33, FileNameOffset 0x60, Unicode pattern)", "[MS-SMB2] 2.2.33", ComplianceCatalog.AllDialects, dialect => QueryDirectoryRequest()));
            items.Add(new ComplianceEncodingItem("ENC.QUERY_DIRECTORY_RESPONSE", "QueryDirectoryResponse", "SMB2 QUERY_DIRECTORY response (StructureSize 9, OutputBufferOffset 0x48)", "[MS-SMB2] 2.2.34", ComplianceCatalog.AllDialects, dialect => QueryDirectoryResponse()));
            items.Add(new ComplianceEncodingItem("ENC.CHANGE_NOTIFY_REQUEST", "ChangeNotifyRequest", "SMB2 CHANGE_NOTIFY request (StructureSize 32, SMB2_WATCH_TREE, CompletionFilter)", "[MS-SMB2] 2.2.35", ComplianceCatalog.AllDialects, dialect => ChangeNotifyRequest()));
            items.Add(new ComplianceEncodingItem("ENC.CHANGE_NOTIFY_RESPONSE", "ChangeNotifyResponse", "SMB2 CHANGE_NOTIFY response with FILE_NOTIFY_INFORMATION entries (NextEntryOffset a multiple of 4, every FileName padded to 4)", "[MS-SMB2] 2.2.36, [MS-FSCC] 2.7.1", ComplianceCatalog.AllDialects, dialect => ChangeNotifyResponse()));
            items.Add(new ComplianceEncodingItem("ENC.QUERY_INFO_REQUEST", "QueryInfoRequest", "SMB2 QUERY_INFO request (StructureSize 41, InputBufferOffset 0x68 when input is present)", "[MS-SMB2] 2.2.37", ComplianceCatalog.AllDialects, dialect => QueryInfoRequest()));
            items.Add(new ComplianceEncodingItem("ENC.QUERY_INFO_RESPONSE", "QueryInfoResponse", "SMB2 QUERY_INFO response (StructureSize 9, OutputBufferOffset 0x48)", "[MS-SMB2] 2.2.38", ComplianceCatalog.AllDialects, dialect => QueryInfoResponse()));
            items.Add(new ComplianceEncodingItem("ENC.SET_INFO", "SetInfo", "SMB2 SET_INFO request (StructureSize 33, BufferOffset 0x60) and response (StructureSize 2)", "[MS-SMB2] 2.2.39, 2.2.40", ComplianceCatalog.AllDialects, dialect => SetInfo()));
        }

        private static void QueryDirectoryRequest()
        {
            const string What = "QUERY_DIRECTORY request";
            byte[] pattern = Encoding.Unicode.GetBytes("*.txt");
            byte[] expected = new ComplianceWriter().U8(33).U8(0).U8(0x25).U8(0x01).U32(0).U64(0x10).U64(0x20).U16(0x60).U16((ushort)pattern.Length).U32(65536).Bytes(pattern).ToArray();
            Smb2QueryDirectoryRequest request = new Smb2QueryDirectoryRequest
            {
                FileInfoClass = FileInformationClass.IdBothDirectoryInformation,
                Flags = (Smb2QueryDirectoryFlags)0x01,
                FileIndex = 0,
                PersistentFileId = 0x10,
                VolatileFileId = 0x20,
                OutputBufferLength = 65536,
                FileNamePattern = "*.txt"
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2QueryDirectoryRequest parsed = Smb2QueryDirectoryRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(FileInformationClass.IdBothDirectoryInformation, parsed.FileInfoClass, What, "FileInformationClass");
            ComplianceEncodingAssert.Field((Smb2QueryDirectoryFlags)0x01, parsed.Flags, What, "Flags (SMB2_RESTART_SCANS)");
            ComplianceEncodingAssert.Field(0x10UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(65536U, parsed.OutputBufferLength, What, "OutputBufferLength");
            ComplianceEncodingAssert.Field("*.txt", parsed.FileNamePattern, What, "Buffer (search pattern)");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void QueryDirectoryResponse()
        {
            const string What = "QUERY_DIRECTORY response";
            byte[] output = ComplianceEncodingAssert.Sequence(13, 0x01);
            byte[] expected = new ComplianceWriter().U16(9).U16(0x48).U32(13).Bytes(output).ToArray();
            ComplianceEncodingAssert.Bytes(expected, new Smb2QueryDirectoryResponse { OutputBuffer = output }.ToByteArray(), What + " encoding");
            Smb2QueryDirectoryResponse parsed = Smb2QueryDirectoryResponse.ReadFrom(expected);
            ComplianceEncodingAssert.FieldBytes(output, parsed.OutputBuffer, What, "Buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Field(0, Smb2QueryDirectoryResponse.ReadFrom(PaddedEmpty()).OutputBuffer.Length, What, "an empty response with the one-byte Buffer StructureSize 9 counts");
        }

        internal static byte[] PaddedEmpty()
        {
            return new ComplianceWriter().U16(9).U16(0).U32(0).U8(0).ToArray();
        }

        private static void ChangeNotifyRequest()
        {
            const string What = "CHANGE_NOTIFY request";
            byte[] expected = new ComplianceWriter().U16(32).U16(0x0001).U32(4096).U64(0x30).U64(0x40).U32(0x00000017U).U32(0).ToArray();
            Smb2ChangeNotifyRequest request = new Smb2ChangeNotifyRequest
            {
                Flags = (Smb2ChangeNotifyFlags)0x0001,
                OutputBufferLength = 4096,
                PersistentFileId = 0x30,
                VolatileFileId = 0x40,
                CompletionFilter = (FileNotifyChangeFilter)0x17U
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2ChangeNotifyRequest parsed = Smb2ChangeNotifyRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2ChangeNotifyFlags)0x0001, parsed.Flags, What, "Flags (SMB2_WATCH_TREE)");
            ComplianceEncodingAssert.Field(4096U, parsed.OutputBufferLength, What, "OutputBufferLength");
            ComplianceEncodingAssert.Field((FileNotifyChangeFilter)0x17U, parsed.CompletionFilter, What, "CompletionFilter");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void ChangeNotifyResponse()
        {
            const string What = "FILE_NOTIFY_INFORMATION";
            byte[] firstName = Encoding.Unicode.GetBytes("a.txt");
            byte[] secondName = Encoding.Unicode.GetBytes("dir\\b.txt");

            // 12 + 10 = 22 bytes, padded to 24; 12 + 18 = 30 bytes, padded to 32 (the last entry too).
            byte[] entries = new ComplianceWriter()
                .U32(24).U32(0x00000001U).U32((uint)firstName.Length).Bytes(firstName).Align(4)
                .U32(0).U32(0x00000005U).U32((uint)secondName.Length).Bytes(secondName).Align(4)
                .ToArray();
            ComplianceEncodingAssert.Field(56, entries.Length, What, "both entries padded to 4 bytes");
            FileNotifyInformation[] list = new FileNotifyInformation[]
            {
                new FileNotifyInformation { Action = (FileNotifyAction)0x1U, FileName = "a.txt" },
                new FileNotifyInformation { Action = (FileNotifyAction)0x5U, FileName = "dir\\b.txt" }
            };
            ComplianceEncodingAssert.Bytes(entries, FileNotifyInformation.EncodeEntries(list), What + " encoding");
            FileNotifyInformation[] parsedEntries = FileNotifyInformation.DecodeEntries(entries);
            ComplianceEncodingAssert.Field(2, parsedEntries.Length, What, "entry count");
            ComplianceEncodingAssert.Field((FileNotifyAction)0x1U, parsedEntries[0].Action, What, "Action[0] (FILE_ACTION_ADDED)");
            ComplianceEncodingAssert.Field((FileNotifyAction)0x5U, parsedEntries[1].Action, What, "Action[1] (FILE_ACTION_RENAMED_NEW_NAME)");
            ComplianceEncodingAssert.Field("dir\\b.txt", parsedEntries[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Field(2, FileNotifyInformation.DecodeEntries(entries.AsMemory(0, entries.Length - 2)).Length, What, "an unpadded terminal entry is also read");

            const string Response = "CHANGE_NOTIFY response";
            byte[] expected = new ComplianceWriter().U16(9).U16(0x48).U32((uint)entries.Length).Bytes(entries).ToArray();
            ComplianceEncodingAssert.Bytes(expected, new Smb2ChangeNotifyResponse { OutputBuffer = entries }.ToByteArray(), Response + " encoding");
            Smb2ChangeNotifyResponse parsed = Smb2ChangeNotifyResponse.ReadFrom(expected);
            ComplianceEncodingAssert.FieldBytes(entries, parsed.OutputBuffer, Response, "Buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), Response + " round trip");
            ComplianceEncodingAssert.Field(0, Smb2ChangeNotifyResponse.ReadFrom(PaddedEmpty()).OutputBuffer.Length, Response, "an empty response with the one-byte Buffer StructureSize 9 counts");
        }

        private static void QueryInfoRequest()
        {
            const string What = "QUERY_INFO request";
            byte[] expected = new ComplianceWriter().U16(41).U8(0x01).U8(0x12).U32(4096).U16(0).U16(0).U32(0).U32(0).U32(0).U64(0x50).U64(0x60).ToArray();
            Smb2QueryInfoRequest request = new Smb2QueryInfoRequest
            {
                InfoType = (Smb2InfoType)0x01,
                FileInfoClass = FileInformationClass.AllInformation,
                OutputBufferLength = 4096,
                PersistentFileId = 0x50,
                VolatileFileId = 0x60
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding (no input buffer)");
            Smb2QueryInfoRequest parsed = Smb2QueryInfoRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2InfoType)0x01, parsed.InfoType, What, "InfoType (SMB2_0_INFO_FILE)");
            ComplianceEncodingAssert.Field(FileInformationClass.AllInformation, parsed.FileInfoClass, What, "FileInfoClass");
            ComplianceEncodingAssert.Field(4096U, parsed.OutputBufferLength, What, "OutputBufferLength");
            ComplianceEncodingAssert.Field(0x60UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");

            byte[] input = ComplianceEncodingAssert.Sequence(9, 0x70);
            byte[] withInput = new ComplianceWriter().U16(41).U8(0x03).U8(0).U32(512).U16(0x68).U16(0).U32(9).U32(0x00000007U).U32(0).U64(1).U64(2).Bytes(input).ToArray();
            Smb2QueryInfoRequest security = new Smb2QueryInfoRequest
            {
                InfoType = (Smb2InfoType)0x03,
                FileInfoClass = (FileInformationClass)0,
                OutputBufferLength = 512,
                AdditionalInformation = 7,
                PersistentFileId = 1,
                VolatileFileId = 2,
                InputBuffer = input
            };
            ComplianceEncodingAssert.Bytes(withInput, security.ToByteArray(), What + " with input (SMB2_0_INFO_SECURITY, AdditionalInformation)");
            Smb2QueryInfoRequest parsedSecurity = Smb2QueryInfoRequest.ReadFrom(withInput);
            ComplianceEncodingAssert.Field(7U, parsedSecurity.AdditionalInformation, What, "AdditionalInformation");
            ComplianceEncodingAssert.FieldBytes(input, parsedSecurity.InputBuffer, What, "input buffer");
        }

        private static void QueryInfoResponse()
        {
            const string What = "QUERY_INFO response";
            byte[] output = ComplianceEncodingAssert.Sequence(40, 0x01);
            byte[] expected = new ComplianceWriter().U16(9).U16(0x48).U32(40).Bytes(output).ToArray();
            ComplianceEncodingAssert.Bytes(expected, new Smb2QueryInfoResponse { OutputBuffer = output }.ToByteArray(), What + " encoding");
            Smb2QueryInfoResponse parsed = Smb2QueryInfoResponse.ReadFrom(expected);
            ComplianceEncodingAssert.FieldBytes(output, parsed.OutputBuffer, What, "Buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Field(0, Smb2QueryInfoResponse.ReadFrom(PaddedEmpty()).OutputBuffer.Length, What, "an empty response with the one-byte Buffer StructureSize 9 counts");
        }

        private static void SetInfo()
        {
            const string What = "SET_INFO request";
            byte[] buffer = new ComplianceWriter().U64(1234).ToArray();
            byte[] expected = new ComplianceWriter().U16(33).U8(0x01).U8(0x14).U32(8).U16(0x60).U16(0).U32(0).U64(0x70).U64(0x80).Bytes(buffer).ToArray();
            Smb2SetInfoRequest request = new Smb2SetInfoRequest
            {
                InfoType = (Smb2InfoType)0x01,
                FileInfoClass = FileInformationClass.EndOfFileInformation,
                PersistentFileId = 0x70,
                VolatileFileId = 0x80,
                Buffer = buffer
            };
            ComplianceEncodingAssert.Bytes(expected, request.ToByteArray(), What + " encoding");
            Smb2SetInfoRequest parsed = Smb2SetInfoRequest.ReadFrom(expected);
            ComplianceEncodingAssert.Field(FileInformationClass.EndOfFileInformation, parsed.FileInfoClass, What, "FileInfoClass");
            ComplianceEncodingAssert.Field(0x80UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.FieldBytes(buffer, parsed.Buffer, What, "Buffer");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
            ComplianceEncodingAssert.Bytes(new ComplianceWriter().U16(2).ToArray(), new Smb2SetInfoResponse().ToByteArray(), "SET_INFO response encoding");
            Smb2SetInfoResponse.ReadFrom(new ComplianceWriter().U16(2).ToArray());
        }
    }
}
