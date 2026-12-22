namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The [MS-FSCC] 2.4 directory enumeration classes QUERY_DIRECTORY returns: FileDirectoryInformation (2.4.10),
    /// FileFullDirectoryInformation (2.4.14), FileBothDirectoryInformation (2.4.8), FileIdBothDirectoryInformation
    /// (2.4.17), FileIdFullDirectoryInformation (2.4.18) and FileNamesInformation (2.4.28). Each buffer holds two
    /// entries; the second starts on an 8-byte boundary and the last has NextEntryOffset 0.
    /// </summary>
    internal static class ComplianceEncodingDirectory
    {
        private const string FirstName = "a";
        private const string SecondName = "second.txt";

        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_DIRECTORY_INFORMATION", "FileDirectoryInformation", "FileDirectoryInformation entries (64-byte fixed part, 8-byte aligned chaining)", "[MS-FSCC] 2.4.10", ComplianceCatalog.AllDialects, dialect => Directory()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_FULL_DIRECTORY_INFORMATION", "FileFullDirectoryInformation", "FileFullDirectoryInformation entries (EaSize, 68-byte fixed part)", "[MS-FSCC] 2.4.14", ComplianceCatalog.AllDialects, dialect => FullDirectory()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_BOTH_DIRECTORY_INFORMATION", "FileBothDirectoryInformation", "FileBothDirectoryInformation entries (ShortNameLength, 24-byte ShortName, 94-byte fixed part)", "[MS-FSCC] 2.4.8", ComplianceCatalog.AllDialects, dialect => BothDirectory()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_ID_BOTH_DIRECTORY_INFORMATION", "FileIdBothDirectoryInformation", "FileIdBothDirectoryInformation entries (Reserved2, FileId, 104-byte fixed part)", "[MS-FSCC] 2.4.17", ComplianceCatalog.AllDialects, dialect => IdBothDirectory()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_ID_FULL_DIRECTORY_INFORMATION", "FileIdFullDirectoryInformation", "FileIdFullDirectoryInformation entries (EaSize, Reserved, FileId, 80-byte fixed part)", "[MS-FSCC] 2.4.18", ComplianceCatalog.AllDialects, dialect => IdFullDirectory()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_NAMES_INFORMATION", "FileNamesInformation", "FileNamesInformation entries (12-byte fixed part)", "[MS-FSCC] 2.4.28", ComplianceCatalog.AllDialects, dialect => Names()));
        }

        private static ComplianceWriter Common(ComplianceWriter writer, uint next, uint fileIndex, string name)
        {
            return writer.U32(next).U32(fileIndex).U64(0x10).U64(0x20).U64(0x30).U64(0x40).U64(100).U64(4096).U32(0x20).U32((uint)Encoding.Unicode.GetByteCount(name));
        }

        private static int Align8(int value)
        {
            return (value + 7) & ~7;
        }

        private static byte[] Chain(Func<string, uint, byte[]> entry)
        {
            byte[] first = entry(FirstName, 0);
            int firstLength = Align8(first.Length);
            byte[] firstFinal = entry(FirstName, (uint)firstLength);
            ComplianceWriter writer = new ComplianceWriter().Bytes(firstFinal).Align(8).Bytes(entry(SecondName, 0));
            return writer.ToArray();
        }

        private static void Directory()
        {
            const string What = "FileDirectoryInformation";
            byte[] expected = Chain((name, next) => Common(new ComplianceWriter(), next, 0, name).Utf16(name).ToArray());
            FileDirectoryInformationEntry[] entries = new FileDirectoryInformationEntry[] { DirectoryEntry(FirstName), DirectoryEntry(SecondName) };
            ComplianceEncodingAssert.Bytes(expected, FileDirectoryInformationEntry.EncodeEntries(entries), What + " encoding");
            FileDirectoryInformationEntry[] parsed = FileDirectoryInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field(2, parsed.Length, What, "entry count");
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Field(100UL, parsed[0].EndOfFile, What, "EndOfFile");
            ComplianceEncodingAssert.Field(4096UL, parsed[0].AllocationSize, What, "AllocationSize");
            ComplianceEncodingAssert.Field(0x40UL, parsed[1].ChangeTime, What, "ChangeTime");
            ComplianceEncodingAssert.Bytes(expected, FileDirectoryInformationEntry.EncodeEntries(parsed), What + " round trip");
        }

        private static FileDirectoryInformationEntry DirectoryEntry(string name)
        {
            return new FileDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, FileName = name };
        }

        private static void FullDirectory()
        {
            const string What = "FileFullDirectoryInformation";
            byte[] expected = Chain((name, next) => Common(new ComplianceWriter(), next, 0, name).U32(0).Utf16(name).ToArray());
            FileFullDirectoryInformationEntry[] entries = new FileFullDirectoryInformationEntry[] { FullEntry(FirstName), FullEntry(SecondName) };
            ComplianceEncodingAssert.Bytes(expected, FileFullDirectoryInformationEntry.EncodeEntries(entries), What + " encoding");
            FileFullDirectoryInformationEntry[] parsed = FileFullDirectoryInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Field(0U, parsed[0].EaSize, What, "EaSize");
            ComplianceEncodingAssert.Bytes(expected, FileFullDirectoryInformationEntry.EncodeEntries(parsed), What + " round trip");
        }

        private static FileFullDirectoryInformationEntry FullEntry(string name)
        {
            return new FileFullDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, FileName = name };
        }

        private static byte[] ShortName(string shortName)
        {
            byte[] field = new byte[24];
            byte[] value = Encoding.Unicode.GetBytes(shortName);
            Buffer.BlockCopy(value, 0, field, 0, value.Length);
            return field;
        }

        private static string ShortFor(string name)
        {
            return name == FirstName ? "A" : "SECOND~1.TXT";
        }

        private static void BothDirectory()
        {
            const string What = "FileBothDirectoryInformation";
            byte[] expected = Chain((name, next) => Common(new ComplianceWriter(), next, 0, name).U32(0).U8((byte)Encoding.Unicode.GetByteCount(ShortFor(name))).U8(0).Bytes(ShortName(ShortFor(name))).Utf16(name).ToArray());
            FileBothDirectoryInformationEntry[] entries = new FileBothDirectoryInformationEntry[] { BothEntry(FirstName), BothEntry(SecondName) };
            ComplianceEncodingAssert.Bytes(expected, FileBothDirectoryInformationEntry.EncodeEntries(entries), What + " encoding");
            FileBothDirectoryInformationEntry[] parsed = FileBothDirectoryInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field("SECOND~1.TXT", parsed[1].ShortName, What, "ShortName[1]");
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Bytes(expected, FileBothDirectoryInformationEntry.EncodeEntries(parsed), What + " round trip");
        }

        private static FileBothDirectoryInformationEntry BothEntry(string name)
        {
            return new FileBothDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, ShortName = ShortFor(name), FileName = name };
        }

        private static void IdBothDirectory()
        {
            const string What = "FileIdBothDirectoryInformation";
            byte[] expected = Chain((name, next) => Common(new ComplianceWriter(), next, 0, name).U32(0).U8((byte)Encoding.Unicode.GetByteCount(ShortFor(name))).U8(0).Bytes(ShortName(ShortFor(name))).U16(0).U64(name == FirstName ? 0x1001UL : 0x1002UL).Utf16(name).ToArray());
            FileIdBothDirectoryInformationEntry[] entries = new FileIdBothDirectoryInformationEntry[] { IdBothEntry(FirstName, 0x1001), IdBothEntry(SecondName, 0x1002) };
            ComplianceEncodingAssert.Bytes(expected, FileIdBothDirectoryInformationEntry.EncodeEntries(entries), What + " encoding");
            FileIdBothDirectoryInformationEntry[] parsed = FileIdBothDirectoryInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field(0x1002UL, parsed[1].FileId, What, "FileId[1]");
            ComplianceEncodingAssert.Field("A", parsed[0].ShortName, What, "ShortName[0]");
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Bytes(expected, FileIdBothDirectoryInformationEntry.EncodeEntries(parsed), What + " round trip");
        }

        private static FileIdBothDirectoryInformationEntry IdBothEntry(string name, ulong fileId)
        {
            return new FileIdBothDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, ShortName = ShortFor(name), FileId = fileId, FileName = name };
        }

        private static void IdFullDirectory()
        {
            const string What = "FileIdFullDirectoryInformation";
            byte[] expected = Chain((name, next) => Common(new ComplianceWriter(), next, 0, name).U32(0).U32(0).U64(name == FirstName ? 0x2001UL : 0x2002UL).Utf16(name).ToArray());
            FileIdFullDirectoryInformationEntry[] entries = new FileIdFullDirectoryInformationEntry[]
            {
                new FileIdFullDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, FileId = 0x2001, FileName = FirstName },
                new FileIdFullDirectoryInformationEntry { CreationTime = 0x10, LastAccessTime = 0x20, LastWriteTime = 0x30, ChangeTime = 0x40, EndOfFile = 100, AllocationSize = 4096, FileAttributes = (FileAttributes)0x20U, FileId = 0x2002, FileName = SecondName }
            };
            ComplianceEncodingAssert.Bytes(expected, FileIdFullDirectoryInformationEntry.EncodeEntries(entries), What + " encoding");
            FileIdFullDirectoryInformationEntry[] parsed = FileIdFullDirectoryInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field(0x2001UL, parsed[0].FileId, What, "FileId[0]");
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
            ComplianceEncodingAssert.Bytes(expected, FileIdFullDirectoryInformationEntry.EncodeEntries(parsed), What + " round trip");
        }

        private static void Names()
        {
            const string What = "FileNamesInformation";
            byte[] expected = Chain((name, next) => new ComplianceWriter().U32(next).U32(name == FirstName ? 1U : 2U).U32((uint)Encoding.Unicode.GetByteCount(name)).Utf16(name).ToArray());
            FileNamesInformationEntry[] parsed = FileNamesInformationEntry.DecodeEntries(expected);
            ComplianceEncodingAssert.Field(2, parsed.Length, What, "entry count");
            ComplianceEncodingAssert.Field(1U, parsed[0].FileIndex, What, "FileIndex[0]");
            ComplianceEncodingAssert.Field(FirstName, parsed[0].FileName, What, "FileName[0]");
            ComplianceEncodingAssert.Field(SecondName, parsed[1].FileName, What, "FileName[1]");
        }
    }
}
