namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The [MS-FSCC] 2.4 file information classes and 2.5 file system information classes the library models.
    /// </summary>
    internal static class ComplianceEncodingFscc
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_BASIC_INFORMATION", "FileBasicInformation", "FileBasicInformation (40 bytes, four FILETIMEs, FileAttributes, Reserved)", "[MS-FSCC] 2.4.7", ComplianceCatalog.AllDialects, dialect => Basic()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_STANDARD_INFORMATION", "FileStandardInformation", "FileStandardInformation (24 bytes, DeletePending and Directory bytes, Reserved)", "[MS-FSCC] 2.4.47", ComplianceCatalog.AllDialects, dialect => Standard()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_ALL_INFORMATION", "FileAllInformation", "FileAllInformation (Basic, Standard, Internal, Ea, Access, Position, Mode, Alignment, Name)", "[MS-FSCC] 2.4.2", ComplianceCatalog.AllDialects, dialect => All()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_SMALL_CLASSES", "FileSmallInformationClasses", "FileInternalInformation, FileEndOfFileInformation, FileAllocationInformation, FileDispositionInformation, FileAttributeTagInformation, FileNameInformation", "[MS-FSCC] 2.4.4, 2.4.6, 2.4.11, 2.4.13, 2.4.22, 2.4.27", ComplianceCatalog.AllDialects, dialect => Small()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_NETWORK_OPEN_INFORMATION", "FileNetworkOpenInformation", "FileNetworkOpenInformation (56 bytes)", "[MS-FSCC] 2.4.29", ComplianceCatalog.AllDialects, dialect => NetworkOpen()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_RENAME_INFORMATION_TYPE2", "FileRenameInformationType2", "FILE_RENAME_INFORMATION_TYPE_2 (ReplaceIfExists, 7 reserved bytes, 64-bit RootDirectory, FileNameLength, FileName)", "[MS-FSCC] 2.4.37.2", ComplianceCatalog.AllDialects, dialect => Rename()));
            items.Add(new ComplianceEncodingItem("ENC.FSCC.FILE_FS_CLASSES", "FileFsInformationClasses", "FileFsVolumeInformation, FileFsSizeInformation, FileFsFullSizeInformation, FileFsDeviceInformation, FileFsAttributeInformation, FileFsSectorSizeInformation", "[MS-FSCC] 2.5.1, 2.5.4, 2.5.7, 2.5.8, 2.5.9, 2.5.10", ComplianceCatalog.AllDialects, dialect => FileSystem()));
        }

        private static void Basic()
        {
            const string What = "FileBasicInformation";
            byte[] expected = new ComplianceWriter().U64(1).U64(2).U64(3).U64(4).U32(0x00000021U).U32(0).ToArray();
            FileBasicInformation info = new FileBasicInformation { CreationTime = 1, LastAccessTime = 2, LastWriteTime = 3, ChangeTime = 4, FileAttributes = (FileAttributes)0x21U };
            ComplianceEncodingAssert.Bytes(expected, info.ToByteArray(), What + " encoding");
            FileBasicInformation parsed = FileBasicInformation.ReadFrom(expected);
            ComplianceEncodingAssert.Field(1UL, parsed.CreationTime, What, "CreationTime");
            ComplianceEncodingAssert.Field(2UL, parsed.LastAccessTime, What, "LastAccessTime");
            ComplianceEncodingAssert.Field(3UL, parsed.LastWriteTime, What, "LastWriteTime");
            ComplianceEncodingAssert.Field(4UL, parsed.ChangeTime, What, "ChangeTime");
            ComplianceEncodingAssert.Field((FileAttributes)0x21U, parsed.FileAttributes, What, "FileAttributes");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void Standard()
        {
            const string What = "FileStandardInformation";
            byte[] expected = new ComplianceWriter().U64(4096).U64(10).U32(1).U8(1).U8(0).U16(0).ToArray();
            FileStandardInformation info = new FileStandardInformation { AllocationSize = 4096, EndOfFile = 10, NumberOfLinks = 1, DeletePending = true, Directory = false };
            ComplianceEncodingAssert.Bytes(expected, info.ToByteArray(), What + " encoding");
            FileStandardInformation parsed = FileStandardInformation.ReadFrom(expected);
            ComplianceEncodingAssert.Field(4096UL, parsed.AllocationSize, What, "AllocationSize");
            ComplianceEncodingAssert.Field(10UL, parsed.EndOfFile, What, "EndOfFile");
            ComplianceEncodingAssert.Field(1U, parsed.NumberOfLinks, What, "NumberOfLinks");
            ComplianceEncodingAssert.Field(true, parsed.DeletePending, What, "DeletePending");
            ComplianceEncodingAssert.Field(false, parsed.Directory, What, "Directory");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void All()
        {
            const string What = "FileAllInformation";
            byte[] name = Encoding.Unicode.GetBytes("\\dir\\a.txt");
            byte[] expected = new ComplianceWriter()
                .U64(1).U64(2).U64(3).U64(4).U32(0x20).U32(0)
                .U64(4096).U64(10).U32(1).U8(0).U8(0).U16(0)
                .U64(0x0000000000ABCDEFUL)
                .U32(0)
                .U32(0x0012019FU)
                .U64(5)
                .U32(0x00000020U)
                .U32(0)
                .U32((uint)name.Length).Bytes(name)
                .ToArray();
            FileAllInformation info = new FileAllInformation
            {
                BasicInformation = new FileBasicInformation { CreationTime = 1, LastAccessTime = 2, LastWriteTime = 3, ChangeTime = 4, FileAttributes = (FileAttributes)0x20U },
                StandardInformation = new FileStandardInformation { AllocationSize = 4096, EndOfFile = 10, NumberOfLinks = 1 },
                InternalIndexNumber = 0xABCDEF,
                EaSize = 0,
                AccessFlags = 0x0012019FU,
                CurrentByteOffset = 5,
                Mode = 0x20,
                AlignmentRequirement = 0,
                NameInformation = new FileNameInformation { FileName = "\\dir\\a.txt" }
            };
            ComplianceEncodingAssert.Bytes(expected, info.ToByteArray(), What + " encoding");
            FileAllInformation parsed = FileAllInformation.ReadFrom(expected);
            ComplianceEncodingAssert.Field(4UL, parsed.BasicInformation.ChangeTime, What, "BasicInformation.ChangeTime");
            ComplianceEncodingAssert.Field(10UL, parsed.StandardInformation.EndOfFile, What, "StandardInformation.EndOfFile");
            ComplianceEncodingAssert.Field(0xABCDEFUL, parsed.InternalIndexNumber, What, "InternalInformation.IndexNumber");
            ComplianceEncodingAssert.Field(0x0012019FU, parsed.AccessFlags, What, "AccessInformation.AccessFlags");
            ComplianceEncodingAssert.Field(5UL, parsed.CurrentByteOffset, What, "PositionInformation.CurrentByteOffset");
            ComplianceEncodingAssert.Field(0x20U, parsed.Mode, What, "ModeInformation.Mode");
            ComplianceEncodingAssert.Field("\\dir\\a.txt", parsed.NameInformation.FileName, What, "NameInformation.FileName");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void Small()
        {
            byte[] internalBytes = new ComplianceWriter().U64(0x1122334455667788UL).ToArray();
            ComplianceEncodingAssert.Bytes(internalBytes, new FileInternalInformation { IndexNumber = 0x1122334455667788UL }.ToByteArray(), "FileInternalInformation encoding");
            ComplianceEncodingAssert.Field(0x1122334455667788UL, FileInternalInformation.ReadFrom(internalBytes).IndexNumber, "FileInternalInformation", "IndexNumber");

            byte[] eof = new ComplianceWriter().U64(777).ToArray();
            ComplianceEncodingAssert.Bytes(eof, new FileEndOfFileInformation { EndOfFile = 777 }.ToByteArray(), "FileEndOfFileInformation encoding");
            ComplianceEncodingAssert.Field(777UL, FileEndOfFileInformation.ReadFrom(eof).EndOfFile, "FileEndOfFileInformation", "EndOfFile");

            byte[] allocation = new ComplianceWriter().U64(8192).ToArray();
            ComplianceEncodingAssert.Bytes(allocation, new FileAllocationInformation { AllocationSize = 8192 }.ToByteArray(), "FileAllocationInformation encoding");
            ComplianceEncodingAssert.Field(8192UL, FileAllocationInformation.ReadFrom(allocation).AllocationSize, "FileAllocationInformation", "AllocationSize");

            byte[] disposition = new byte[] { 0x01 };
            ComplianceEncodingAssert.Bytes(disposition, new FileDispositionInformation { DeletePending = true }.ToByteArray(), "FileDispositionInformation encoding");
            ComplianceEncodingAssert.Field(true, FileDispositionInformation.ReadFrom(disposition).DeletePending, "FileDispositionInformation", "DeletePending");

            byte[] tag = new ComplianceWriter().U32(0x00000400U).U32(0xA000000CU).ToArray();
            ComplianceEncodingAssert.Bytes(tag, new FileAttributeTagInformation { FileAttributes = (FileAttributes)0x400U, ReparseTag = 0xA000000CU }.ToByteArray(), "FileAttributeTagInformation encoding");
            FileAttributeTagInformation parsedTag = FileAttributeTagInformation.ReadFrom(tag);
            ComplianceEncodingAssert.Field((FileAttributes)0x400U, parsedTag.FileAttributes, "FileAttributeTagInformation", "FileAttributes");
            ComplianceEncodingAssert.Field(0xA000000CU, parsedTag.ReparseTag, "FileAttributeTagInformation", "ReparseTag (IO_REPARSE_TAG_SYMLINK)");

            byte[] nameBytes = Encoding.Unicode.GetBytes("\\x");
            byte[] name = new ComplianceWriter().U32((uint)nameBytes.Length).Bytes(nameBytes).ToArray();
            ComplianceEncodingAssert.Bytes(name, new FileNameInformation { FileName = "\\x" }.ToByteArray(), "FileNameInformation encoding");
            ComplianceEncodingAssert.Field("\\x", FileNameInformation.ReadFrom(name).FileName, "FileNameInformation", "FileName");
        }

        private static void NetworkOpen()
        {
            const string What = "FileNetworkOpenInformation";
            byte[] expected = new ComplianceWriter().U64(1).U64(2).U64(3).U64(4).U64(4096).U64(100).U32(0x80).U32(0).ToArray();
            FileNetworkOpenInformation info = new FileNetworkOpenInformation { CreationTime = 1, LastAccessTime = 2, LastWriteTime = 3, ChangeTime = 4, AllocationSize = 4096, EndOfFile = 100, FileAttributes = (FileAttributes)0x80U };
            ComplianceEncodingAssert.Field(56, expected.Length, What, "the structure is 56 bytes");
            ComplianceEncodingAssert.Bytes(expected, info.ToByteArray(), What + " encoding");
            FileNetworkOpenInformation parsed = FileNetworkOpenInformation.ReadFrom(expected);
            ComplianceEncodingAssert.Field(4096UL, parsed.AllocationSize, What, "AllocationSize");
            ComplianceEncodingAssert.Field(100UL, parsed.EndOfFile, What, "EndOfFile");
            ComplianceEncodingAssert.Field((FileAttributes)0x80U, parsed.FileAttributes, What, "FileAttributes");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void Rename()
        {
            const string What = "FILE_RENAME_INFORMATION_TYPE_2";
            byte[] name = Encoding.Unicode.GetBytes("dir\\new.txt");
            byte[] expected = new ComplianceWriter().U8(1).Zeros(7).U64(0).U32((uint)name.Length).Bytes(name).ToArray();
            FileRenameInformationType2 info = new FileRenameInformationType2 { ReplaceIfExists = true, RootDirectory = 0, FileName = "dir\\new.txt" };
            ComplianceEncodingAssert.Bytes(expected, info.ToByteArray(), What + " encoding");
            FileRenameInformationType2 parsed = FileRenameInformationType2.ReadFrom(expected);
            ComplianceEncodingAssert.Field(true, parsed.ReplaceIfExists, What, "ReplaceIfExists");
            ComplianceEncodingAssert.Field(0UL, parsed.RootDirectory, What, "RootDirectory");
            ComplianceEncodingAssert.Field("dir\\new.txt", parsed.FileName, What, "FileName");
            ComplianceEncodingAssert.Bytes(expected, parsed.ToByteArray(), What + " round trip");
        }

        private static void FileSystem()
        {
            byte[] label = Encoding.Unicode.GetBytes("DATA");
            byte[] volume = new ComplianceWriter().U64(0x01D0000000000000UL).U32(0xCAFEBABEU).U32((uint)label.Length).U8(0).U8(0).Bytes(label).ToArray();
            FileFsVolumeInformation volumeInfo = new FileFsVolumeInformation { VolumeCreationTime = 0x01D0000000000000UL, VolumeSerialNumber = 0xCAFEBABEU, SupportsObjects = false, VolumeLabel = "DATA" };
            ComplianceEncodingAssert.Bytes(volume, volumeInfo.ToByteArray(), "FileFsVolumeInformation encoding");
            FileFsVolumeInformation parsedVolume = FileFsVolumeInformation.ReadFrom(volume);
            ComplianceEncodingAssert.Field(0xCAFEBABEU, parsedVolume.VolumeSerialNumber, "FileFsVolumeInformation", "VolumeSerialNumber");
            ComplianceEncodingAssert.Field("DATA", parsedVolume.VolumeLabel, "FileFsVolumeInformation", "VolumeLabel");

            byte[] size = new ComplianceWriter().U64(1000).U64(400).U32(8).U32(512).ToArray();
            ComplianceEncodingAssert.Bytes(size, new FileFsSizeInformation { TotalAllocationUnits = 1000, AvailableAllocationUnits = 400, SectorsPerAllocationUnit = 8, BytesPerSector = 512 }.ToByteArray(), "FileFsSizeInformation encoding");
            FileFsSizeInformation parsedSize = FileFsSizeInformation.ReadFrom(size);
            ComplianceEncodingAssert.Field(400UL, parsedSize.AvailableAllocationUnits, "FileFsSizeInformation", "AvailableAllocationUnits");
            ComplianceEncodingAssert.Field(512U, parsedSize.BytesPerSector, "FileFsSizeInformation", "BytesPerSector");

            byte[] fullSize = new ComplianceWriter().U64(1000).U64(300).U64(400).U32(8).U32(512).ToArray();
            ComplianceEncodingAssert.Bytes(fullSize, new FileFsFullSizeInformation { TotalAllocationUnits = 1000, CallerAvailableAllocationUnits = 300, ActualAvailableAllocationUnits = 400, SectorsPerAllocationUnit = 8, BytesPerSector = 512 }.ToByteArray(), "FileFsFullSizeInformation encoding");
            FileFsFullSizeInformation parsedFull = FileFsFullSizeInformation.ReadFrom(fullSize);
            ComplianceEncodingAssert.Field(300UL, parsedFull.CallerAvailableAllocationUnits, "FileFsFullSizeInformation", "CallerAvailableAllocationUnits");
            ComplianceEncodingAssert.Field(400UL, parsedFull.ActualAvailableAllocationUnits, "FileFsFullSizeInformation", "ActualAvailableAllocationUnits");

            byte[] device = new ComplianceWriter().U32(0x00000007U).U32(0x00000020U).ToArray();
            ComplianceEncodingAssert.Bytes(device, new FileFsDeviceInformation { DeviceType = (FileSystemDeviceType)0x7U, Characteristics = (FileSystemDeviceCharacteristics)0x20U }.ToByteArray(), "FileFsDeviceInformation encoding");
            FileFsDeviceInformation parsedDevice = FileFsDeviceInformation.ReadFrom(device);
            ComplianceEncodingAssert.Field((FileSystemDeviceType)0x7U, parsedDevice.DeviceType, "FileFsDeviceInformation", "DeviceType (FILE_DEVICE_DISK)");
            ComplianceEncodingAssert.Field((FileSystemDeviceCharacteristics)0x20U, parsedDevice.Characteristics, "FileFsDeviceInformation", "Characteristics");

            byte[] fsName = Encoding.Unicode.GetBytes("NTFS");
            byte[] attribute = new ComplianceWriter().U32(0x0000008FU).U32(255).U32((uint)fsName.Length).Bytes(fsName).ToArray();
            ComplianceEncodingAssert.Bytes(attribute, new FileFsAttributeInformation { FileSystemAttributes = (FileSystemAttributesFlags)0x8FU, MaximumComponentNameLength = 255, FileSystemName = "NTFS" }.ToByteArray(), "FileFsAttributeInformation encoding");
            FileFsAttributeInformation parsedAttribute = FileFsAttributeInformation.ReadFrom(attribute);
            ComplianceEncodingAssert.Field((FileSystemAttributesFlags)0x8FU, parsedAttribute.FileSystemAttributes, "FileFsAttributeInformation", "FileSystemAttributes");
            ComplianceEncodingAssert.Field(255, parsedAttribute.MaximumComponentNameLength, "FileFsAttributeInformation", "MaximumComponentNameLength");
            ComplianceEncodingAssert.Field("NTFS", parsedAttribute.FileSystemName, "FileFsAttributeInformation", "FileSystemName");

            byte[] sector = new ComplianceWriter().U32(512).U32(4096).U32(4096).U32(4096).U32(0x0000000BU).U32(0).U32(0).ToArray();
            FileFsSectorSizeInformation sectorInfo = new FileFsSectorSizeInformation
            {
                LogicalBytesPerSector = 512,
                PhysicalBytesPerSectorForAtomicity = 4096,
                PhysicalBytesPerSectorForPerformance = 4096,
                FileSystemEffectivePhysicalBytesPerSectorForAtomicity = 4096,
                Flags = (FileSystemSectorSizeFlags)0xBU
            };
            ComplianceEncodingAssert.Field(28, sector.Length, "FileFsSectorSizeInformation", "the structure is 28 bytes");
            ComplianceEncodingAssert.Bytes(sector, sectorInfo.ToByteArray(), "FileFsSectorSizeInformation encoding");
            FileFsSectorSizeInformation parsedSector = FileFsSectorSizeInformation.ReadFrom(sector);
            ComplianceEncodingAssert.Field(512U, parsedSector.LogicalBytesPerSector, "FileFsSectorSizeInformation", "LogicalBytesPerSector");
            ComplianceEncodingAssert.Field((FileSystemSectorSizeFlags)0xBU, parsedSector.Flags, "FileFsSectorSizeInformation", "Flags");
        }
    }
}
