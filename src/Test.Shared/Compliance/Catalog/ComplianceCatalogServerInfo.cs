namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// QUERY_INFO and SET_INFO entries: every information class [MS-SMB2] 2.2.37 and 2.2.39 list ([MS-SMB2] 3.3.5.20, 3.3.5.21).
    /// </summary>
    internal static class ComplianceCatalogServerInfo
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.QUERY_INFO", ComplianceArea.Command, "SMB2 QUERY_INFO", "2.2.37, 2.2.38, 3.3.5.20", AllDialects),
                Entry("CMD.SET_INFO", ComplianceArea.Command, "SMB2 SET_INFO", "2.2.39, 2.2.40, 3.3.5.21", AllDialects),

                Entry("INFO.FILE.Q.4", ComplianceArea.InformationClass, "FileBasicInformation (4) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.5", ComplianceArea.InformationClass, "FileStandardInformation (5) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.6", ComplianceArea.InformationClass, "FileInternalInformation (6) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.7", ComplianceArea.InformationClass, "FileEaInformation (7) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.8", ComplianceArea.InformationClass, "FileAccessInformation (8) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.14", ComplianceArea.InformationClass, "FilePositionInformation (14) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.15", ComplianceArea.InformationClass, "FileFullEaInformation (15) query", "3.3.5.20.1", AllDialects, ComplianceSupport.Declined, "The store has no extended attributes: STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.Q.16", ComplianceArea.InformationClass, "FileModeInformation (16) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.17", ComplianceArea.InformationClass, "FileAlignmentInformation (17) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.18", ComplianceArea.InformationClass, "FileAllInformation (18) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.21", ComplianceArea.InformationClass, "FileAlternateNameInformation (21) query: STATUS_OBJECT_NAME_NOT_FOUND without a short name", "3.3.5.20.1, [MS-FSA] 2.1.5.12.4", AllDialects),
                Entry("INFO.FILE.Q.22", ComplianceArea.InformationClass, "FileStreamInformation (22) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.23", ComplianceArea.InformationClass, "FilePipeInformation (23) query on a file", "3.3.5.20.1", AllDialects, ComplianceSupport.Declined, "Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.Q.24", ComplianceArea.InformationClass, "FilePipeLocalInformation (24) query on a file", "3.3.5.20.1", AllDialects, ComplianceSupport.Declined, "Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.Q.25", ComplianceArea.InformationClass, "FilePipeRemoteInformation (25) query on a file", "3.3.5.20.1", AllDialects, ComplianceSupport.Declined, "Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.Q.28", ComplianceArea.InformationClass, "FileCompressionInformation (28) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.34", ComplianceArea.InformationClass, "FileNetworkOpenInformation (34) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.35", ComplianceArea.InformationClass, "FileAttributeTagInformation (35) query", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.48", ComplianceArea.InformationClass, "FileNormalizedNameInformation (48) query; STATUS_NOT_SUPPORTED on 2.0.2, 2.1 and 3.0.2", "3.3.5.20.1", AllDialects),
                Entry("INFO.FILE.Q.59", ComplianceArea.InformationClass, "FileIdInformation (59) query", "3.3.5.20.1, [MS-FSA] 2.1.5.12.31", AllDialects, ComplianceSupport.Implemented, "SMB 3.x: VolumeSerialNumber and the 64-bit FileId zero-extended; below 3.0 STATUS_NOT_SUPPORTED, as 3.3.5.20.1 requires."),

                Entry("INFO.FS.Q.1", ComplianceArea.InformationClass, "FileFsVolumeInformation (1) query", "3.3.5.20.2", AllDialects),
                Entry("INFO.FS.Q.3", ComplianceArea.InformationClass, "FileFsSizeInformation (3) query", "3.3.5.20.2", AllDialects),
                Entry("INFO.FS.Q.4", ComplianceArea.InformationClass, "FileFsDeviceInformation (4) query", "3.3.5.20.2", AllDialects),
                Entry("INFO.FS.Q.5", ComplianceArea.InformationClass, "FileFsAttributeInformation (5) query", "3.3.5.20.2", AllDialects),
                Entry("INFO.FS.Q.6", ComplianceArea.InformationClass, "FileFsControlInformation (6) query: STATUS_INVALID_PARAMETER on a store without it", "3.3.5.20.2, [MS-FSA] 2.1.5.13", AllDialects),
                Entry("INFO.FS.Q.7", ComplianceArea.InformationClass, "FileFsFullSizeInformation (7) query", "3.3.5.20.2", AllDialects),
                Entry("INFO.FS.Q.8", ComplianceArea.InformationClass, "FileFsObjectIdInformation (8) query: STATUS_INVALID_PARAMETER on a store without it", "3.3.5.20.2, [MS-FSA] 2.1.5.13", AllDialects),
                Entry("INFO.FS.Q.11", ComplianceArea.InformationClass, "FileFsSectorSizeInformation (11) query", "3.3.5.20.2", AllDialects),

                Entry("INFO.FILE.S.4", ComplianceArea.InformationClass, "FileBasicInformation (4) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.10", ComplianceArea.InformationClass, "FileRenameInformation (10) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.11", ComplianceArea.InformationClass, "FileLinkInformation (11) set", "3.3.5.21.1", AllDialects, ComplianceSupport.Declined, "The store has no hard links: STATUS_NOT_SUPPORTED (MUST)."),
                Entry("INFO.FILE.S.13", ComplianceArea.InformationClass, "FileDispositionInformation (13) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.14", ComplianceArea.InformationClass, "FilePositionInformation (14) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.15", ComplianceArea.InformationClass, "FileFullEaInformation (15) set", "3.3.5.21.1", AllDialects, ComplianceSupport.Declined, "The store has no extended attributes: FILE_WRITE_EA, then STATUS_EA_LIST_INCONSISTENT for a malformed list on a store with security, then STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.S.16", ComplianceArea.InformationClass, "FileModeInformation (16) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.19", ComplianceArea.InformationClass, "FileAllocationInformation (19) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.20", ComplianceArea.InformationClass, "FileEndOfFileInformation (20) set", "3.3.5.21.1", AllDialects),
                Entry("INFO.FILE.S.23", ComplianceArea.InformationClass, "FilePipeInformation (23) set on a file", "3.3.5.21.1", AllDialects, ComplianceSupport.Declined, "Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED."),
                Entry("INFO.FILE.S.39", ComplianceArea.InformationClass, "FileValidDataLengthInformation (39) set", "3.3.5.21.1", AllDialects, ComplianceSupport.Declined, "The store keeps no valid data length: STATUS_NOT_SUPPORTED after the FILE_WRITE_DATA check."),
                Entry("INFO.FILE.S.40", ComplianceArea.InformationClass, "FileShortNameInformation (40) set", "3.3.5.21.1", AllDialects, ComplianceSupport.Declined, "The store has no short names: STATUS_NOT_SUPPORTED."),
                Entry("INFO.FS.S.6", ComplianceArea.InformationClass, "FileFsControlInformation (6) set: STATUS_INVALID_PARAMETER on a store without quotas", "3.3.5.21.2, [MS-FSA] 2.1.5.16.6", AllDialects),
                Entry("INFO.FS.S.8", ComplianceArea.InformationClass, "FileFsObjectIdInformation (8) set: STATUS_INVALID_PARAMETER on a store without object ids", "3.3.5.21.2, [MS-FSA] 2.1.5.16.8", AllDialects),
                Entry("INFO.SECURITY.QUERY", ComplianceArea.InformationClass, "SMB2_0_INFO_SECURITY query", "3.3.5.20.3, [MS-FSA] 2.1.5.14", AllDialects, ComplianceSupport.Implemented, "Through IOpenCifsFileSystemSecurity; a store without it is STATUS_INVALID_DEVICE_REQUEST."),
                Entry("INFO.SECURITY.SET", ComplianceArea.InformationClass, "SMB2_0_INFO_SECURITY set", "3.3.5.21.3, [MS-FSA] 2.1.5.17", AllDialects, ComplianceSupport.Implemented, "Through IOpenCifsFileSystemSecurity; a store without it is STATUS_INVALID_DEVICE_REQUEST."),
                Entry("INFO.QUOTA.QUERY", ComplianceArea.InformationClass, "SMB2_0_INFO_QUOTA query", "3.3.5.20.4", AllDialects, ComplianceSupport.Declined, "The store has no quotas: STATUS_NOT_SUPPORTED."),
                Entry("INFO.QUOTA.SET", ComplianceArea.InformationClass, "SMB2_0_INFO_QUOTA set", "3.3.5.21.4", AllDialects, ComplianceSupport.Declined, "The store has no quotas: STATUS_NOT_SUPPORTED."),

                Entry("STATUS.QUERY_INFO.INVALID_INFO_CLASS", ComplianceArea.Status, "QUERY_INFO class not listed: STATUS_INVALID_INFO_CLASS or STATUS_NOT_SUPPORTED", "3.3.5.20.1", AllDialects),
                Entry("STATUS.QUERY_INFO.FS_INVALID_INFO_CLASS", ComplianceArea.Status, "QUERY_INFO undocumented FS class: STATUS_INVALID_INFO_CLASS", "3.3.5.20.2", AllDialects),
                Entry("STATUS.QUERY_INFO.INFO_LENGTH_MISMATCH", ComplianceArea.Status, "OutputBufferLength below the fixed part: STATUS_INFO_LENGTH_MISMATCH with the dialect error data", "3.3.5.20.1, 3.3.5.20.2", AllDialects),
                Entry("STATUS.QUERY_INFO.ACCESS_DENIED", ComplianceArea.Status, "Attribute classes without FILE_READ_ATTRIBUTES: STATUS_ACCESS_DENIED", "3.3.5.20.1", AllDialects),
                Entry("STATUS.QUERY_INFO.QUOTA_INPUT", ComplianceArea.Status, "Quota query InputBufferLength mismatch: STATUS_INVALID_PARAMETER", "3.3.5.20", AllDialects),
                Entry("STATUS.QUERY_INFO.FILE_CLOSED", ComplianceArea.Status, "QUERY_INFO on an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.20", AllDialects),
                Entry("STATUS.QUERY_INFO.MAX_TRANSACT", ComplianceArea.Status, "OutputBufferLength above MaxTransactSize: STATUS_INVALID_PARAMETER", "3.3.5.20", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.QUERY_INFO", ComplianceArea.Status, "QUERY_INFO StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.SET_INFO.RENAME", ComplianceArea.Status, "Rename collisions, RootDirectory, short buffer and DELETE access", "3.3.5.21.1", AllDialects),
                Entry("STATUS.SET_INFO.ACCESS_DENIED", ComplianceArea.Status, "SET_INFO without the named access: STATUS_ACCESS_DENIED", "3.3.5.21.1", AllDialects),
                Entry("STATUS.SET_INFO.INVALID_INFO_CLASS", ComplianceArea.Status, "SET_INFO undocumented or query-only class: STATUS_INVALID_INFO_CLASS", "3.3.5.21.1, 3.3.5.21.2", AllDialects),
                Entry("STATUS.SET_INFO.FILE_CLOSED", ComplianceArea.Status, "SET_INFO on an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.21", AllDialects),
                Entry("STATUS.SET_INFO.INVALID_PARAMETER", ComplianceArea.Status, "SET_INFO BufferLength 0: STATUS_INVALID_PARAMETER", "3.3.5.21", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.SET_INFO", ComplianceArea.Status, "SET_INFO StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects)
            };
        }
    }
}
