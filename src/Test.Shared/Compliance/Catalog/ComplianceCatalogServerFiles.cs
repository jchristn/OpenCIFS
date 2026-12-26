namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, QUERY_DIRECTORY and CHANGE_NOTIFY entries ([MS-SMB2] 3.3.5.9 to 3.3.5.14, 3.3.5.18, 3.3.5.19).
    /// </summary>
    internal static class ComplianceCatalogServerFiles
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.CREATE", ComplianceArea.Command, "SMB2 CREATE", "2.2.13, 2.2.14, 3.3.5.9", AllDialects),
                Entry("CMD.CLOSE", ComplianceArea.Command, "SMB2 CLOSE", "2.2.15, 2.2.16, 3.3.5.10", AllDialects),
                Entry("CMD.FLUSH", ComplianceArea.Command, "SMB2 FLUSH", "2.2.17, 2.2.18, 3.3.5.11", AllDialects),
                Entry("CMD.READ", ComplianceArea.Command, "SMB2 READ", "2.2.19, 2.2.20, 3.3.5.12", AllDialects),
                Entry("CMD.WRITE", ComplianceArea.Command, "SMB2 WRITE", "2.2.21, 2.2.22, 3.3.5.13", AllDialects),
                Entry("CMD.LOCK", ComplianceArea.Command, "SMB2 LOCK", "2.2.26, 2.2.27, 3.3.5.14", AllDialects),
                Entry("CMD.QUERY_DIRECTORY", ComplianceArea.Command, "SMB2 QUERY_DIRECTORY", "2.2.33, 2.2.34, 3.3.5.18", AllDialects),
                Entry("CMD.CHANGE_NOTIFY", ComplianceArea.Command, "SMB2 CHANGE_NOTIFY", "2.2.35, 2.2.36, 3.3.5.19", AllDialects),

                Entry("FEAT.CREATE.DISPOSITIONS", ComplianceArea.Feature, "CreateDisposition and CreateAction for every disposition", "2.2.13, 2.2.14, 3.3.5.9", AllDialects),
                Entry("FEAT.CREATE.DELETE_ON_CLOSE", ComplianceArea.Feature, "FILE_DELETE_ON_CLOSE deletes on the last close", "2.2.13, [MS-FSA] 2.1.5.4", AllDialects),
                Entry("FEAT.CREATE.MXAC", ComplianceArea.Feature, "SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST", "2.2.13.2.5, 3.3.5.9.5", AllDialects),
                Entry("FEAT.CREATE.QFID", ComplianceArea.Feature, "SMB2_CREATE_QUERY_ON_DISK_ID", "2.2.13.2.9, 3.3.5.9.9", AllDialects),
                Entry("FEAT.CREATE.ALSI", ComplianceArea.Feature, "SMB2_CREATE_ALLOCATION_SIZE", "2.2.13.2.6, 3.3.5.9.3", AllDialects),
                Entry("FEAT.CREATE.TWRP", ComplianceArea.Feature, "SMB2_CREATE_TIMEWARP_TOKEN for an unknown snapshot", "2.2.13.2.7, 3.3.5.9.4", AllDialects),
                Entry("FEAT.TWRP.OPEN", ComplianceArea.Feature, "SMB2_CREATE_TIMEWARP_TOKEN opens the version of a file in a snapshot, without a response context", "2.2.13.2.7, 2.2.14.2.8, 3.3.5.9.4", AllDialects),
                Entry("FEAT.TWRP.DIRECTORY", ComplianceArea.Feature, "A directory opened in a snapshot lists its entries as they were", "3.3.5.9.4, 3.3.5.18", AllDialects),
                Entry("FEAT.TWRP.MISSING", ComplianceArea.Feature, "A missing snapshot or name: STATUS_OBJECT_NAME_NOT_FOUND; a missing parent in a snapshot: STATUS_OBJECT_PATH_NOT_FOUND", "3.3.5.9.4, [MS-FSA] 2.1.5.1", AllDialects),
                Entry("FEAT.TWRP.MALFORMED", ComplianceArea.Feature, "SMB2_CREATE_TIMEWARP_TOKEN data that is not 8 bytes: STATUS_INVALID_PARAMETER", "2.2.13.2.7, 3.3.5.9", AllDialects),
                Entry("FEAT.TWRP.READ_ONLY_CREATE", ComplianceArea.Feature, "A CREATE that would change a snapshot: STATUS_MEDIA_WRITE_PROTECTED, or STATUS_CANNOT_DELETE for FILE_DELETE_ON_CLOSE", "[MS-FSA] 2.1.5.1, 2.1.5.1.2.1", AllDialects),
                Entry("FEAT.TWRP.READ_ONLY_OPEN", ComplianceArea.Feature, "WRITE, FLUSH, SET_INFO and server-side copy to an open of a version: STATUS_MEDIA_WRITE_PROTECTED", "[MS-FSA] 2.1.5.4, 2.1.5.7, 2.1.5.15", AllDialects),
                Entry("FEAT.TWRP.MAXIMAL_ACCESS", ComplianceArea.Feature, "MAXIMUM_ALLOWED and MxAc give no FILE_WRITE_DATA, FILE_APPEND_DATA or FILE_DELETE_CHILD on a version", "3.3.5.9.5, [MS-FSA] 2.1.5.1.2.1", AllDialects),
                Entry("FEAT.TWRP.STATE", ComplianceArea.Feature, "Share modes, locks, oplocks and notifications of a version are apart from the live file's and other versions'", "3.3.5.9.4, [MS-FSA] 2.1.1.3", AllDialects),
                Entry("FEAT.TWRP.LEASE", ComplianceArea.Feature, "A lease on a version is apart from the live file: one lease key for both is STATUS_INVALID_PARAMETER", "3.3.5.9.8, 3.3.5.9.11", Smb21AndLater),
                Entry("FEAT.TWRP.DURABLE", ComplianceArea.Feature, "A durable open of a version is reconnected as the version", "3.3.5.9.7, 3.3.5.9.12", AllDialects),
                Entry("FEAT.TWRP.RESTORE", ComplianceArea.Feature, "A version is the source of a server-side copy to the live file", "3.3.5.15.6", AllDialects),
                Entry("FEAT.TWRP.CAPABILITY", ComplianceArea.Feature, "Without SupportsPreviousVersions no snapshot exists", "3.3.5.9.4", AllDialects),
                Entry("STATUS.CREATE.OBJECT_NAME_NOT_FOUND", ComplianceArea.Status, "Open of a missing file: STATUS_OBJECT_NAME_NOT_FOUND", "[MS-FSA] 2.1.5.1", AllDialects),
                Entry("STATUS.CREATE.OBJECT_PATH_NOT_FOUND", ComplianceArea.Status, "Missing parent directory: STATUS_OBJECT_PATH_NOT_FOUND", "[MS-FSA] 2.1.5.1", AllDialects),
                Entry("STATUS.CREATE.OBJECT_NAME_COLLISION", ComplianceArea.Status, "FILE_CREATE of an existing file: STATUS_OBJECT_NAME_COLLISION", "[MS-FSA] 2.1.5.1.2", AllDialects),
                Entry("STATUS.CREATE.NOT_A_DIRECTORY", ComplianceArea.Status, "FILE_DIRECTORY_FILE on a file: STATUS_NOT_A_DIRECTORY", "[MS-FSA] 2.1.5.1.2.1", AllDialects),
                Entry("STATUS.CREATE.FILE_IS_A_DIRECTORY", ComplianceArea.Status, "FILE_NON_DIRECTORY_FILE on a directory: STATUS_FILE_IS_A_DIRECTORY", "[MS-FSA] 2.1.5.1.2.1", AllDialects),
                Entry("STATUS.CREATE.SHARING_VIOLATION", ComplianceArea.Status, "Conflicting ShareAccess: STATUS_SHARING_VIOLATION", "[MS-FSA] 2.1.5.1.2.1", AllDialects),
                Entry("STATUS.CREATE.INVALID_PARAMETER", ComplianceArea.Status, "Invalid option and disposition combinations: STATUS_INVALID_PARAMETER", "3.3.5.9, [MS-FSA] 2.1.5.1", AllDialects),
                Entry("STATUS.CREATE.ACCESS_DENIED", ComplianceArea.Status, "DesiredAccess 0 or reserved bits: STATUS_ACCESS_DENIED", "[MS-FSA] 2.1.5.1", AllDialects),
                Entry("STATUS.CREATE.NAME_LENGTH", ComplianceArea.Status, "NameOffset or NameLength out of range: STATUS_INVALID_PARAMETER", "3.3.5.9", AllDialects),
                Entry("STATUS.CREATE.CONTEXT_INVALID", ComplianceArea.Status, "Create context NameLength below 4: STATUS_INVALID_PARAMETER", "3.3.5.9", AllDialects),
                Entry("STATUS.CREATE.DIRECTORY_NOT_EMPTY", ComplianceArea.Status, "Delete-on-close of a non-empty directory: STATUS_DIRECTORY_NOT_EMPTY", "[MS-FSA] 2.1.5.4", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.CREATE", ComplianceArea.Status, "CREATE StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),

                Entry("STATUS.CLOSE.FILE_CLOSED", ComplianceArea.Status, "CLOSE of an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.10", AllDialects),
                Entry("STATUS.FILE_ID.PERSISTENT_MISMATCH", ComplianceArea.Status, "FileId.Persistent mismatch: STATUS_FILE_CLOSED", "3.3.5.10", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.CLOSE", ComplianceArea.Status, "CLOSE StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.FLUSH.FILE_CLOSED", ComplianceArea.Status, "FLUSH of an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.11", AllDialects),
                Entry("STATUS.FLUSH.ACCESS_DENIED", ComplianceArea.Status, "FLUSH without write access: STATUS_ACCESS_DENIED", "3.3.5.11", AllDialects),
                Entry("STATUS.READ.END_OF_FILE", ComplianceArea.Status, "READ at end of file or below MinimumCount: STATUS_END_OF_FILE", "3.3.5.12", AllDialects),
                Entry("STATUS.READ.ACCESS_DENIED", ComplianceArea.Status, "READ without FILE_READ_DATA: STATUS_ACCESS_DENIED", "3.3.5.12", AllDialects),
                Entry("STATUS.READ.FILE_CLOSED", ComplianceArea.Status, "READ of an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.12", AllDialects),
                Entry("STATUS.READ.INVALID_PARAMETER", ComplianceArea.Status, "READ Length above MaxReadSize: STATUS_INVALID_PARAMETER", "3.3.5.12", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.READ", ComplianceArea.Status, "READ StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.WRITE.ACCESS_DENIED", ComplianceArea.Status, "WRITE without write access: STATUS_ACCESS_DENIED", "3.3.5.13", AllDialects),
                Entry("STATUS.WRITE.FILE_CLOSED", ComplianceArea.Status, "WRITE to an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.13", AllDialects),
                Entry("STATUS.WRITE.INVALID_PARAMETER", ComplianceArea.Status, "WRITE DataOffset above 0x100 or short data: STATUS_INVALID_PARAMETER", "3.3.5.13", AllDialects),
                Entry("STATUS.WRITE.MAX_WRITE_SIZE", ComplianceArea.Status, "WRITE Length above MaxWriteSize: STATUS_INVALID_PARAMETER", "3.3.5.13", AllDialects),
                Entry("STATUS.WRITE.WRITE_THROUGH_WITHOUT_BUFFERING", ComplianceArea.Status, "SMB2_WRITEFLAG_WRITE_THROUGH on an open without FILE_NO_INTERMEDIATE_BUFFERING: STATUS_INVALID_PARAMETER", "3.3.5.13", AllDialects),
                Entry("FEAT.WRITE.WRITE_THROUGH_FLUSH", ComplianceArea.Feature, "A WRITE on an open whose CreateOptions carry FILE_WRITE_THROUGH or FILE_NO_INTERMEDIATE_BUFFERING, or with SMB2_WRITEFLAG_WRITE_THROUGH or WRITE_UNBUFFERED where accepted, reaches stable storage before it completes ([MS-FSA] 2.1.5.1, 2.1.5.4)", "2.2.13, 2.2.21, 3.3.5.13", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.WRITE", ComplianceArea.Status, "WRITE StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("FEAT.RDMA_CHANNEL", ComplianceArea.Feature, "READ and WRITE RDMA channels on TCP: STATUS_INVALID_PARAMETER", "3.3.5.12, 3.3.5.13", Smb3x, ComplianceSupport.Declined, "The server has no RDMA transport."),

                Entry("STATUS.LOCK.LOCK_NOT_GRANTED", ComplianceArea.Status, "Conflicting FAIL_IMMEDIATELY lock: STATUS_LOCK_NOT_GRANTED", "3.3.5.14.2", AllDialects),
                Entry("STATUS.LOCK.FILE_LOCK_CONFLICT", ComplianceArea.Status, "READ or WRITE in a locked range: STATUS_FILE_LOCK_CONFLICT", "[MS-FSA] 2.1.4.10", AllDialects),
                Entry("STATUS.LOCK.RANGE_NOT_LOCKED", ComplianceArea.Status, "Unlock of an unlocked range: STATUS_RANGE_NOT_LOCKED", "3.3.5.14.1", AllDialects),
                Entry("STATUS.LOCK.INVALID_PARAMETER", ComplianceArea.Status, "Invalid lock flag combinations: STATUS_INVALID_PARAMETER", "2.2.26.1, 3.3.5.14", AllDialects),
                Entry("STATUS.LOCK.FILE_CLOSED", ComplianceArea.Status, "LOCK of an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.14", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.LOCK", ComplianceArea.Status, "LOCK with LockCount 0: STATUS_INVALID_PARAMETER", "2.2.26", AllDialects),
                Entry("FEAT.LOCK.RELEASE_ON_CLOSE", ComplianceArea.Feature, "CLOSE releases byte-range locks", "[MS-FSA] 2.1.5.4", AllDialects),
                Entry("FEAT.LOCK.SEQUENCE", ComplianceArea.Feature, "Lock sequence verification for resilient, durable or multichannel opens", "3.3.5.14", Smb21AndLater),

                Entry("FEAT.QUERY_DIRECTORY.FLAGS", ComplianceArea.Feature, "RESTART_SCANS, RETURN_SINGLE_ENTRY and REOPEN", "2.2.33, 3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.NO_SUCH_FILE", ComplianceArea.Status, "No match on the first query: STATUS_NO_SUCH_FILE", "3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.INVALID_INFO_CLASS", ComplianceArea.Status, "Class not listed: STATUS_INVALID_INFO_CLASS", "3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.INVALID_PARAMETER", ComplianceArea.Status, "QUERY_DIRECTORY on a file: STATUS_INVALID_PARAMETER", "3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.ACCESS_DENIED", ComplianceArea.Status, "Without FILE_LIST_DIRECTORY: STATUS_ACCESS_DENIED", "3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.FILE_CLOSED", ComplianceArea.Status, "Unknown FileId: STATUS_FILE_CLOSED", "3.3.5.18", AllDialects),
                Entry("STATUS.QUERY_DIRECTORY.MAX_TRANSACT", ComplianceArea.Status, "OutputBufferLength above MaxTransactSize: STATUS_INVALID_PARAMETER", "3.3.5.18", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.QUERY_DIRECTORY", ComplianceArea.Status, "QUERY_DIRECTORY StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("INFO.DIR.1", ComplianceArea.InformationClass, "FileDirectoryInformation (1)", "3.3.5.18, [MS-FSCC] 2.4.10", AllDialects),
                Entry("INFO.DIR.2", ComplianceArea.InformationClass, "FileFullDirectoryInformation (2)", "3.3.5.18, [MS-FSCC] 2.4.14", AllDialects),
                Entry("INFO.DIR.3", ComplianceArea.InformationClass, "FileBothDirectoryInformation (3)", "3.3.5.18, [MS-FSCC] 2.4.8", AllDialects),
                Entry("INFO.DIR.12", ComplianceArea.InformationClass, "FileNamesInformation (12)", "3.3.5.18, [MS-FSCC] 2.4.33", AllDialects),
                Entry("INFO.DIR.37", ComplianceArea.InformationClass, "FileIdBothDirectoryInformation (37)", "3.3.5.18, [MS-FSCC] 2.4.22", AllDialects),
                Entry("INFO.DIR.38", ComplianceArea.InformationClass, "FileIdFullDirectoryInformation (38)", "3.3.5.18, [MS-FSCC] 2.4.24", AllDialects),
                Entry("INFO.DIR.60", ComplianceArea.InformationClass, "FileIdExtdDirectoryInformation (60)", "3.3.5.18, [MS-FSCC] 2.4.23", AllDialects, ComplianceSupport.Declined, "STATUS_NOT_SUPPORTED."),
                Entry("INFO.DIR.78", ComplianceArea.InformationClass, "FileId64ExtdDirectoryInformation (78)", "3.3.5.18, [MS-FSCC] 2.4.19", AllDialects, ComplianceSupport.Declined, "STATUS_NOT_SUPPORTED."),
                Entry("INFO.DIR.79", ComplianceArea.InformationClass, "FileId64ExtdBothDirectoryInformation (79)", "3.3.5.18, [MS-FSCC] 2.4.18", AllDialects, ComplianceSupport.Declined, "STATUS_NOT_SUPPORTED."),
                Entry("INFO.DIR.80", ComplianceArea.InformationClass, "FileIdAllExtdDirectoryInformation (80)", "3.3.5.18, [MS-FSCC] 2.4.21", AllDialects, ComplianceSupport.Declined, "STATUS_NOT_SUPPORTED."),
                Entry("INFO.DIR.81", ComplianceArea.InformationClass, "FileIdAllExtdBothDirectoryInformation (81)", "3.3.5.18, [MS-FSCC] 2.4.20", AllDialects, ComplianceSupport.Declined, "STATUS_NOT_SUPPORTED."),

                Entry("STATUS.CHANGE_NOTIFY.INVALID_PARAMETER", ComplianceArea.Status, "CHANGE_NOTIFY on a file: STATUS_INVALID_PARAMETER", "3.3.5.19", AllDialects),
                Entry("STATUS.CHANGE_NOTIFY.FILE_CLOSED", ComplianceArea.Status, "CHANGE_NOTIFY on an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.19", AllDialects),
                Entry("STATUS.CHANGE_NOTIFY.ACCESS_DENIED", ComplianceArea.Status, "CHANGE_NOTIFY without FILE_LIST_DIRECTORY: STATUS_ACCESS_DENIED", "3.3.5.19", AllDialects),
                Entry("STATUS.CHANGE_NOTIFY.CANCELLED", ComplianceArea.Status, "CANCEL of a pending CHANGE_NOTIFY: STATUS_CANCELLED", "3.3.5.16", AllDialects),
                Entry("STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP", ComplianceArea.Status, "CLOSE with a pending CHANGE_NOTIFY: STATUS_NOTIFY_CLEANUP", "3.3.5.10", AllDialects)
            };
        }
    }
}
