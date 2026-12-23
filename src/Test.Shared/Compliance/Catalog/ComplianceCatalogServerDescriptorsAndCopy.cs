namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// Security descriptors ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3, [MS-FSA] 2.1.5.14, 2.1.5.17), server-side copy ([MS-SMB2]
    /// 3.3.5.15.5, 3.3.5.15.6) and the statuses of requests the server or its object store does not support.
    /// </summary>
    internal static class ComplianceCatalogServerDescriptorsAndCopy
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("SECURITY.QUERY.SELECT", ComplianceArea.InformationClass, "Security query returns only the owner, group, DACL and SACL AdditionalInformation names, with their control bits", "[MS-FSA] 2.1.5.14", AllDialects),
                Entry("SECURITY.QUERY.EMPTY", ComplianceArea.InformationClass, "Security query of no parts: Revision 1 and SE_SELF_RELATIVE alone", "[MS-FSA] 2.1.5.14", AllDialects),
                Entry("SECURITY.QUERY.UNKNOWN_FLAGS", ComplianceArea.InformationClass, "Security query ignores AdditionalInformation flags 2.2.37 does not define", "3.3.5.20.3", AllDialects),
                Entry("SECURITY.QUERY.BUFFER_TOO_SMALL", ComplianceArea.Status, "Security query that does not fit: STATUS_BUFFER_TOO_SMALL with the required size (error context on 3.1.1, 4 bytes below)", "3.3.5.20.3, 2.2.2", AllDialects),
                Entry("SECURITY.QUERY.ACCESS", ComplianceArea.Status, "Security query without READ_CONTROL or ACCESS_SYSTEM_SECURITY: STATUS_ACCESS_DENIED", "3.3.5.20.3", AllDialects),
                Entry("SECURITY.SET.MERGE", ComplianceArea.InformationClass, "Security set replaces only the parts AdditionalInformation names", "3.3.5.21.3, [MS-FSA] 2.1.5.17", AllDialects),
                Entry("SECURITY.SET.ACCESS", ComplianceArea.Status, "Security set without WRITE_DAC, WRITE_OWNER or ACCESS_SYSTEM_SECURITY: STATUS_ACCESS_DENIED", "3.3.5.21.3", AllDialects),
                Entry("SECURITY.SET.ARCHIVE", ComplianceArea.InformationClass, "Security set on a file sets FILE_ATTRIBUTE_ARCHIVE; an owner flag without an owner is STATUS_INVALID_OWNER", "[MS-FSA] 2.1.5.17", AllDialects),
                Entry("SECURITY.SET.INVALID", ComplianceArea.Status, "Security set with a malformed self-relative descriptor: STATUS_INVALID_SECURITY_DESCR", "[MS-FSA] 2.1.5.17, [MS-DTYP] 2.4.6", AllDialects),
                Entry("FEAT.CREATE.SECD", ComplianceArea.Feature, "SMB2_CREATE_SD_BUFFER", "2.2.13.2.2, 3.3.5.9.2", AllDialects),
                Entry("SECURITY.CREATE.SECD", ComplianceArea.Feature, "SMB2_CREATE_SD_BUFFER is ignored for an existing file; a malformed one is STATUS_INVALID_SECURITY_DESCR", "3.3.5.9.2, [MS-FSA] 2.1.5.1", AllDialects),
                Entry("SECURITY.FS.PERSISTENT_ACLS", ComplianceArea.InformationClass, "FILE_PERSISTENT_ACLS if and only if the store implements security and enforces its DACLs", "[MS-FSCC] 2.5.1", AllDialects),
                Entry("SECURITY.NO_STORE.QUERY", ComplianceArea.Status, "Security query on a store without security: STATUS_INVALID_DEVICE_REQUEST", "[MS-FSA] 2.1.5.14", AllDialects),
                Entry("SECURITY.NO_STORE.SET", ComplianceArea.Status, "Security set on a store without security: STATUS_INVALID_DEVICE_REQUEST", "[MS-FSA] 2.1.5.17", AllDialects),
                Entry("SECURITY.NO_STORE.SECD", ComplianceArea.Feature, "SMB2_CREATE_SD_BUFFER on a store without security is ignored", "3.3.5.9.2, note 329", AllDialects),

                Entry("COPYCHUNK.RESUME_KEY.UNIQUE", ComplianceArea.Fsctl, "FSCTL_SRV_REQUEST_RESUME_KEY: 24 bytes unique to the open, OutputCount 32", "3.3.5.15.5, 2.2.32.3", AllDialects),
                Entry("COPYCHUNK.RESUME_KEY.MAX_OUTPUT", ComplianceArea.Status, "FSCTL_SRV_REQUEST_RESUME_KEY with MaxOutputResponse below 32: STATUS_INVALID_PARAMETER", "3.3.5.15.5", AllDialects),
                Entry("COPYCHUNK.SUCCESS", ComplianceArea.Fsctl, "Server-side copy: ChunksWritten, ChunkBytesWritten 0, TotalBytesWritten in OutputCount 12", "3.3.5.15.6, 2.2.32.1", AllDialects),
                Entry("COPYCHUNK.FALLBACK", ComplianceArea.Fsctl, "Server-side copy through reads and writes on a store without IOpenCifsFileSystemServerSideCopy", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.SAME_FILE", ComplianceArea.Fsctl, "Server-side copy of overlapping ranges within one file", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.ACCESS", ComplianceArea.Status, "Server-side copy without FILE_READ_DATA on the source, write access on the destination, or (FSCTL_SRV_COPYCHUNK) FILE_READ_DATA on the destination: STATUS_ACCESS_DENIED", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.INVALID_PARAMETER", ComplianceArea.Status, "Server-side copy beyond the limits or with a short input: STATUS_INVALID_PARAMETER with the server's limits", "3.3.5.15.6, 3.3.5.15.6.2", AllDialects),
                Entry("COPYCHUNK.MAX_OUTPUT", ComplianceArea.Status, "Server-side copy with MaxOutputResponse below 12: STATUS_INVALID_PARAMETER", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.UNKNOWN_KEY", ComplianceArea.Status, "Server-side copy with a SourceKey no open has: STATUS_OBJECT_NAME_NOT_FOUND", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.OTHER_SESSION", ComplianceArea.Status, "Server-side copy from an open of another session: STATUS_OBJECT_NAME_NOT_FOUND", "3.3.5.15.6", AllDialects),
                Entry("COPYCHUNK.FAILURE_RESPONSE", ComplianceArea.Fsctl, "A chunk that cannot be copied: the failure status with the chunks written so far", "3.3.5.15.6.1", AllDialects),
                Entry("COPYCHUNK.LOCK_CONFLICT", ComplianceArea.Status, "Server-side copy that conflicts with a byte-range lock: STATUS_FILE_LOCK_CONFLICT before anything is copied", "3.3.5.15.6, 3.3.5.15.6.1", AllDialects),

                Entry("AUDIT.QUERY_INFO.DOCUMENTED_UNLISTED", ComplianceArea.Status, "QUERY_INFO class documented for query in [MS-FSCC] 2.4 and not in 2.2.37: STATUS_NOT_SUPPORTED", "3.3.5.20.1", AllDialects),
                Entry("AUDIT.QUERY_INFO.USAGE_MISMATCH", ComplianceArea.Status, "QUERY_INFO class that is set-only, LOCAL or undocumented: STATUS_INVALID_INFO_CLASS", "3.3.5.20.1, [MS-FSCC] 2.4", AllDialects),
                Entry("AUDIT.QUERY_INFO.FULL_EA", ComplianceArea.Status, "QUERY_INFO FileFullEaInformation with an EA list on a store without EAs: STATUS_NOT_SUPPORTED", "2.2.37, 3.3.5.20.1", AllDialects),
                Entry("AUDIT.SET_INFO.LINK", ComplianceArea.Status, "SET_INFO FileLinkInformation on a store without hard links: STATUS_NOT_SUPPORTED", "3.3.5.21.1", AllDialects),
                Entry("AUDIT.SET_INFO.SHORT_NAME", ComplianceArea.Status, "SET_INFO FileShortNameInformation: DELETE, then STATUS_NOT_SUPPORTED", "3.3.5.21.1", AllDialects),
                Entry("AUDIT.SET_INFO.FULL_EA", ComplianceArea.Status, "SET_INFO FileFullEaInformation: FILE_WRITE_EA, STATUS_EA_LIST_INCONSISTENT on a store with security, then STATUS_NOT_SUPPORTED", "3.3.5.21.1, [MS-FSCC] 2.4.15", AllDialects),
                Entry("AUDIT.IOCTL.FILE_SYSTEM_FSCTL", ComplianceArea.Status, "File system FSCTL the object store does not implement: STATUS_INVALID_DEVICE_REQUEST", "3.3.5.15, [MS-FSA] 2.1.5.10", AllDialects),
                Entry("AUDIT.IOCTL.SERVER_FSCTL", ComplianceArea.Status, "Server, network, pipe or undefined FSCTL the server does not support, and an IOCTL: STATUS_NOT_SUPPORTED", "3.3.5.15, 3.3.5.15.8", AllDialects),
                Entry("AUDIT.IOCTL.PASS_THROUGH_CHECKS", ComplianceArea.Status, "FSCTL_FILE_LEVEL_TRIM, FSCTL_DUPLICATE_EXTENTS_TO_FILE and FSCTL_MARK_HANDLE checks before the object store", "3.3.5.15.14, 3.3.5.15.17, 3.3.5.15.19", AllDialects)
            };
        }
    }
}
