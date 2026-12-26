namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// SMB2 IOCTL and the FSCTLs of [MS-SMB2] 2.2.31 and 3.3.5.15.
    /// </summary>
    internal static class ComplianceCatalogServerIoctl
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.IOCTL", ComplianceArea.Command, "SMB2 IOCTL", "2.2.31, 2.2.32, 3.3.5.15", AllDialects),
                Entry("STATUS.IOCTL.NOT_FSCTL", ComplianceArea.Status, "Flags other than SMB2_0_IOCTL_IS_FSCTL: STATUS_NOT_SUPPORTED", "3.3.5.15", AllDialects),
                Entry("STATUS.IOCTL.WILDCARD_FILE_ID", ComplianceArea.Status, "Connection-scoped FSCTLs on a real FileId: STATUS_INVALID_PARAMETER", "3.3.5.15", AllDialects),
                Entry("STATUS.IOCTL.FILE_CLOSED", ComplianceArea.Status, "FSCTL on an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.15", AllDialects),
                Entry("STATUS.IOCTL.INVALID_PARAMETER", ComplianceArea.Status, "Buffer sizes above MaxTransactSize and bad InputOffset: STATUS_INVALID_PARAMETER", "3.3.5.15", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.IOCTL", ComplianceArea.Status, "IOCTL StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.IOCTL.UNKNOWN_FSCTL", ComplianceArea.Status, "An undefined FSCTL: STATUS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_REQUEST", "3.3.5.15", AllDialects),
                Entry("FSCTL.SRV_ENUMERATE_SNAPSHOTS", ComplianceArea.Fsctl, "FSCTL_SRV_ENUMERATE_SNAPSHOTS without snapshots", "2.2.32.2, 3.3.5.15.1", AllDialects),
                Entry("FSCTL.SRV_ENUMERATE_SNAPSHOTS.LIST", ComplianceArea.Fsctl, "FSCTL_SRV_ENUMERATE_SNAPSHOTS lists the store's snapshots as @GMT tokens, newest first", "2.2.32.2, 3.3.5.15.1", AllDialects),
                Entry("FSCTL.SRV_ENUMERATE_SNAPSHOTS.SMALL_BUFFER", ComplianceArea.Fsctl, "FSCTL_SRV_ENUMERATE_SNAPSHOTS with a small MaxOutputResponse returns the count and the size needed", "2.2.32.2, 3.3.5.15.1", AllDialects),
                Entry("FSCTL.DFS_GET_REFERRALS", ComplianceArea.Fsctl, "FSCTL_DFS_GET_REFERRALS without DFS: STATUS_FS_DRIVER_REQUIRED", "3.3.5.15.2", AllDialects),
                Entry("FSCTL.DFS_GET_REFERRALS_EX", ComplianceArea.Fsctl, "FSCTL_DFS_GET_REFERRALS_EX without DFS: STATUS_FS_DRIVER_REQUIRED", "3.3.5.15.2", AllDialects),
                Entry("FSCTL.PIPE_TRANSCEIVE", ComplianceArea.Fsctl, "FSCTL_PIPE_TRANSCEIVE on a file: STATUS_NOT_SUPPORTED", "3.3.5.15.3", AllDialects),
                Entry("FSCTL.PIPE_PEEK", ComplianceArea.Fsctl, "FSCTL_PIPE_PEEK on a file: STATUS_NOT_SUPPORTED", "3.3.5.15.4", AllDialects),
                Entry("FSCTL.PIPE_WAIT", ComplianceArea.Fsctl, "FSCTL_PIPE_WAIT", "3.3.5.15.10", AllDialects, ComplianceSupport.Declined, "The server does not wait for pipe instances."),
                Entry("FSCTL.SRV_REQUEST_RESUME_KEY", ComplianceArea.Fsctl, "FSCTL_SRV_REQUEST_RESUME_KEY", "3.3.5.15.5", AllDialects),
                Entry("FSCTL.SRV_COPYCHUNK", ComplianceArea.Fsctl, "FSCTL_SRV_COPYCHUNK", "3.3.5.15.6", AllDialects),
                Entry("FSCTL.SRV_COPYCHUNK_WRITE", ComplianceArea.Fsctl, "FSCTL_SRV_COPYCHUNK_WRITE", "3.3.5.15.6", AllDialects),
                Entry("FSCTL.SRV_READ_HASH", ComplianceArea.Fsctl, "FSCTL_SRV_READ_HASH", "3.3.5.15.7", AllDialects, ComplianceSupport.Declined, "No BranchCache content information."),
                Entry("FSCTL.LMR_REQUEST_RESILIENCY", ComplianceArea.Fsctl, "FSCTL_LMR_REQUEST_RESILIENCY", "3.3.5.15.9", AllDialects, ComplianceSupport.Declined, "No resilient handles: STATUS_NOT_SUPPORTED."),
                Entry("FSCTL.QUERY_NETWORK_INTERFACE_INFO", ComplianceArea.Fsctl, "FSCTL_QUERY_NETWORK_INTERFACE_INFO", "3.3.5.15.11", AllDialects, ComplianceSupport.Declined, "Not multichannel capable: STATUS_NOT_SUPPORTED."),
                Entry("FSCTL.SET_REPARSE_POINT", ComplianceArea.Fsctl, "FSCTL_SET_REPARSE_POINT", "3.3.5.15.13", AllDialects, ComplianceSupport.Declined, "No reparse points: passed through to the object store, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.37)."),
                Entry("FSCTL.FILE_LEVEL_TRIM", ComplianceArea.Fsctl, "FSCTL_FILE_LEVEL_TRIM", "3.3.5.15.14", AllDialects, ComplianceSupport.Declined, "No trim: a nonzero Key is STATUS_INVALID_PARAMETER, otherwise STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.6)."),
                Entry("FSCTL.DUPLICATE_EXTENTS_TO_FILE", ComplianceArea.Fsctl, "FSCTL_DUPLICATE_EXTENTS_TO_FILE", "3.3.5.15.17", AllDialects, ComplianceSupport.Declined, "No block cloning: after the input and SourceFileID checks, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.4)."),
                Entry("FSCTL.DUPLICATE_EXTENTS_TO_FILE_EX", ComplianceArea.Fsctl, "FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX", "3.3.5.15.18", AllDialects, ComplianceSupport.Declined, "No block cloning: after the input and SourceFileID checks, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.5)."),
                Entry("FSCTL.SET_READ_COPY_NUMBER", ComplianceArea.Fsctl, "FSCTL_SET_READ_COPY_NUMBER", "3.3.5.15.19", AllDialects, ComplianceSupport.Declined, "No storage copies: FSCTL_MARK_HANDLE is STATUS_NOT_SUPPORTED below 3.1.1 or with an undefined HandleInfo, otherwise STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.19)."),
                Entry("FSCTL.SVHDX", ComplianceArea.Fsctl, "Shared virtual disk FSCTLs: STATUS_INVALID_DEVICE_REQUEST", "3.3.5.15, 3.3.5.15.15, 3.3.5.15.16", AllDialects),
                Entry("FSCTL.VALIDATE_NEGOTIATE_INFO", ComplianceArea.Fsctl, "FSCTL_VALIDATE_NEGOTIATE_INFO response", "2.2.32.6, 3.3.5.15.12", BelowSmb311),
                Entry("FSCTL.VALIDATE_NEGOTIATE_INFO.MISMATCH", ComplianceArea.Fsctl, "FSCTL_VALIDATE_NEGOTIATE_INFO mismatch terminates the connection", "3.3.5.15.12", BelowSmb311),
                Entry("FSCTL.VALIDATE_NEGOTIATE_INFO.SMB311", ComplianceArea.Fsctl, "FSCTL_VALIDATE_NEGOTIATE_INFO on 3.1.1 terminates the connection", "3.3.5.15.12", Smb311Only)
            };
        }
    }
}
