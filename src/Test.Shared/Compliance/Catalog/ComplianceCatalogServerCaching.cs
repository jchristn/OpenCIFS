namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// Oplocks, leases, durable and persistent handles ([MS-SMB2] 3.3.4.6, 3.3.4.7, 3.3.5.9.6 to 3.3.5.9.14, 3.3.5.22).
    /// </summary>
    internal static class ComplianceCatalogServerCaching
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.OPLOCK_BREAK", ComplianceArea.Command, "SMB2 OPLOCK_BREAK notification, acknowledgment and response", "2.2.23, 2.2.24, 2.2.25, 3.3.5.22", AllDialects),
                Entry("FEAT.OPLOCK", ComplianceArea.Feature, "Oplock grant on CREATE", "2.2.14, 3.3.5.9", AllDialects),
                Entry("FEAT.OPLOCK.BREAK", ComplianceArea.Feature, "Oplock break notification and acknowledgment", "3.3.4.6, 3.3.5.22.1", AllDialects),
                Entry("STATUS.OPLOCK_BREAK.INVALID_DEVICE_STATE", ComplianceArea.Status, "Acknowledgment without a break: STATUS_INVALID_DEVICE_STATE", "3.3.5.22.1", AllDialects),
                Entry("STATUS.OPLOCK_BREAK.FILE_CLOSED", ComplianceArea.Status, "Acknowledgment for an unknown FileId: STATUS_FILE_CLOSED", "3.3.5.22.1", AllDialects),
                Entry("STATUS.OPLOCK_BREAK.INVALID_OPLOCK_PROTOCOL", ComplianceArea.Status, "Acknowledgment to a level the break does not allow: STATUS_INVALID_OPLOCK_PROTOCOL", "3.3.5.22.1", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.OPLOCK_BREAK", ComplianceArea.Status, "OPLOCK_BREAK StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6, 3.3.5.22", AllDialects),
                Entry("FEAT.DURABLE.V1", ComplianceArea.Feature, "SMB2_CREATE_DURABLE_HANDLE_REQUEST", "2.2.13.2.3, 2.2.14.2.3, 3.3.5.9.6", AllDialects),
                Entry("FEAT.DURABLE.V1_RECONNECT", ComplianceArea.Feature, "SMB2_CREATE_DURABLE_HANDLE_RECONNECT", "2.2.13.2.4, 3.3.5.9.7", AllDialects),
                Entry("FEAT.LEASE.NOT_ON_2002", ComplianceArea.Feature, "A lease request on 2.0.2 is not granted", "2.2.13.2.8, 3.3.5.9.8", Smb2002Only),
                Entry("FEAT.LEASE.V1", ComplianceArea.Feature, "SMB2_CREATE_REQUEST_LEASE", "2.2.13.2.8, 2.2.14.2.10, 3.3.5.9.8", new SmbDialect[] { SmbDialect.Smb21 }),
                Entry("FEAT.LEASE.V2", ComplianceArea.Feature, "SMB2_CREATE_REQUEST_LEASE_V2", "2.2.13.2.10, 2.2.14.2.11, 3.3.5.9.11", Smb3x),
                Entry("FEAT.LEASE.BREAK", ComplianceArea.Feature, "Lease break notification and acknowledgment", "3.3.4.7, 3.3.5.22.2", Smb21AndLater),
                Entry("STATUS.LEASE_BREAK.OBJECT_NAME_NOT_FOUND", ComplianceArea.Status, "Lease acknowledgment for an unknown lease: STATUS_OBJECT_NAME_NOT_FOUND", "3.3.5.22.2", Smb21AndLater),
                Entry("STATUS.LEASE_BREAK.UNSUCCESSFUL", ComplianceArea.Status, "Lease acknowledgment without a break: STATUS_UNSUCCESSFUL", "3.3.5.22.2", Smb21AndLater),
                Entry("FEAT.DURABLE.V2", ComplianceArea.Feature, "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2", "2.2.13.2.11, 2.2.14.2.12, 3.3.5.9.10", Smb3x),
                Entry("FEAT.DURABLE.V2_RECONNECT", ComplianceArea.Feature, "SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2", "2.2.13.2.12, 3.3.5.9.12", Smb3x),
                Entry("FEAT.DURABLE.V2_NOT_BELOW_30", ComplianceArea.Feature, "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 below 3.0 is not granted", "2.2.13.2.11, 3.3.5.9.10", Smb2x),
                Entry("STATUS.CREATE.DURABLE_CONFLICT", ComplianceArea.Status, "DH2Q with DHnQ: STATUS_INVALID_PARAMETER", "3.3.5.9.10", Smb3x),
                Entry("FEAT.PERSISTENT", ComplianceArea.Feature, "SMB2_DHANDLE_FLAG_PERSISTENT", "3.3.5.9.10", Smb3x, ComplianceSupport.Declined, "No continuously available shares: the flag is never granted."),
                Entry("FEAT.LEASE.DIRECTORY", ComplianceArea.Feature, "Directory leases", "3.3.5.9.11", Smb3x, ComplianceSupport.Declined, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING is not advertised."),
                Entry("FEAT.CREATE.APP_INSTANCE", ComplianceArea.Feature, "SMB2_CREATE_APP_INSTANCE_ID and VERSION", "3.3.5.9.13", Smb3x, ComplianceSupport.NotImplemented, "The contexts are ignored."),
                Entry("FEAT.CREATE.SVHDX", ComplianceArea.Feature, "SVHDX_OPEN_DEVICE_CONTEXT", "3.3.5.9.14", Smb3x, ComplianceSupport.NotImplemented, "IsSharedVHDSupported is FALSE; the context is ignored."),
                Entry("FEAT.LEASE.RESILIENT", ComplianceArea.Feature, "Resilient handles", "3.3.5.15.9", Smb21AndLater, ComplianceSupport.Declined, "FSCTL_LMR_REQUEST_RESILIENCY is STATUS_NOT_SUPPORTED.")
            };
        }
    }
}
