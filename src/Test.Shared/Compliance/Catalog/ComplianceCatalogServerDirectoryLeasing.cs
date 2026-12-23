namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// SMB 3 directory leases ([MS-SMB2] 3.3.5.4, 3.3.5.9.8, 3.3.5.9.11, 3.3.4.7; [MS-FSA] 2.1.4.12 with PARENT_OBJECT),
    /// and the breaks a rename makes before it checks its target and destination directory ([MS-FSA] 2.1.5.15.12).
    /// </summary>
    internal static class ComplianceCatalogServerDirectoryLeasing
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("FEAT.DIRLEASE.NOT_BELOW_30", ComplianceArea.Feature, "No directory lease below SMB 3.0", "3.3.5.4, 3.3.5.9.8", Smb2x),
                Entry("FEAT.DIRLEASE.CLIENT_CAP", ComplianceArea.Feature, "No directory leasing when the client does not set SMB2_GLOBAL_CAP_DIRECTORY_LEASING", "3.3.5.4", Smb3x),
                Entry("FEAT.DIRLEASE.GRANT", ComplianceArea.Feature, "V2 directory lease: R or RH, never W", "3.3.5.9.11; [MS-FSA] 2.1.5.17", Smb3x),
                Entry("FEAT.DIRLEASE.V1", ComplianceArea.Feature, "V1 directory lease at 3.x: R or RH, never W", "3.3.5.9.8; [MS-FSA] 2.1.5.17", Smb3x),
                Entry("FEAT.DIRLEASE.NO_OPLOCK", ComplianceArea.Feature, "No oplock on a directory", "3.3.5.9; [MS-FSA] 2.1.5.17", Smb3x),
                Entry("FEAT.DIRLEASE.NO_DURABLE", ComplianceArea.Feature, "DHnQ and DH2Q with a directory lease are ignored", "3.3.5.9.6, 3.3.5.9.10", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.CREATE", ComplianceArea.Feature, "Creating an entry breaks the directory lease to none", "3.3.4.7; [MS-FSA] 2.1.5.1.1, 2.1.4.12", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.NO_WAIT", ComplianceArea.Feature, "A directory lease break does not make the operation wait", "[MS-FSA] 2.1.4.12", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.READ", ComplianceArea.Feature, "A read-only directory lease breaks without an acknowledgment", "3.3.4.7, 3.3.5.22.2", Smb3x),
                Entry("FEAT.DIRLEASE.NO_BREAK", ComplianceArea.Feature, "Opening and reading an entry does not break the directory lease", "[MS-FSA] 2.1.5.1.2, 2.1.5.3, 2.1.5.5", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.DELETE", ComplianceArea.Feature, "Deleting an entry breaks the directory lease at the final close", "[MS-FSA] 2.1.5.5", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.RENAME", ComplianceArea.Feature, "A rename breaks the source and the destination directory leases", "[MS-FSA] 2.1.5.15.12", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.SIZE", ComplianceArea.Feature, "End-of-file and allocation changes break the directory lease", "[MS-FSA] 2.1.5.15.1, 2.1.5.15.5", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.BASIC", ComplianceArea.Feature, "Attribute changes and explicit times break the directory lease", "[MS-FSA] 2.1.5.15.2", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.OVERWRITE", ComplianceArea.Feature, "An overwriting open breaks the directory lease", "[MS-FSA] 2.1.5.1.2", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.CLOSE_AFTER_WRITE", ComplianceArea.Feature, "Closing an open that wrote breaks the directory lease", "[MS-FSA] 2.1.5.5, 2.1.4.19", Smb3x),
                Entry("FEAT.DIRLEASE.PARENT_KEY", ComplianceArea.Feature, "A change through an open with the directory's lease key as ParentLeaseKey does not break it", "3.3.5.9.11; [MS-FSA] 2.1.4.12.2", Smb3x),
                Entry("FEAT.DIRLEASE.BREAK.SHARING", ComplianceArea.Feature, "A sharing conflict on the directory breaks handle caching first", "[MS-FSA] 2.1.5.1.2, 2.1.4.12", Smb3x),
                Entry("FEAT.RENAME.TARGET_BREAK", ComplianceArea.Feature, "A replacing rename breaks the target's oplock before failing for its opens", "[MS-FSA] 2.1.5.15.12, 2.1.4.12", AllDialects),
                Entry("FEAT.RENAME.DEST_DIR_BREAK", ComplianceArea.Feature, "A sharing conflict on the rename destination directory breaks handle caching first", "[MS-FSA] 2.1.5.15.12, 2.1.5.1.2", Smb3x)
            };
        }
    }
}
