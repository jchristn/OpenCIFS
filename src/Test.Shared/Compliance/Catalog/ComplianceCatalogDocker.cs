namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Docker entries of the compliance inventory: external peers (Samba smbtorture and smbclient, the Linux kernel
    /// CIFS client) against the sample server, per dialect. Cases live in ComplianceDockerCases; harnesses in eng/.
    /// </summary>
    internal static class ComplianceCatalogDocker
    {
        internal const string Smbtorture = "CONF.SMBTORTURE";
        internal const string Smbclient = "CONF.SMBCLIENT";
        internal const string SmbclientSign = "CONF.SMBCLIENT.SIGN";
        internal const string SmbclientSeal = "CONF.SMBCLIENT.SEAL";
        internal const string MountCifs = "CONF.MOUNT_CIFS";
        internal const string MountCifsSign = "CONF.MOUNT_CIFS.SIGN";
        internal const string MountCifsSeal = "CONF.MOUNT_CIFS.SEAL";

        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>
            {
                ComplianceCatalog.Entry(Smbtorture, ComplianceArea.Feature, "Samba smbtorture smb2 suites pinned to the dialect match the expected-failures list", "[MS-SMB2] 3.3", ComplianceCatalog.AllDialects, note: "eng/run-smbtorture.ps1 -Dialect; eng/smbtorture/expected-failures-<dialect>.txt"),
                ComplianceCatalog.Entry(Smbclient, ComplianceArea.Feature, "smbclient pinned to the dialect: connect, ls, put, get, mkdir, rename, rm, rmdir, content compare", "[MS-SMB2] 3.3.5", ComplianceCatalog.AllDialects, note: "eng/run-samba-interop.ps1 -Conformance"),
                ComplianceCatalog.Entry(SmbclientSign, ComplianceArea.Feature, "smbclient with signing required on both ends", "[MS-SMB2] 3.3.4.1.1, 3.3.5.2.4", ComplianceCatalog.AllDialects, note: "eng/run-samba-interop.ps1 -Conformance -Variants sign"),
                ComplianceCatalog.Entry(SmbclientSeal, ComplianceArea.Feature, "smbclient with SMB 3.x encryption required on both ends", "[MS-SMB2] 3.3.4.1.4, 3.3.5.2.9", ComplianceCatalog.Smb3x, note: "eng/run-samba-interop.ps1 -Conformance -Variants seal"),
                ComplianceCatalog.Entry(MountCifs, ComplianceArea.Feature, "Linux mount.cifs with vers= the dialect: write, read, stat, rename, delete, unmount", "[MS-SMB2] 3.3.5", ComplianceCatalog.AllDialects, note: "eng/run-linux-cifs-interop.ps1 -Conformance; skipped where the Docker kernel refuses the dialect"),
                ComplianceCatalog.Entry(MountCifsSign, ComplianceArea.Feature, "Linux mount.cifs with sign against a server that requires signing", "[MS-SMB2] 3.3.4.1.1, 3.3.5.2.4", ComplianceCatalog.AllDialects, note: "eng/run-linux-cifs-interop.ps1 -Conformance -Variants sign"),
                ComplianceCatalog.Entry(MountCifsSeal, ComplianceArea.Feature, "Linux mount.cifs with seal against a server that requires SMB 3.x encryption", "[MS-SMB2] 3.3.4.1.4, 3.3.5.2.9", ComplianceCatalog.Smb3x, note: "eng/run-linux-cifs-interop.ps1 -Conformance -Variants seal")
            };
            return entries;
        }
    }
}
