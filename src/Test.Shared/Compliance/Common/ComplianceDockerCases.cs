namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Docker conformance cases (smbtorture, smbclient, mount.cifs) for one dialect. Each runs a harness in eng/
    /// against the in-memory sample server; see docs/conformance.md.
    /// </summary>
    internal static class ComplianceDockerCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            string samba = ComplianceDockerEnvironment.SambaName(dialect);
            string mountVersion = ComplianceDockerEnvironment.MountVersion(dialect);
            bool smb3 = ComplianceDockerEnvironment.IsSmb3(dialect);
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            cases.Add(ComplianceCase.Create(
                dialect,
                "DockerSmbtortureExpectedFailuresAreWellFormed",
                ComplianceDockerExpectedFailures.RelativePath(samba) + " names each smb2 test once and gives every entry a reason",
                ComplianceCase.Ids(ComplianceCatalogDocker.Smbtorture),
                token => ComplianceDockerExpectedFailures.ValidateAsync(samba)));

            cases.Add(Docker(ComplianceCase.Create(
                dialect,
                "DockerSmbtortureMatchesExpectedFailures",
                "smbtorture pinned to " + samba + " fails exactly as " + ComplianceDockerExpectedFailures.RelativePath(samba) + " says",
                ComplianceCase.Ids(ComplianceCatalogDocker.Smbtorture),
                token => ComplianceDockerHarness.RunSmbtortureAsync(samba, token),
                ComplianceDockerEnvironment.SmbtortureSkipReason)));

            string? dockerSkip = ComplianceDockerEnvironment.DockerSkipReason;
            cases.Add(Lane(dialect, "DockerSmbclientRoundTrip", "smbclient pinned to " + samba + " connects, lists, puts, gets, renames, deletes and compares content", ComplianceCatalogDocker.Smbclient, "smbclient", samba, "plain", dockerSkip));
            cases.Add(Lane(dialect, "DockerSmbclientSigningRequiredRoundTrip", "smbclient with client signing = required against a server that requires signing", ComplianceCatalogDocker.SmbclientSign, "smbclient", samba, "sign", dockerSkip));

            if (smb3)
            {
                cases.Add(Lane(dialect, "DockerSmbclientEncryptionRequiredRoundTrip", "smbclient with client smb encrypt = required against a server that requires SMB 3.x encryption", ComplianceCatalogDocker.SmbclientSeal, "smbclient", samba, "seal", dockerSkip));
            }

            string? privilegedSkip = ComplianceDockerEnvironment.PrivilegedSkipReason;
            cases.Add(Lane(dialect, "DockerMountCifsRoundTrip", "mount.cifs vers=" + mountVersion + " mounts, writes, reads, stats, renames, deletes and unmounts", ComplianceCatalogDocker.MountCifs, "mount", samba, "plain", MountSkip(privilegedSkip, mountVersion, "plain")));
            cases.Add(Lane(dialect, "DockerMountCifsSignRoundTrip", "mount.cifs vers=" + mountVersion + ",sign against a server that requires signing", ComplianceCatalogDocker.MountCifsSign, "mount", samba, "sign", MountSkip(privilegedSkip, mountVersion, "sign")));

            if (smb3)
            {
                cases.Add(Lane(dialect, "DockerMountCifsSealRoundTrip", "mount.cifs vers=" + mountVersion + ",seal against a server that requires SMB 3.x encryption", ComplianceCatalogDocker.MountCifsSeal, "mount", samba, "seal", MountSkip(privilegedSkip, mountVersion, "seal")));
            }

            return cases;
        }

        private static TestCaseDescriptor Lane(SmbDialect dialect, string caseId, string displayName, string catalogId, string tool, string samba, string variant, string? skipReason)
        {
            return Docker(ComplianceCase.Create(
                dialect,
                caseId,
                displayName,
                ComplianceCase.Ids(catalogId),
                token => ComplianceDockerHarness.RunLaneAsync(tool, samba, variant, token),
                skipReason));
        }

        private static string? MountSkip(string? privilegedSkip, string mountVersion, string variant)
        {
            return privilegedSkip ?? ComplianceDockerKernelProbe.RefusalReason(mountVersion, variant);
        }

        private static TestCaseDescriptor Docker(TestCaseDescriptor descriptor)
        {
            List<string> tags = new List<string>(descriptor.Tags);
            tags.Add(ComplianceDockerEnvironment.DockerTag);
            return descriptor.WithTags(tags);
        }
    }
}
