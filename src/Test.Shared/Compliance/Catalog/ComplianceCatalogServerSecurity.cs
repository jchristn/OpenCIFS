namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// Signing, encryption and preauthentication integrity ([MS-SMB2] 3.1.4, 3.3.4.1, 3.3.5.2.1, 3.3.5.2.4, 3.3.5.2.9, 3.3.5.5.3).
    /// </summary>
    internal static class ComplianceCatalogServerSecurity
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("FEAT.SIGNING", ComplianceArea.Feature, "Message signing", "3.1.4.1, 3.3.4.1.1", AllDialects),
                Entry("FEAT.SIGNING.ALGORITHM", ComplianceArea.Feature, "Signing algorithm: HMAC-SHA256 (2.x), AES-128-CMAC (3.0, 3.0.2), negotiated (3.1.1)", "3.1.4.1, 3.3.5.4", AllDialects),
                Entry("FEAT.SIGNING.OPTIONAL", ComplianceArea.Feature, "A signed request is verified and answered signed when signing is not required", "3.3.4.1.1, 3.3.5.2.4", AllDialects),
                Entry("STATUS.SIGNING.ACCESS_DENIED", ComplianceArea.Status, "Signature verification failure: STATUS_ACCESS_DENIED", "3.3.5.2.4", AllDialects),
                Entry("STATUS.SIGNING.UNSIGNED", ComplianceArea.Status, "Unsigned request when Session.SigningRequired: STATUS_ACCESS_DENIED", "3.3.5.2.4", AllDialects),
                Entry("STATUS.SIGNING.USER_SESSION_DELETED", ComplianceArea.Status, "Signed request for an unknown session: STATUS_USER_SESSION_DELETED", "3.3.5.2.4", AllDialects),
                Entry("FEAT.ENCRYPTION", ComplianceArea.Feature, "SMB2_SESSION_FLAG_ENCRYPT_DATA and encrypted responses", "3.1.4.3, 3.3.4.1.4, 3.3.5.5.3", Smb3x),
                Entry("FEAT.ENCRYPTION.CIPHER", ComplianceArea.Feature, "AES-128-CCM on 3.0 and 3.0.2, the negotiated cipher on 3.1.1", "3.1.4.3, 3.3.5.4", Smb3x),
                Entry("STATUS.ENCRYPTION.ACCESS_DENIED", ComplianceArea.Status, "Unencrypted request on an encrypted session: STATUS_ACCESS_DENIED", "3.3.5.2.9", Smb3x),
                Entry("FEAT.ENCRYPTION.DECRYPT_FAILURE", ComplianceArea.Feature, "Decryption failure disconnects", "3.3.5.2.1.1", Smb3x),
                Entry("FEAT.ENCRYPTION.UNKNOWN_SESSION", ComplianceArea.Feature, "TRANSFORM_HEADER for an unknown session disconnects", "3.3.5.2.1.1", Smb3x),
                Entry("FEAT.ENCRYPTION.BAD_FLAGS", ComplianceArea.Feature, "TRANSFORM_HEADER Flags other than 0x0001 disconnect", "2.2.41, 3.3.5.2.1.1", Smb3x),
                Entry("FEAT.ENCRYPTION.NOT_ON_2X", ComplianceArea.Feature, "No encryption on 2.0.2 and 2.1; a TRANSFORM_HEADER disconnects", "3.3.5.2, 3.3.5.5.3", Smb2x),
                Entry("FEAT.PREAUTH_INTEGRITY", ComplianceArea.Feature, "Preauthentication integrity hash and the signed final SESSION_SETUP", "3.3.5.5.3, 3.2.5.3.1", Smb311Only),
                Entry("FEAT.COMPRESSION", ComplianceArea.Feature, "SMB2_COMPRESSION_CAPABILITIES and compressed messages", "2.2.42, 3.3.5.2.1.2", Smb311Only, ComplianceSupport.Declined, "The context is not answered, so Connection.CompressionIds is empty."),
                Entry("FEAT.RDMA_TRANSFORM", ComplianceArea.Feature, "SMB2_RDMA_TRANSFORM_CAPABILITIES", "2.2.3.1.6, 3.3.5.4", Smb311Only, ComplianceSupport.Declined, "No RDMA transport."),
                Entry("FEAT.NEGOTIATE.NETNAME", ComplianceArea.Feature, "SMB2_NETNAME_NEGOTIATE_CONTEXT_ID is accepted and not answered", "2.2.3.1.4, 3.3.5.4", Smb311Only),
                Entry("FEAT.SIGNING.CONTEXT_AES_GMAC", ComplianceArea.Feature, "AES-GMAC signing through SMB2_SIGNING_CAPABILITIES", "2.2.3.1.7, 3.3.5.4", Smb311Only)
            };
        }
    }
}
