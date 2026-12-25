namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// Kerberos entries of the compliance inventory, covered by the Compliance-Kerberos suite
    /// (<c>KerberosSessionSetupSuiteBuilder</c>).
    /// </summary>
    internal static class ComplianceCatalogKerberos
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            string suite = ComplianceTestSuites.KerberosSuiteId;
            return new List<ComplianceCatalogEntry>
            {
                ComplianceCatalog.SuiteEntry("KRB.SPNEGO_ONE_LEG", ComplianceArea.Authentication, "SPNEGO Kerberos with the AP-REQ as optimistic mechToken completes in one leg; supportedMech is the initiator's Kerberos OID", "[MS-SMB2] 3.3.5.5.3, [MS-SPNG] 3.2.5.1, [RFC4178] 3.2", suite),
                ComplianceCatalog.SuiteEntry("KRB.ENCTYPES", ComplianceArea.Authentication, "Tickets and session keys in aes256 and aes128 cts-hmac-sha1-96 and in aes256-cts-hmac-sha384-192 and aes128-cts-hmac-sha256-128", "[RFC3962], [RFC8009]", suite),
                ComplianceCatalog.SuiteEntry("KRB.RAW_TOKEN", ComplianceArea.Authentication, "A Kerberos initial context token without SPNEGO is accepted and answered with the bare AP-REP token", "[RFC4121] 4.1", suite),
                ComplianceCatalog.SuiteEntry("KRB.TWO_LEG", ComplianceArea.Authentication, "Kerberos selected without an optimistic token: accept-incomplete with supportedMech, then the AP-REQ in the next leg", "[RFC4178] 3.2, 4.2.2", suite),
                ComplianceCatalog.SuiteEntry("KRB.AP_REP", ComplianceArea.Authentication, "An AP-REP (key usage 12, ctime and cusec echoed) when mutual authentication is requested, none otherwise", "[RFC4120] 3.2.4, [RFC4121] 4.1", suite),
                ComplianceCatalog.SuiteEntry("KRB.SESSION_KEY", ComplianceArea.Authentication, "Session.SessionKey is the GSS key (initiator subkey), its first 16 bytes below SMB 3.0, and signing works on both sides", "[MS-SMB2] 3.3.5.5.3, 3.2.5.3.1", suite),
                ComplianceCatalog.SuiteEntry("KRB.OPTIMISTIC_IGNORED", ComplianceArea.Authentication, "An optimistic token for a mechanism the server did not select is ignored", "[RFC4178] 3.2", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.INVALID_TOKEN", ComplianceArea.Authentication, "An undecodable AP-REQ or a token that is not an AP-REQ: SEC_E_INVALID_TOKEN", "[MS-SMB2] 3.3.5.5.3, [RFC4121] 4.1", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.BAD_INTEGRITY", ComplianceArea.Authentication, "A modified ticket (KRB_AP_ERR_BAD_INTEGRITY): STATUS_LOGON_FAILURE", "[MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.WRONG_KEY", ComplianceArea.Authentication, "A ticket encrypted in another service key: STATUS_LOGON_FAILURE", "[MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.SKEW", ComplianceArea.Authentication, "An authenticator outside KerberosMaximumClockSkew (KRB_AP_ERR_SKEW): STATUS_LOGON_FAILURE", "[RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.REPLAY", ComplianceArea.Authentication, "A replayed authenticator (KRB_AP_ERR_REPEAT), also across connections sharing the replay cache: STATUS_LOGON_FAILURE", "[RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.ETYPE_NOSUPP", ComplianceArea.Authentication, "A ticket in an encryption type not implemented or not enabled: SEC_E_NO_CREDENTIALS", "[MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.NO_KEY", ComplianceArea.Authentication, "No service key for the principal or kvno (KRB_AP_ERR_NOKEY, KRB_AP_ERR_BADKEYVER): SEC_E_NO_CREDENTIALS", "[MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.TICKET_TIME", ComplianceArea.Authentication, "An expired, not yet valid or INVALID-flagged ticket: STATUS_LOGON_FAILURE", "[RFC4120] 2.2, 3.2.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.STATUS.MAPPING_REFUSED", ComplianceArea.Authentication, "A principal the host refuses to map: STATUS_LOGON_FAILURE", "[MS-SMB2] 3.3.5.5.3", suite),
                ComplianceCatalog.SuiteEntry("KRB.NEGOTIATE_HINT", ComplianceArea.Authentication, "NEGOTIATE carries a NegTokenInit2 listing the mechanisms the server accepts when Kerberos is enabled", "[MS-SPNG] 2.2.1, 3.2.5.2, [MS-SMB2] 3.3.5.4", suite),
                ComplianceCatalog.SuiteEntry("KRB.OPTIONS", ComplianceArea.Authentication, "Kerberos options validate their ranges and a Kerberos-only server needs an acceptor", "OpenCifsServerOptions", suite),
                ComplianceCatalog.SuiteEntry("KRB.CLIENT", ComplianceArea.Authentication, "OpenCIFS.Client authenticates with a caller-supplied ticket, verifies the AP-REP and reauthenticates", "[MS-SMB2] 3.2.4.2.3, 3.2.5.3.1", suite),
                ComplianceCatalog.SuiteEntry("KRB.MECH_LIST_MIC", ComplianceArea.Authentication, "mechListMIC when Kerberos is not the initiator's first mechanism", "[RFC4178] 5, [MS-SPNG] 3.1.5.1", suite, ComplianceSupport.NotImplemented, "Kerberos is selected only when the initiator lists it first, so no MIC exchange happens; a later Kerberos selection gets no MIC.")
            };
        }
    }
}
