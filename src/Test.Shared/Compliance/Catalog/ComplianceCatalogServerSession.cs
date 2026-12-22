namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT and TREE_DISCONNECT entries, with the capability bits and the
    /// connection, session and tree verification rules ([MS-SMB2] 3.3.5.2.2, 3.3.5.2.9, 3.3.5.2.11).
    /// </summary>
    internal static class ComplianceCatalogServerSession
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.NEGOTIATE", ComplianceArea.Command, "SMB2 NEGOTIATE", "2.2.3, 2.2.4, 3.3.5.4", AllDialects),
                Entry("CMD.SESSION_SETUP", ComplianceArea.Command, "SMB2 SESSION_SETUP", "2.2.5, 2.2.6, 3.3.5.5", AllDialects),
                Entry("CMD.LOGOFF", ComplianceArea.Command, "SMB2 LOGOFF", "2.2.7, 2.2.8, 3.3.5.6", AllDialects),
                Entry("CMD.TREE_CONNECT", ComplianceArea.Command, "SMB2 TREE_CONNECT", "2.2.9, 2.2.10, 3.3.5.7", AllDialects),
                Entry("CMD.TREE_DISCONNECT", ComplianceArea.Command, "SMB2 TREE_DISCONNECT", "2.2.11, 2.2.12, 3.3.5.8", AllDialects),

                Entry("FEAT.NEGOTIATE.SECURITY_MODE", ComplianceArea.Feature, "SecurityMode reflects RequireMessageSigning", "3.3.5.4", AllDialects),
                Entry("FEAT.NEGOTIATE.GREATEST_COMMON", ComplianceArea.Feature, "Greatest common dialect is selected", "3.3.5.4", AllDialects),
                Entry("FEAT.NEGOTIATE.SECOND_NEGOTIATE", ComplianceArea.Feature, "A second NEGOTIATE disconnects", "3.3.5.4", AllDialects),
                Entry("FEAT.CONNECTION_STATE", ComplianceArea.Feature, "Requests before NEGOTIATE disconnect", "3.3.5.2.2", AllDialects),
                Entry("FEAT.CAP.DFS", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_DFS only with a DFS namespace", "2.2.4, 3.3.5.4", AllDialects),
                Entry("FEAT.CAP.LEASING", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_LEASING from SMB 2.1", "2.2.4, 3.3.5.4", AllDialects),
                Entry("FEAT.CAP.LARGE_MTU", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_LARGE_MTU when multi-credit", "2.2.4, 3.3.5.4", AllDialects),
                Entry("FEAT.CAP.MULTI_CHANNEL", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_MULTI_CHANNEL clear", "2.2.4, 3.3.5.4", AllDialects, ComplianceSupport.Declined, "The server is not multichannel capable."),
                Entry("FEAT.CAP.PERSISTENT_HANDLES", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_PERSISTENT_HANDLES clear", "2.2.4, 3.3.5.4", AllDialects, ComplianceSupport.Declined, "The server has no persistent handles."),
                Entry("FEAT.CAP.DIRECTORY_LEASING", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING clear", "2.2.4, 3.3.5.4", AllDialects, ComplianceSupport.Declined, "The server grants no directory leases."),
                Entry("FEAT.CAP.ENCRYPTION", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_ENCRYPTION only for 3.0 and 3.0.2", "2.2.4, 3.3.5.4", AllDialects),
                Entry("FEAT.CAP.NOTIFICATIONS", ComplianceArea.Feature, "SMB2_GLOBAL_CAP_NOTIFICATIONS clear", "2.2.4, 3.3.5.4", AllDialects, ComplianceSupport.Declined, "The server sends no SERVER_TO_CLIENT_NOTIFICATION."),
                Entry("STATUS.NEGOTIATE.INVALID_PARAMETER", ComplianceArea.Status, "NEGOTIATE DialectCount 0: STATUS_INVALID_PARAMETER", "3.3.5.4", AllDialects),
                Entry("STATUS.NEGOTIATE.NOT_SUPPORTED", ComplianceArea.Status, "NEGOTIATE without a common dialect: STATUS_NOT_SUPPORTED", "3.3.5.4", AllDialects),
                Entry("STATUS.NEGOTIATE.SIGNED", ComplianceArea.Status, "Signed NEGOTIATE: STATUS_INVALID_PARAMETER", "3.3.5.2.4", AllDialects),

                Entry("STATUS.SESSION_SETUP.LOGON_FAILURE", ComplianceArea.Status, "Wrong password: STATUS_LOGON_FAILURE", "3.3.5.5.3", AllDialects),
                Entry("STATUS.SESSION_SETUP.USER_SESSION_DELETED", ComplianceArea.Status, "Unknown SessionId: STATUS_USER_SESSION_DELETED", "3.3.5.5", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.SESSION_SETUP", ComplianceArea.Status, "SESSION_SETUP StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("FEAT.SESSION.REAUTH", ComplianceArea.Feature, "Reauthentication of a valid session", "3.3.5.5, 3.3.5.5.2, 3.3.5.5.3", AllDialects, ComplianceSupport.Implemented, "The server has no session expiry, so Session.State Expired (3.3.5.5 step 5) never occurs; the session stays Valid during the exchange and keeps its keys and security context."),
                Entry("FEAT.MULTICHANNEL", ComplianceArea.Feature, "Session binding: STATUS_REQUEST_NOT_ACCEPTED", "3.3.5.5", AllDialects, ComplianceSupport.Declined, "IsMultiChannelCapable is FALSE."),
                Entry("STATUS.LOGOFF.USER_SESSION_DELETED", ComplianceArea.Status, "LOGOFF of an unknown session: STATUS_USER_SESSION_DELETED", "3.3.5.2.9, 3.3.5.6", AllDialects),
                Entry("STATUS.SESSION.USER_SESSION_DELETED", ComplianceArea.Status, "Session verification: STATUS_USER_SESSION_DELETED", "3.3.5.2.9", AllDialects),

                Entry("FEAT.TREE.IPC", ComplianceArea.Feature, "IPC$ is SMB2_SHARE_TYPE_PIPE", "3.3.5.7", AllDialects),
                Entry("FEAT.TREE.SMB311_SIGNED_TREE_CONNECT", ComplianceArea.Feature, "3.1.1 unsigned TREE_CONNECT disconnects", "3.3.5.7", Smb311Only),
                Entry("STATUS.TREE_CONNECT.BAD_NETWORK_NAME", ComplianceArea.Status, "Unknown share: STATUS_BAD_NETWORK_NAME", "3.3.5.7", AllDialects),
                Entry("STATUS.TREE_CONNECT.INVALID_PARAMETER", ComplianceArea.Status, "Malformed path: STATUS_INVALID_PARAMETER", "2.2.9, 3.3.5.7", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.TREE_CONNECT", ComplianceArea.Status, "TREE_CONNECT StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.TREE_DISCONNECT.NETWORK_NAME_DELETED", ComplianceArea.Status, "TREE_DISCONNECT of an unknown tree: STATUS_NETWORK_NAME_DELETED", "3.3.5.2.11, 3.3.5.8", AllDialects),
                Entry("STATUS.TREE.NETWORK_NAME_DELETED", ComplianceArea.Status, "Tree verification: STATUS_NETWORK_NAME_DELETED", "3.3.5.2.11", AllDialects)
            };
        }
    }
}
