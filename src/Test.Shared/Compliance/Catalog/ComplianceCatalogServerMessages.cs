namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using static OpenCIFS.Compliance.Tests.Shared.ComplianceCatalog;

    /// <summary>
    /// ECHO, CANCEL, asynchronous processing, credits, sequence numbers, multi-credit requests and compounding
    /// ([MS-SMB2] 3.3.1.1, 3.3.1.2, 3.3.4.1.2, 3.3.4.2, 3.3.5.2.3, 3.3.5.2.5 to 3.3.5.2.7, 3.3.5.16, 3.3.5.17).
    /// </summary>
    internal static class ComplianceCatalogServerMessages
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            return new List<ComplianceCatalogEntry>
            {
                Entry("CMD.ECHO", ComplianceArea.Command, "SMB2 ECHO", "2.2.28, 2.2.29, 3.3.5.17", AllDialects),
                Entry("CMD.CANCEL", ComplianceArea.Command, "SMB2 CANCEL", "2.2.30, 3.3.5.16", AllDialects),
                Entry("STATUS.STRUCTURE_SIZE.ECHO", ComplianceArea.Status, "ECHO StructureSize: STATUS_INVALID_PARAMETER", "3.3.5.2.6", AllDialects),
                Entry("STATUS.CANCEL.CANCELLED", ComplianceArea.Status, "A canceled request completes with STATUS_CANCELLED", "3.3.5.16", AllDialects),
                Entry("FEAT.ASYNC", ComplianceArea.Feature, "Interim STATUS_PENDING responses with AsyncId, credits on the interim", "3.3.4.2, 3.3.4.1.2", AllDialects),
                Entry("FEAT.CREDITS", ComplianceArea.Feature, "Credits granted on NEGOTIATE and for nonzero CreditRequest; never zero", "3.3.1.2, 3.3.4.1.2", AllDialects),
                Entry("FEAT.SEQUENCE_WINDOW", ComplianceArea.Feature, "Out-of-order MessageIds within the window", "3.3.1.1", AllDialects),
                Entry("STATUS.SEQUENCE.REUSED", ComplianceArea.Status, "A reused MessageId terminates the connection", "3.3.1.1, 3.3.5.2.3", AllDialects),
                Entry("STATUS.SEQUENCE.OUTSIDE_WINDOW", ComplianceArea.Status, "A MessageId beyond the window terminates the connection", "3.3.5.2.3", AllDialects),
                Entry("STATUS.MESSAGE.UNKNOWN_COMMAND", ComplianceArea.Status, "An undefined Command code disconnects without a response", "3.3.5.2.6", AllDialects),
                Entry("STATUS.MESSAGE.SHORT", ComplianceArea.Status, "A message shorter than the SMB2 header disconnects", "3.3.5.2.6", AllDialects),
                Entry("FEAT.COMPOUND.UNRELATED", ComplianceArea.Feature, "Compounded unrelated requests", "3.3.5.2.7.1", AllDialects),
                Entry("FEAT.COMPOUND.RELATED", ComplianceArea.Feature, "Compounded related requests and compounded responses", "3.3.5.2.7.2, 3.3.4.1.3", AllDialects),
                Entry("FEAT.COMPOUND.RELATED_ERROR", ComplianceArea.Feature, "A failed related CREATE fails the dependent operations with its status", "3.3.5.2.7.2", AllDialects),
                Entry("STATUS.COMPOUND.INVALID_HANDLE", ComplianceArea.Status, "A related operation without a FileId to inherit: STATUS_INVALID_HANDLE", "3.3.5.2.7.2", AllDialects),
                Entry("FEAT.MULTI_CREDIT", ComplianceArea.Feature, "Multi-credit requests consume CreditCharge MessageIds", "3.3.5.2.3, 3.3.5.2.5", Smb21AndLater),
                Entry("STATUS.CREDIT_CHARGE.INVALID_PARAMETER", ComplianceArea.Status, "CreditCharge below the 3.1.5.2 charge: STATUS_INVALID_PARAMETER", "3.3.5.2.5", Smb21AndLater),
                Entry("FEAT.MULTI_CREDIT.SMB2002", ComplianceArea.Feature, "CreditCharge is reserved and ignored on 2.0.2", "2.2.1", Smb2002Only)
            };
        }
    }
}
