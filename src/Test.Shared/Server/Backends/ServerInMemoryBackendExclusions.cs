namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// Cases that do not run against the in-memory file system, each with the reason. A case belongs here only when it
    /// observes the local directory itself (which an in-memory share never touches) or exercises a local-disk-only
    /// behavior; protocol behavior is never excluded.
    /// </summary>
    internal static class ServerInMemoryBackendExclusions
    {
        /// <summary>
        /// Reason the case is skipped on the in-memory copy, or <c>null</c> when it runs.
        /// </summary>
        /// <param name="suiteId">Local-disk suite identifier.</param>
        /// <param name="caseId">Case identifier.</param>
        /// <returns>Skip reason or <c>null</c>.</returns>
        internal static string? GetReason(string suiteId, string caseId)
        {
            return _Reasons.TryGetValue(suiteId + "." + caseId, out string? reason) ? reason : null;
        }

        private const string InspectsDisk = "Asserts on the local directory after the server changed the share; an in-memory share never writes to disk. The protocol behavior is covered on both file systems by the Server-FileSystemSeam suites.";

        private const string NoLocalPath = "Expects SRVSVC to report the share's local directory; an in-memory share has no local path and reports an empty one.";

        private static readonly Dictionary<string, string> _Reasons = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "Server-Compounding.ServerHandlesUnrelatedCompoundWriteFlushClosePacket", InspectsDisk },
            { "Server-Compounding.ServerHandlesRelatedCompoundTreeConnectCreateMetadataLockIoctlCloseAndDisconnectPacket", InspectsDisk },
            { "Server-FileIo.ServerHandlesCreateWriteFlushReadAndClose", InspectsDisk },
            { "Server-FileIo.ServerCreateCallbacksAllowSelectedPathsAndRejectBlockedCreates", InspectsDisk },
            { "Server-FileIo.ServerCreatesDirectoriesForCreateAndOpenIf", InspectsDisk },
            { "Server-FileIo.ServerHonorsSupersedeOverwriteAndOverwriteIf", InspectsDisk },
            { "Server-FileIo.ServerAppliesCreateTimeFileAttributesAndRejectsReadOnlyDeleteOnCloseCreates", InspectsDisk },
            { "Server-FileIo.ServerDeletesEmptyDirectoriesAndRejectsNonEmptyDirectoryDeletePending", InspectsDisk },
            { "Server-Metadata.ServerQueriesAndMutatesMetadataOnTrackedOpen", InspectsDisk },
            { "Server-Metadata.ServerRenamesDirectoriesAndRejectsRenameWhileSubtreeIsOpen", InspectsDisk },
            { "Server-Metadata.ServerRejectsUnsupportedMetadataAccessPatterns", InspectsDisk },
            { "Interop-LoopbackCompound.ClientAndServerCompleteUnrelatedCompoundFileIoChain", InspectsDisk },
            { "Interop-LoopbackCompound.ClientAndServerCompleteRelatedCompoundTreeMetadataLockIoctlAndCloseChain", InspectsDisk },
            { "Interop-LoopbackCompound.ClientAndServerCompleteRealisticRelatedCompoundReadWriteAndMetadataChains", InspectsDisk },
            { "Interop-LoopbackCompound.ClientAndServerCompleteEncryptedRealisticRelatedCompoundChainsUnderSmb302", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerCompleteFileIoLifecycle", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerCompleteEncryptedFileIoLifecycleUnderSmb302", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerCreateDirectoriesThroughBoundedCreateDispositions", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerOverwriteAndSupersedeFiles", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerApplyCreateTimeFileAttributesAndRejectReadOnlyDeleteOnCloseCreates", InspectsDisk },
            { "Interop-LoopbackFileIo.ClientAndServerDeleteEmptyDirectoryAndBlockChildCreatesWhilePending", InspectsDisk },
            { "Interop-LoopbackIoctl.ClientAndServerQueryManagedShareInfoThroughIpcAndSrvsvcWithHeaders", NoLocalPath },
            { "Interop-LoopbackMetadata.ClientAndServerApplyReadOnlyClearingMetadataUpdatesAndRejectAttributeOnlyFileReads", InspectsDisk },
            { "Interop-LoopbackMetadata.ClientAndServerRenameDirectoriesThroughBoundedSetInfo", InspectsDisk },
        };
    }
}
