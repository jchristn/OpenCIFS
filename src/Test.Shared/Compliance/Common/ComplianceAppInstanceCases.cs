namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// SMB2_CREATE_APP_INSTANCE_ID and SMB2_CREATE_APP_INSTANCE_VERSION ([MS-SMB2] 2.2.13.2.13, 2.2.13.2.15,
    /// 3.3.5.9.13): a CREATE from another client with the same application instance closes the earlier open.
    /// </summary>
    internal static class ComplianceAppInstanceCases
    {
        private static readonly string AppInstanceIdName = Encoding.Latin1.GetString(new byte[] { 0x45, 0xBC, 0xA6, 0x6A, 0xEF, 0xA7, 0xF7, 0x4A, 0x90, 0x08, 0xFA, 0x46, 0x2E, 0x14, 0x4D, 0x74 });
        private static readonly string AppInstanceVersionName = Encoding.Latin1.GetString(new byte[] { 0xB9, 0x82, 0xD0, 0xB7, 0x3B, 0x56, 0x07, 0x4F, 0xA0, 0x7B, 0x52, 0x4A, 0x81, 0x16, 0xA0, 0x10 });
        private const uint Access = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (!ComplianceDialects.IsSmb3(dialect))
            {
                // [MS-SMB2] 3.3.5.9.13 applies only to the SMB 3.x dialect family.
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "AppInstance.OtherClientClosesOpen", "A CREATE from a client with another ClientGuid naming the same AppInstanceId, path and share closes the earlier open (3.3.4.17) before the share-mode check; the earlier handle then fails with STATUS_FILE_CLOSED ([MS-SMB2] 3.3.5.9.13)",
                ComplianceCase.Ids("FEAT.CREATE.APP_INSTANCE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    Guid appInstanceId = Guid.NewGuid();
                    ComplianceCreateResponse first = await OpenWithAppInstanceAsync(tree, "app.txt", appInstanceId, null, token).ConfigureAwait(false);
                    await using ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    ComplianceMessage second = await CreateWithAppInstanceAsync(other, "app.txt", appInstanceId, null, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, second, "Second client's CREATE with the same AppInstanceId");
                    ComplianceAssert.Error(NtStatus.FileClosed, await tree.CloseAsync(first, token).ConfigureAwait(false), dialect, "CLOSE of the open the server closed");
                    ComplianceAssert.Status(NtStatus.Success, await other.CloseAsync(ComplianceCreateResponse.Parse(second.Body), token).ConfigureAwait(false), "CLOSE of the new open");
                }));
            cases.Add(ComplianceCase.Create(dialect, "AppInstance.OnlyOtherClientsSameIdAndPath", "The earlier open is not closed when the ClientGuid is the same, the AppInstanceId differs, or the path differs: the CREATE meets the share mode with STATUS_SHARING_VIOLATION ([MS-SMB2] 3.3.5.9.13)",
                ComplianceCase.Ids("FEAT.CREATE.APP_INSTANCE"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    Guid appInstanceId = Guid.NewGuid();
                    ComplianceCreateResponse first = await OpenWithAppInstanceAsync(tree, "app-keep.txt", appInstanceId, null, token).ConfigureAwait(false);
                    await using ComplianceTreeContext sameClient = await tree.OpenPeerAsync(token, tree.Connection.ClientGuid).ConfigureAwait(false);
                    ComplianceAssert.Error(NtStatus.SharingViolation, await CreateWithAppInstanceAsync(sameClient, "app-keep.txt", appInstanceId, null, token).ConfigureAwait(false), dialect, "Same ClientGuid");
                    await using ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    ComplianceAssert.Error(NtStatus.SharingViolation, await CreateWithAppInstanceAsync(other, "app-keep.txt", Guid.NewGuid(), null, token).ConfigureAwait(false), dialect, "Another AppInstanceId");
                    ComplianceAssert.Error(NtStatus.SharingViolation, await other.CreateAsync("app-keep.txt", token, Access, ComplianceRequests.ShareNone).ConfigureAwait(false), dialect, "No SMB2_CREATE_APP_INSTANCE_ID");
                    ComplianceCreateResponse elsewhere = ComplianceCreateResponse.Parse((await CreateWithAppInstanceAsync(other, "app-elsewhere.txt", appInstanceId, null, token).ConfigureAwait(false)).Body);
                    ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(first, token).ConfigureAwait(false), "The first open survived every CREATE");
                    await other.CloseAsync(elsewhere, token).ConfigureAwait(false);
                }));
            cases.Add(ComplianceCase.Create(dialect, "AppInstance.ClosesDetachedDurableOpen", "A CREATE with the AppInstanceId of a durable open whose connection is gone closes that open, so a later DH2C reconnect of it fails with STATUS_OBJECT_NAME_NOT_FOUND ([MS-SMB2] 3.3.5.9.13, 3.3.5.9.12)",
                ComplianceCase.Ids("FEAT.CREATE.APP_INSTANCE", "FEAT.DURABLE.V2_RECONNECT"),
                async token =>
                {
                    ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);

                    try
                    {
                        Guid clientGuid = tree.Connection.ClientGuid;
                        Guid createGuid = Guid.NewGuid();
                        Guid appInstanceId = Guid.NewGuid();
                        ComplianceMessage created = await tree.CreateAsync("app-durable.txt", token, Access, ComplianceRequests.ShareNone, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OplockBatch, new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(createGuid, 60000, 0), AppInstanceId(appInstanceId) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE with SMB2_CREATE_APP_INSTANCE_ID");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        TestAssertions.True(open.FindContext("DH2Q") != null, "Durable handle granted.");
                        await tree.Connection.DisposeAsync().ConfigureAwait(false);
                        await Task.Delay(200, token).ConfigureAwait(false);

                        await using (ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false))
                        {
                            ComplianceMessage takeover = await CreateWithAppInstanceAsync(other, "app-durable.txt", appInstanceId, null, token).ConfigureAwait(false);
                            ComplianceAssert.Status(NtStatus.Success, takeover, "Another client's CREATE with the AppInstanceId");
                            await other.CloseAsync(ComplianceCreateResponse.Parse(takeover.Body), token).ConfigureAwait(false);
                        }

                        await using (ComplianceTreeContext original = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false))
                        {
                            ComplianceMessage reconnect = await original.CreateAsync("app-durable.txt", token, Access, ComplianceRequests.ShareNone, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OplockBatch, new ComplianceCreateContext[] { ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0) }).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.ObjectNameNotFound, reconnect, dialect, "DH2C of the closed durable open");
                        }
                    }
                    finally
                    {
                        await tree.Server.DisposeAsync().ConfigureAwait(false);
                    }
                }));

            if (dialect == SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "AppInstance.VersionChecks", "On SMB 3.1.1 an open with an application instance version is not closed, and the CREATE fails with STATUS_FILE_FORCED_CLOSED, when the request has no SMB2_CREATE_APP_INSTANCE_VERSION or a version that is not higher; a higher version closes it ([MS-SMB2] 3.3.5.9.13)",
                    ComplianceCase.Ids("FEAT.CREATE.APP_INSTANCE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        Guid appInstanceId = Guid.NewGuid();
                        ComplianceCreateResponse first = await OpenWithAppInstanceAsync(tree, "app-version.txt", appInstanceId, AppInstanceVersion(2, 5), token).ConfigureAwait(false);
                        await using ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.FileForcedClosed, await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, AppInstanceVersion(2, 5), token).ConfigureAwait(false), dialect, "Equal version");
                        ComplianceAssert.Error(NtStatus.FileForcedClosed, await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, AppInstanceVersion(2, 4), token).ConfigureAwait(false), dialect, "Lower VersionLow");
                        ComplianceAssert.Error(NtStatus.FileForcedClosed, await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, AppInstanceVersion(1, 9), token).ConfigureAwait(false), dialect, "Lower VersionHigh");
                        ComplianceAssert.Error(NtStatus.FileForcedClosed, await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, null, token).ConfigureAwait(false), dialect, "No SMB2_CREATE_APP_INSTANCE_VERSION");
                        ComplianceMessage higher = await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, AppInstanceVersion(2, 6), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, higher, "Higher VersionLow");
                        ComplianceAssert.Error(NtStatus.FileClosed, await tree.CloseAsync(first, token).ConfigureAwait(false), dialect, "CLOSE of the open the server closed");
                        await other.CloseAsync(ComplianceCreateResponse.Parse(higher.Body), token).ConfigureAwait(false);
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "AppInstance.VersionNotUsedBefore311", "Before SMB 3.1.1 SMB2_CREATE_APP_INSTANCE_VERSION is not used: a lower version still closes the earlier open ([MS-SMB2] 2.2.13.2.15, 3.3.5.9.13)",
                    ComplianceCase.Ids("FEAT.CREATE.APP_INSTANCE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        Guid appInstanceId = Guid.NewGuid();
                        ComplianceCreateResponse first = await OpenWithAppInstanceAsync(tree, "app-version.txt", appInstanceId, AppInstanceVersion(2, 5), token).ConfigureAwait(false);
                        await using ComplianceTreeContext other = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceMessage lower = await CreateWithAppInstanceAsync(other, "app-version.txt", appInstanceId, AppInstanceVersion(1, 0), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, lower, "Lower version");
                        ComplianceAssert.Error(NtStatus.FileClosed, await tree.CloseAsync(first, token).ConfigureAwait(false), dialect, "CLOSE of the open the server closed");
                        await other.CloseAsync(ComplianceCreateResponse.Parse(lower.Body), token).ConfigureAwait(false);
                    }));
            }

            return cases;
        }

        private static async Task<ComplianceCreateResponse> OpenWithAppInstanceAsync(ComplianceTreeContext tree, string name, Guid appInstanceId, ComplianceCreateContext? version, CancellationToken token)
        {
            ComplianceMessage response = await CreateWithAppInstanceAsync(tree, name, appInstanceId, version, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Setup: CREATE '" + name + "' with SMB2_CREATE_APP_INSTANCE_ID");
            return ComplianceCreateResponse.Parse(response.Body);
        }

        private static Task<ComplianceMessage> CreateWithAppInstanceAsync(ComplianceTreeContext tree, string name, Guid appInstanceId, ComplianceCreateContext? version, CancellationToken token)
        {
            ComplianceCreateContext[] contexts = version == null
                ? new ComplianceCreateContext[] { AppInstanceId(appInstanceId) }
                : new ComplianceCreateContext[] { AppInstanceId(appInstanceId), version };
            return tree.CreateAsync(name, token, Access, ComplianceRequests.ShareNone, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OplockNone, contexts);
        }

        private static ComplianceCreateContext AppInstanceId(Guid appInstanceId)
        {
            return new ComplianceCreateContext(AppInstanceIdName, new ComplianceWriter().U16(20).U16(0).Guid(appInstanceId).ToArray());
        }

        private static ComplianceCreateContext AppInstanceVersion(ulong high, ulong low)
        {
            return new ComplianceCreateContext(AppInstanceVersionName, new ComplianceWriter().U16(24).U16(0).U32(0).U64(high).U64(low).ToArray());
        }
    }
}
