namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Commands after CREATE check Open.GrantedAccess, which the tree connect's MaximalAccess limits
    /// ([MS-SMB2] 3.3.5.11, 3.3.5.13, 3.3.5.20, 3.3.5.21), and a read-only tree connect reports
    /// FILE_READ_ONLY_VOLUME ([MS-FSCC] 2.5.1).
    /// </summary>
    internal static class ShareAccessOperationCases
    {
        private static readonly byte[] Content = Encoding.ASCII.GetBytes("operations");

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            for (int index = 0; index < ComplianceDialects.All.Length; index++)
            {
                SmbDialect dialect = ComplianceDialects.All[index];
                string name = ComplianceDialects.Name(dialect);
                cases.Add(ShareAccessWire.Case("ReadOnlyTreeOperations-" + ShareAccessWire.Suffix(dialect), name + ": through a MAXIMUM_ALLOWED open on a read-only tree connect WRITE, FLUSH and every modifying SET_INFO are STATUS_ACCESS_DENIED; READ and LOCK succeed; the volume reports FILE_READ_ONLY_VOLUME ([MS-SMB2] 3.3.5.11, 3.3.5.13, 3.3.5.21.1, [MS-FSCC] 2.5.1)", token => ReadOnlyTreeOperationsAsync(dialect, token)));
            }

            cases.Add(ShareAccessWire.Case("RenameAndLinkNeedAddFile", "With DELETE but not FILE_ADD_FILE in MaximalAccess, rename is STATUS_ACCESS_DENIED and a hard link STATUS_NOT_SUPPORTED (no hard links); on a read-write tree connect rename succeeds ([MS-FSA] 2.1.5.15.12, [MS-SMB2] 3.3.5.21.1)", RenameAndLinkAsync));
            cases.Add(ShareAccessWire.Case("SecurityInformationAccess", "QUERY_INFO security needs READ_CONTROL (ACCESS_SYSTEM_SECURITY for the SACL) and SET_INFO security needs WRITE_DAC or WRITE_OWNER, checked before the store is asked ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3, [MS-FSA] 2.1.5.14)", SecurityInformationAsync));
            cases.Add(ShareAccessWire.Case("ExtendedAttributeAndShortNameAccess", "FileFullEaInformation needs FILE_READ_EA to query and FILE_WRITE_EA to set, and FileShortNameInformation needs DELETE, checked before the store answers STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.20.1, 3.3.5.21.1)", ExtendedAttributeAsync));
            return cases;
        }

        private static async Task<ShareAccessTree> SeedAsync(ComplianceServer server, SmbDialect dialect, CancellationToken token)
        {
            ShareAccessTree writer = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            ComplianceCreateResponse file = await writer.OpenAsync("seed.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, token, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await writer.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(file.PersistentFileId, file.VolatileFileId, 0, Content), token).ConfigureAwait(false), "Setup: WRITE");
            await writer.CloseAsync(file, token).ConfigureAwait(false);
            return writer;
        }

        private static async Task<uint> FileSystemAttributesAsync(ShareAccessTree tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await tree.QueryInfoAsync(open, ShareAccessWire.InfoTypeFileSystem, ShareAccessWire.FileFsAttributeInformationClass, 512, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "QUERY_INFO FileFsAttributeInformation");
            return ComplianceReader.U32(ShareAccessWire.OutputBuffer(response), 0, "FileSystemAttributes");
        }

        private static async Task ReadOnlyTreeOperationsAsync(SmbDialect dialect, CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree writer = await SeedAsync(server, dialect, token).ConfigureAwait(false);
            ComplianceCreateResponse writable = await writer.OpenAsync("seed.txt", ComplianceRequests.GenericRead, token).ConfigureAwait(false);
            TestAssertions.Equal(0U, (await FileSystemAttributesAsync(writer, writable, token).ConfigureAwait(false)) & ShareAccessWire.FileReadOnlyVolume, "[MS-FSCC] 2.5.1: a read-write tree connect does not report FILE_READ_ONLY_VOLUME.");
            await writer.CloseAsync(writable, token).ConfigureAwait(false);

            authorizer.Answer(OpenCifsShareAuthorizationResult.ReadOnly);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("seed.txt", ComplianceRequests.MaximumAllowed, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.FileReadOnlyVolume, (await FileSystemAttributesAsync(tree, open, token).ConfigureAwait(false)) & ShareAccessWire.FileReadOnlyVolume, "[MS-FSCC] 2.5.1: a tree connect without write access reports FILE_READ_ONLY_VOLUME.");

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, 0, Content), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.13: WRITE without FILE_WRITE_DATA or FILE_APPEND_DATA granted");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.ExchangeAsync(Smb2Command.Flush, ComplianceRequests.Flush(open.PersistentFileId, open.VolatileFileId), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.11: FLUSH without FILE_WRITE_DATA or FILE_APPEND_DATA granted");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileBasicInformationClass, ShareAccessWire.BasicInformation(ShareAccessWire.AttributeReadOnly), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: FileBasicInformation needs FILE_WRITE_ATTRIBUTES");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileEndOfFileInformationClass, new byte[8], token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: FileEndOfFileInformation needs FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileAllocationInformationClass, new byte[8], token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: FileAllocationInformation needs FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileDispositionInformationClass, new byte[] { 1 }, token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: FileDispositionInformation needs DELETE");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileRenameInformationClass, ShareAccessWire.RenameInformation("renamed.txt"), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: FileRenameInformation needs DELETE");

            ComplianceMessage read = await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 64), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, read, "[MS-SMB2] 3.3.5.12: READ with FILE_READ_DATA granted");

            // [MS-SMB2] 3.3.5.14 and [MS-FSA] 2.1.5.8 check no access for byte-range locks.
            List<ComplianceLockElement> locks = new List<ComplianceLockElement> { new ComplianceLockElement(0, 4, ComplianceLockElement.Shared | ComplianceLockElement.FailImmediately) };
            ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.Lock, ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, locks), token).ConfigureAwait(false), "LOCK has no access check ([MS-SMB2] 3.3.5.14)");
            await tree.CloseAsync(open, token).ConfigureAwait(false);

            ComplianceCreateResponse check = await writer.OpenAsync("seed.txt", ComplianceRequests.GenericRead, token).ConfigureAwait(false);
            TestAssertions.Equal((ulong)Content.Length, check.EndOfFile, "The refused requests changed nothing.");
            await writer.CloseAsync(check, token).ConfigureAwait(false);
        }

        private static async Task RenameAndLinkAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree writer = await SeedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);

            authorizer.Answer(OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.ReadOnly | OpenCifsShareAccessMask.Delete));
            await using (ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false))
            {
                ComplianceCreateResponse open = await tree.OpenAsync("seed.txt", ComplianceRequests.Delete | ComplianceRequests.FileReadAttributes, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileRenameInformationClass, ShareAccessWire.RenameInformation("renamed.txt"), token).ConfigureAwait(false), "[MS-FSA] 2.1.5.15.12: a rename adds a name to the destination directory, which needs FILE_ADD_FILE");
                ComplianceAssert.Status(NtStatus.NotSupported, await tree.SetInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileLinkInformationClass, ShareAccessWire.RenameInformation("linked.txt"), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: the store has no hard links, so FileLinkInformation is STATUS_NOT_SUPPORTED and nothing is linked");
                await tree.CloseAsync(open, token).ConfigureAwait(false);
            }

            ComplianceCreateResponse renamed = await writer.OpenAsync("seed.txt", ComplianceRequests.Delete | ComplianceRequests.FileReadAttributes, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await writer.SetInfoAsync(renamed, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileRenameInformationClass, ShareAccessWire.RenameInformation("renamed.txt"), token).ConfigureAwait(false), "On a read-write tree connect the rename succeeds");
            await writer.CloseAsync(renamed, token).ConfigureAwait(false);
        }

        private static async Task SecurityInformationAsync(CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await SeedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);

            ComplianceCreateResponse data = await tree.OpenAsync("seed.txt", ComplianceRequests.FileReadData, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.QueryInfoAsync(data, ShareAccessWire.InfoTypeSecurity, 0, 4096, token, ShareAccessWire.OwnerSecurityInformation).ConfigureAwait(false), "[MS-FSA] 2.1.5.14: querying the owner needs READ_CONTROL");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(data, ShareAccessWire.InfoTypeSecurity, 0, new byte[20], token, ShareAccessWire.DaclSecurityInformation).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.3: setting the DACL needs WRITE_DAC");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(data, ShareAccessWire.InfoTypeSecurity, 0, new byte[20], token, ShareAccessWire.OwnerSecurityInformation).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.3: setting the owner needs WRITE_OWNER");
            await tree.CloseAsync(data, token).ConfigureAwait(false);

            ComplianceCreateResponse control = await tree.OpenAsync("seed.txt", ComplianceRequests.ReadControl | ShareAccessWire.WriteDac | ShareAccessWire.WriteOwner, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.QueryInfoAsync(control, ShareAccessWire.InfoTypeSecurity, 0, 4096, token, ShareAccessWire.OwnerSecurityInformation).ConfigureAwait(false), "With READ_CONTROL the query passes the access check; the in-memory store implements security");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.QueryInfoAsync(control, ShareAccessWire.InfoTypeSecurity, 0, 4096, token, ShareAccessWire.SaclSecurityInformation).ConfigureAwait(false), "[MS-FSA] 2.1.5.14: querying the SACL needs ACCESS_SYSTEM_SECURITY");
            ComplianceAssert.Status(NtStatus.InvalidSecurityDescr, await tree.SetInfoAsync(control, ShareAccessWire.InfoTypeSecurity, 0, new byte[20], token, ShareAccessWire.DaclSecurityInformation | ShareAccessWire.OwnerSecurityInformation).ConfigureAwait(false), "With WRITE_DAC and WRITE_OWNER the set passes the access check; the zeroed descriptor is then rejected ([MS-DTYP] 2.4.6)");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(control, ShareAccessWire.InfoTypeSecurity, 0, new byte[20], token, ShareAccessWire.SaclSecurityInformation).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.3: setting the SACL needs ACCESS_SYSTEM_SECURITY");
            await tree.CloseAsync(control, token).ConfigureAwait(false);
        }

        private static async Task ExtendedAttributeAsync(CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await SeedAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            // One FILE_FULL_EA_INFORMATION entry ([MS-FSCC] 2.4.15): name "A", no value.
            byte[] ea = new byte[] { 0, 0, 0, 0, 0, 1, 0, 0, (byte)'A', 0 };

            ComplianceCreateResponse attributes = await tree.OpenAsync("seed.txt", ComplianceRequests.FileReadAttributes, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.QueryInfoAsync(attributes, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileFullEaInformationClass, 4096, token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.20.1: querying FileFullEaInformation needs FILE_READ_EA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(attributes, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileFullEaInformationClass, ea, token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: setting FileFullEaInformation needs FILE_WRITE_EA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.SetInfoAsync(attributes, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileShortNameInformationClass, ShareAccessWire.RenameInformation("SHORT~1.TXT").AsSpan(16).ToArray(), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.21.1: setting FileShortNameInformation needs DELETE");
            await tree.CloseAsync(attributes, token).ConfigureAwait(false);

            ComplianceCreateResponse full = await tree.OpenAsync("seed.txt", ComplianceRequests.FileReadAttributes | ShareAccessWire.FileWriteEa | ComplianceRequests.Delete, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.NotSupported, await tree.SetInfoAsync(full, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileFullEaInformationClass, ea, token).ConfigureAwait(false), "With FILE_WRITE_EA the set passes the access check; the store keeps no extended attributes");
            ComplianceAssert.Status(NtStatus.NotSupported, await tree.SetInfoAsync(full, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileShortNameInformationClass, ShareAccessWire.RenameInformation("SHORT~1.TXT").AsSpan(16).ToArray(), token).ConfigureAwait(false), "With DELETE the short name set passes the access check; the store keeps no short names");
            await tree.CloseAsync(full, token).ConfigureAwait(false);
        }
    }
}
