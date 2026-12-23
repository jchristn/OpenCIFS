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
    /// CREATE against TreeConnect.MaximalAccess ([MS-SMB2] 3.3.5.9): the share check of DesiredAccess with generic
    /// rights mapped, MAXIMUM_ALLOWED, the disposition's access ([MS-FSA] 2.1.5.1.1, 2.1.5.1.2), FILE_DELETE_ON_CLOSE,
    /// Open.GrantedAccess, and the MxAc context.
    /// </summary>
    internal static class ShareAccessCreateCases
    {
        private const uint GenericExecute = ShareAccessWire.GenericExecute;

        private static readonly byte[] Content = Encoding.ASCII.GetBytes("share access");

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            for (int index = 0; index < ComplianceDialects.All.Length; index++)
            {
                SmbDialect dialect = ComplianceDialects.All[index];
                string name = ComplianceDialects.Name(dialect);
                string suffix = ShareAccessWire.Suffix(dialect);
                cases.Add(ShareAccessWire.Case("ReadOnlyCreateRefusesWriteAccess-" + suffix, name + ": on a read-only tree connect every write right, generic or specific, and FILE_DELETE_ON_CLOSE are STATUS_ACCESS_DENIED; read access opens ([MS-SMB2] 3.3.5.9)", token => ReadOnlyDesiredAccessAsync(dialect, token)));
                cases.Add(ShareAccessWire.Case("ReadOnlyCreateRefusesDispositions-" + suffix, name + ": on a read-only tree connect creating a file or directory, overwriting and superseding are STATUS_ACCESS_DENIED and change nothing ([MS-FSA] 2.1.5.1.1, 2.1.5.1.2)", token => ReadOnlyDispositionAsync(dialect, token)));
                cases.Add(ShareAccessWire.Case("GrantedAccess-" + suffix, name + ": Open.GrantedAccess maps generic rights, resolves MAXIMUM_ALLOWED to the tree connect's MaximalAccess, and lets FILE_EXECUTE read; FileAccessInformation and MxAc report it ([MS-SMB2] 3.3.5.9, 3.3.5.9.5)", token => GrantedAccessAsync(dialect, token)));
            }

            cases.Add(ShareAccessWire.Case("MaximumAllowedOnReadOnlyFile", "MAXIMUM_ALLOWED on a FILE_ATTRIBUTE_READONLY file opens without FILE_WRITE_DATA, FILE_APPEND_DATA and FILE_DELETE_CHILD, and an explicit FILE_WRITE_DATA is still refused ([MS-FSA] 2.1.5.1.2.1)", MaximumAllowedOnReadOnlyFileAsync));
            cases.Add(ShareAccessWire.Case("CustomMaskDispositions", "With MaximalAccess FILE_GENERIC_READ | FILE_ADD_FILE a file can be created but not a directory (FILE_ADD_SUBDIRECTORY), and an existing file cannot be superseded (DELETE) ([MS-FSA] 2.1.5.1.1, 2.1.5.1.2)", CustomMaskDispositionsAsync));
            cases.Add(ShareAccessWire.Case("DeleteOnCloseNeedsShareDelete", "FILE_DELETE_ON_CLOSE is STATUS_ACCESS_DENIED when MaximalAccess lacks DELETE and deletes the file when it has it ([MS-SMB2] 3.3.5.9)", DeleteOnCloseAsync));
            cases.Add(ShareAccessWire.Case("FileSystemSeesGrantedAccess", "The file system receives the computed GrantedAccess with the CREATE and the tree connect's MaximalAccess and the guest identity in every caller context ([MS-SMB2] 3.3.5.9)", FileSystemSeesGrantedAccessAsync));
            return cases;
        }

        private static async Task<ShareAccessTree> SeedThenReadOnlyAsync(ComplianceServer server, ShareAccessDelegateAuthorizer authorizer, SmbDialect dialect, CancellationToken token)
        {
            await using (ShareAccessTree writer = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false))
            {
                TestAssertions.Equal(ShareAccessWire.FullAccess, writer.MaximalAccess, "Setup: the seeding tree connect is read-write.");
                ComplianceCreateResponse file = await writer.OpenAsync("seed.txt", ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, token, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                ComplianceMessage write = await writer.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(file.PersistentFileId, file.VolatileFileId, 0, Content), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, write, "Setup: WRITE");
                await writer.CloseAsync(file, token).ConfigureAwait(false);
                ComplianceCreateResponse directory = await writer.OpenAsync("dir", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                await writer.CloseAsync(directory, token).ConfigureAwait(false);
            }

            authorizer.Answer(OpenCifsShareAuthorizationResult.ReadOnly);
            ShareAccessTree reader = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, reader.MaximalAccess, "Setup: the second tree connect is read-only.");
            return reader;
        }

        private static async Task ReadOnlyDesiredAccessAsync(SmbDialect dialect, CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await SeedThenReadOnlyAsync(server, authorizer, dialect, token).ConfigureAwait(false);

            uint[] refused = new uint[]
            {
                ComplianceRequests.GenericWrite,
                ComplianceRequests.GenericAll,
                ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite,
                ComplianceRequests.FileWriteData,
                ComplianceRequests.FileAppendData,
                ShareAccessWire.FileWriteEa,
                ComplianceRequests.FileWriteAttributes,
                ShareAccessWire.FileDeleteChild,
                ComplianceRequests.Delete,
                ShareAccessWire.WriteDac,
                ShareAccessWire.WriteOwner,
                ComplianceRequests.MaximumAllowed | ComplianceRequests.FileWriteData
            };

            for (int index = 0; index < refused.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync("seed.txt", refused[index], token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, response, "[MS-SMB2] 3.3.5.9: DesiredAccess " + ShareAccessWire.Hex(refused[index]) + " is not within MaximalAccess 0x001200A9");
            }

            // FILE_DELETE_ON_CLOSE needs DELETE in DesiredAccess (otherwise STATUS_INVALID_PARAMETER), and DELETE is not
            // within a read-only MaximalAccess.
            ComplianceMessage deleteOnClose = await tree.CreateAsync("seed.txt", ComplianceRequests.Delete | ComplianceRequests.FileReadData, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, deleteOnClose, "[MS-SMB2] 3.3.5.9: a FILE_DELETE_ON_CLOSE open with DELETE is refused when TreeConnect.MaximalAccess lacks DELETE");

            ComplianceMessage missing = await tree.CreateAsync("missing.txt", ComplianceRequests.GenericWrite, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, missing, "[MS-SMB2] 3.3.5.9: the share check comes before the name is looked up, so a refused open does not reveal whether the name exists");

            uint[] allowed = new uint[]
            {
                ComplianceRequests.GenericRead,
                GenericExecute,
                ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize,
                ComplianceRequests.ReadControl,
                ComplianceRequests.MaximumAllowed,
                ShareAccessWire.ReadOnlyAccess
            };

            for (int index = 0; index < allowed.Length; index++)
            {
                ComplianceCreateResponse open = await tree.OpenAsync("seed.txt", allowed[index], token).ConfigureAwait(false);
                await tree.CloseAsync(open, token).ConfigureAwait(false);
            }

            // READ and QUERY_DIRECTORY are within a read-only tree connect.
            ComplianceCreateResponse file = await tree.OpenAsync("seed.txt", ComplianceRequests.GenericRead, token).ConfigureAwait(false);
            ComplianceMessage read = await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(file.PersistentFileId, file.VolatileFileId, 0, 64), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, read, "[MS-SMB2] 3.3.5.12: READ with FILE_READ_DATA granted succeeds on a read-only tree connect");
            TestAssertions.Equal((uint)Content.Length, ComplianceReader.U32(read.Body, 4, "DataLength"), "READ returns the seeded content.");
            await tree.CloseAsync(file, token).ConfigureAwait(false);

            ComplianceCreateResponse directory = await tree.OpenAsync(string.Empty, ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceMessage list = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directory.PersistentFileId, directory.VolatileFileId, ShareAccessWire.FileNamesInformationClass, 0x01, "*", 4096), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, list, "[MS-SMB2] 3.3.5.18: QUERY_DIRECTORY with FILE_LIST_DIRECTORY granted succeeds on a read-only tree connect");
            await tree.CloseAsync(directory, token).ConfigureAwait(false);
        }

        private static async Task ReadOnlyDispositionAsync(SmbDialect dialect, CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await SeedThenReadOnlyAsync(server, authorizer, dialect, token).ConfigureAwait(false);

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("new.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.1: FILE_CREATE needs FILE_ADD_FILE on the parent");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("new.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.1: FILE_OPEN_IF of a missing name creates, so it needs FILE_ADD_FILE");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("new.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.1: FILE_OVERWRITE_IF of a missing name needs FILE_ADD_FILE");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("newdir", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionCreate, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.1: creating a directory needs FILE_ADD_SUBDIRECTORY on the parent");
            ComplianceAssert.Status(NtStatus.ObjectNameNotFound, await tree.CreateAsync("new.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpen).ConfigureAwait(false), "The refused creates created nothing");
            ComplianceAssert.Status(NtStatus.ObjectNameNotFound, await tree.CreateAsync("newdir", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), "The refused directory create created nothing");

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("seed.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOverwrite).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2: FILE_OVERWRITE needs FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("seed.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2: FILE_OVERWRITE_IF of an existing file needs FILE_WRITE_DATA");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("seed.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionSupersede).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2: FILE_SUPERSEDE needs DELETE");

            ComplianceCreateResponse open = await tree.OpenAsync("seed.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            TestAssertions.Equal((ulong)Content.Length, open.EndOfFile, "The refused overwrites left the file's content alone.");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await tree.OpenAsync("dir", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            await tree.CloseAsync(directory, token).ConfigureAwait(false);
        }

        private static async Task GrantedAccessAsync(SmbDialect dialect, CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await SeedThenReadOnlyAsync(server, authorizer, dialect, token).ConfigureAwait(false);

            await ExpectGrantedAsync(tree, ComplianceRequests.GenericRead, 0x00120089U, "[MS-SMB2] 2.2.13.1.1: GENERIC_READ is FILE_GENERIC_READ", token).ConfigureAwait(false);
            await ExpectGrantedAsync(tree, GenericExecute, 0x001200A0U, "[MS-SMB2] 2.2.13.1.1: GENERIC_EXECUTE is FILE_GENERIC_EXECUTE; the FILE_READ_DATA that FILE_EXECUTE brings is not reported, as on Windows (smbtorture smb2.getinfo.granted)", token).ConfigureAwait(false);

            // [MS-SMB2] 3.3.5.9, 3.3.5.12: FILE_EXECUTE alone lets READ through.
            ComplianceCreateResponse execute = await tree.OpenAsync("seed.txt", ShareAccessWire.FileExecute | ComplianceRequests.FileReadAttributes, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(execute.PersistentFileId, execute.VolatileFileId, 0, 64), token).ConfigureAwait(false), "[MS-SMB2] 3.3.5.9: an open with FILE_EXECUTE has FILE_READ_DATA for READ");
            await tree.CloseAsync(execute, token).ConfigureAwait(false);
            await ExpectGrantedAsync(tree, ComplianceRequests.MaximumAllowed, ShareAccessWire.ReadOnlyAccess, "[MS-SMB2] 3.3.5.9: MAXIMUM_ALLOWED is granted the tree connect's MaximalAccess", token).ConfigureAwait(false);
            await ExpectGrantedAsync(tree, ComplianceRequests.FileReadAttributes, ComplianceRequests.FileReadAttributes, "[MS-SMB2] 3.3.5.9: a specific right is granted as requested", token).ConfigureAwait(false);

            ComplianceCreateResponse withContext = await tree.OpenAsync("seed.txt", ComplianceRequests.FileReadAttributes, token, contexts: ShareAccessWire.MaximalAccessContext()).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, ShareAccessWire.ReadMaximalAccessContext(withContext), "[MS-SMB2] 3.3.5.9.5: MxAc reports the access the user has on the object, which a read-only tree connect limits to 0x001200A9.");
            await tree.CloseAsync(withContext, token).ConfigureAwait(false);

            // A write through an open whose access the share limited fails ([MS-SMB2] 3.3.5.13).
            ComplianceCreateResponse maximum = await tree.OpenAsync("seed.txt", ComplianceRequests.MaximumAllowed, token).ConfigureAwait(false);
            ComplianceMessage write = await tree.ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(maximum.PersistentFileId, maximum.VolatileFileId, 0, Content), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, write, "[MS-SMB2] 3.3.5.13: WRITE needs FILE_WRITE_DATA or FILE_APPEND_DATA in Open.GrantedAccess, which MAXIMUM_ALLOWED on a read-only tree connect does not include");
            await tree.CloseAsync(maximum, token).ConfigureAwait(false);

            authorizer.Answer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ShareAccessTree full = await ShareAccessTree.OpenAsync(server, dialect, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.FullAccess, full.MaximalAccess, "Each TREE_CONNECT asks the authorizer again.");
            await ExpectGrantedAsync(full, ComplianceRequests.MaximumAllowed, ShareAccessWire.FullAccess, "[MS-SMB2] 3.3.5.9: on a read-write tree connect MAXIMUM_ALLOWED is FILE_ALL_ACCESS", token).ConfigureAwait(false);
            await ExpectGrantedAsync(full, ComplianceRequests.GenericAll, ShareAccessWire.FullAccess, "[MS-SMB2] 2.2.13.1.1: GENERIC_ALL is FILE_ALL_ACCESS", token).ConfigureAwait(false);
            await ExpectGrantedAsync(full, ComplianceRequests.GenericWrite, 0x00120116U, "[MS-SMB2] 2.2.13.1.1: GENERIC_WRITE is FILE_GENERIC_WRITE", token).ConfigureAwait(false);
        }

        private static async Task ExpectGrantedAsync(ShareAccessTree tree, uint desiredAccess, uint expected, string because, CancellationToken token)
        {
            ComplianceCreateResponse open = await tree.OpenAsync("seed.txt", desiredAccess, token).ConfigureAwait(false);
            TestAssertions.Equal(expected, await tree.QueryGrantedAccessAsync(open, token).ConfigureAwait(false), because + " (FileAccessInformation, [MS-FSCC] 2.4.1).");
            await tree.CloseAsync(open, token).ConfigureAwait(false);
        }

        private static async Task MaximumAllowedOnReadOnlyFileAsync(CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            ComplianceCreateResponse file = await tree.OpenAsync("readonly.txt", ComplianceRequests.FileWriteAttributes, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.SetInfoAsync(file, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileBasicInformationClass, ShareAccessWire.BasicInformation(ShareAccessWire.AttributeReadOnly), token).ConfigureAwait(false), "Setup: set FILE_ATTRIBUTE_READONLY");
            await tree.CloseAsync(file, token).ConfigureAwait(false);

            ComplianceCreateResponse maximum = await tree.OpenAsync("readonly.txt", ComplianceRequests.MaximumAllowed, token, contexts: ShareAccessWire.MaximalAccessContext()).ConfigureAwait(false);
            TestAssertions.Equal(0x001F01B9U, await tree.QueryGrantedAccessAsync(maximum, token).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2.1: MAXIMUM_ALLOWED on a read-only file is granted FILE_ALL_ACCESS less FILE_WRITE_DATA, FILE_APPEND_DATA and FILE_DELETE_CHILD.");
            TestAssertions.Equal(0x001F01B9U, ShareAccessWire.ReadMaximalAccessContext(maximum), "[MS-SMB2] 3.3.5.9.5: MxAc of a read-only file leaves out the same rights.");
            await tree.CloseAsync(maximum, token).ConfigureAwait(false);

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("readonly.txt", ComplianceRequests.FileWriteData, token).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2.1: an explicit FILE_WRITE_DATA on a read-only file is refused");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("readonly.txt", ComplianceRequests.MaximumAllowed | ComplianceRequests.FileAppendData, token).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2.1: MAXIMUM_ALLOWED with an explicit FILE_APPEND_DATA on a read-only file is refused");
        }

        private static async Task CustomMaskDispositionsAsync(CancellationToken token)
        {
            const uint AddFile = 0x00000002U;
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.Grant(ComplianceRequests.GenericRead | AddFile));
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using ShareAccessTree tree = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb30, token).ConfigureAwait(false);
            TestAssertions.Equal(0x0012008BU, tree.MaximalAccess, "MaximalAccess is FILE_GENERIC_READ | FILE_ADD_FILE.");

            ComplianceCreateResponse created = await tree.OpenAsync("created.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
            await tree.CloseAsync(created, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("subdir", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionCreate, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.1: FILE_ADD_FILE does not allow creating a directory, which needs FILE_ADD_SUBDIRECTORY");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("created.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionSupersede).ConfigureAwait(false), "[MS-FSA] 2.1.5.1.2: FILE_SUPERSEDE needs DELETE");
            ComplianceCreateResponse overwritten = await tree.OpenAsync("created.txt", ComplianceRequests.GenericRead, token, ComplianceRequests.DispositionOverwrite).ConfigureAwait(false);
            await tree.CloseAsync(overwritten, token).ConfigureAwait(false);
        }

        private static async Task DeleteOnCloseAsync(CancellationToken token)
        {
            ShareAccessDelegateAuthorizer authorizer = new ShareAccessDelegateAuthorizer(OpenCifsShareAuthorizationResult.ReadWrite);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.ShareAuthorizer = authorizer, token).ConfigureAwait(false);
            await using (ShareAccessTree writer = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false))
            {
                ComplianceCreateResponse file = await writer.OpenAsync("doc.txt", ComplianceRequests.GenericWrite, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                await writer.CloseAsync(file, token).ConfigureAwait(false);
            }

            authorizer.Answer(OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.ReadOnly));
            await using (ShareAccessTree reader = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false))
            {
                ComplianceMessage refused = await reader.CreateAsync("doc.txt", ComplianceRequests.Delete | ComplianceRequests.FileReadAttributes, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, refused, "[MS-SMB2] 3.3.5.9: FILE_DELETE_ON_CLOSE without DELETE in MaximalAccess");
            }

            authorizer.Answer(OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.ReadOnly | OpenCifsShareAccessMask.Delete));
            await using ShareAccessTree deleter = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false);
            TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess | ComplianceRequests.Delete, deleter.MaximalAccess, "MaximalAccess is read-only plus DELETE.");
            ComplianceCreateResponse doomed = await deleter.OpenAsync("doc.txt", ComplianceRequests.Delete | ComplianceRequests.FileReadAttributes, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
            await deleter.CloseAsync(doomed, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.ObjectNameNotFound, await deleter.CreateAsync("doc.txt", ComplianceRequests.FileReadAttributes, token).ConfigureAwait(false), "FILE_DELETE_ON_CLOSE with DELETE granted deleted the file at close");
        }

        private static async Task FileSystemSeesGrantedAccessAsync(CancellationToken token)
        {
            ShareAccessRecordingFileSystem? recording = null;
            await using ComplianceServer server = await ComplianceServer.StartAsync(
                options =>
                {
                    options.AllowGuest = true;
                    options.MapUnknownUsersToGuest = true;
                },
                token,
                wrapFileSystem: inner =>
                {
                    recording = new ShareAccessRecordingFileSystem(inner);
                    return recording;
                }).ConfigureAwait(false);

            await using (ShareAccessTree writer = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token).ConfigureAwait(false))
            {
                ComplianceCreateResponse file = await writer.OpenAsync("recorded.txt", ComplianceRequests.GenericWrite, token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                await writer.CloseAsync(file, token).ConfigureAwait(false);
            }

            int before = recording!.Contexts.Count;
            int createsBefore = recording.CreateRequests.Count;
            await using ShareAccessTree guest = await ShareAccessTree.OpenAsync(server, SmbDialect.Smb311, token, ShareAccessTree.UnknownUserName, "anything").ConfigureAwait(false);
            ComplianceCreateResponse open = await guest.OpenAsync("recorded.txt", ComplianceRequests.GenericRead, token).ConfigureAwait(false);
            ComplianceMessage read = await guest.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 16), token).ConfigureAwait(false);
            TestAssertions.True(read.Status == NtStatus.Success || read.Status == NtStatus.EndOfFile, "Setup: READ of the empty file.");
            await guest.CloseAsync(open, token).ConfigureAwait(false);

            IReadOnlyList<OpenCifsFileSystemCreateRequest> creates = recording.CreateRequests;
            TestAssertions.True(creates.Count > createsBefore, "The guest's CREATE reached the file system.");
            OpenCifsFileSystemCreateRequest request = creates[creates.Count - 1];
            TestAssertions.Equal(ComplianceRequests.GenericRead, request.DesiredAccess, "The file system still sees the DesiredAccess as sent.");
            TestAssertions.Equal(0x00120089U, request.GrantedAccess, "[MS-SMB2] 3.3.5.9: the file system sees Open.GrantedAccess, GENERIC_READ mapped.");

            IReadOnlyList<OpenCifsServerCallerContext> contexts = recording.Contexts;
            TestAssertions.True(contexts.Count > before, "The guest's requests reached the file system.");

            for (int index = before; index < contexts.Count; index++)
            {
                OpenCifsServerCallerContext context = contexts[index];
                TestAssertions.True(context.IsGuest, "The caller context carries the guest identity, so the file system can apply its own per-file rules.");
                TestAssertions.Equal(ShareAccessWire.ReadOnlyAccess, context.ShareMaximalAccess!.Value, "The caller context carries the tree connect's MaximalAccess.");
            }
        }
    }
}
