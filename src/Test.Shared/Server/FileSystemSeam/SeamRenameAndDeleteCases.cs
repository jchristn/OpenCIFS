namespace OpenCIFS.Server.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Rename ([MS-SMB2] 3.3.5.21.1, [MS-FSA] 2.1.5.15.12) and delete semantics ([MS-FSA] 2.1.5.4, 2.1.5.15.3).
    /// </summary>
    internal static class SeamRenameAndDeleteCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "RenameKeepsFileIdAndHonorsReplaceIfExists",
                    displayName: "Rename keeps FileInternalInformation stable and honors ReplaceIfExists",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamRename_");
                        context.WriteFile("target.txt", "old");
                        context.CreateDirectory("sub");
                        Smb2CreateResponse open = context.Open("source.txt", Smb2CreateDisposition.Create);
                        context.Write(open, 0, new byte[] { 0x41 });
                        ulong idBefore = context.GetFileId(open);
                        TestAssertions.True(idBefore != 0UL, "FileInternalInformation is non-zero.");

                        TestAssertions.Equal(NtStatus.ObjectNameCollision, context.Rename(open, "target.txt"), "Rename onto an existing name without ReplaceIfExists is STATUS_OBJECT_NAME_COLLISION.");
                        TestAssertions.Equal(NtStatus.Success, context.Rename(open, "sub\\moved.txt"), "Rename into a subdirectory succeeds.");
                        TestAssertions.Equal(idBefore, context.GetFileId(open), "The file ID survives a rename.");
                        TestAssertions.Equal(NtStatus.Success, context.Rename(open, "target.txt", replaceIfExists: true), "ReplaceIfExists replaces the target.");
                        TestAssertions.Equal(idBefore, context.GetFileId(open), "The file ID survives a replacing rename.");
                        context.Close(open);

                        TestAssertions.Equal("A", context.ReadFile("target.txt"), "The replaced target has the renamed file's content.");
                        TestAssertions.False(context.Exists("source.txt") || context.Exists("sub\\moved.txt"), "The old names are gone.");

                        Smb2CreateResponse reopened = context.Open("target.txt", Smb2CreateDisposition.Open, SeamTestContext.ReadAttributes);
                        TestAssertions.Equal(idBefore, context.GetFileId(reopened), "A new open of the renamed file reports the same file ID.");
                        context.Close(reopened);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "RenameRejectsRootDirectoryStreamsAndShortBuffers",
                    displayName: "Rename rejects a non-zero RootDirectory, stream names and short buffers with the [MS-SMB2] 3.3.5.21.1 statuses",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamRenameInvalid_");
                        Smb2CreateResponse open = context.Open("file.txt", Smb2CreateDisposition.Create);
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Rename(open, "other.txt", rootDirectory: 1UL), "A non-zero RootDirectory is STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.21.1).");
                        TestAssertions.Equal(NtStatus.NotSupported, context.Rename(open, ":stream"), "A stream rename on a file system without named streams is STATUS_NOT_SUPPORTED.");
                        TestAssertions.Equal(NtStatus.InfoLengthMismatch, context.SetFile(open, FileInformationClass.RenameInformation, new byte[8]), "A buffer shorter than FILE_RENAME_INFORMATION is STATUS_INFO_LENGTH_MISMATCH.");
                        TestAssertions.Equal(NtStatus.ObjectPathNotFound, context.Rename(open, "nodir\\other.txt"), "A missing target parent is STATUS_OBJECT_PATH_NOT_FOUND.");
                        context.Close(open);
                        TestAssertions.True(context.Exists("file.txt"), "Rejected renames leave the file in place.");
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "RenameOfDirectoryWithOpenChildrenIsAccessDenied",
                    displayName: "Renaming a directory with open files beneath it is STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.15.12)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamRenameDirectory_");
                        context.CreateDirectory("dir");
                        Smb2CreateResponse child = context.Open("dir\\child.txt", Smb2CreateDisposition.Create);
                        Smb2CreateResponse directory = context.OpenDirectory("dir", Smb2CreateDisposition.Open, 0x80010080U);
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Rename(directory, "renamed"), "A directory with an open child cannot be renamed.");
                        context.Close(child);
                        TestAssertions.Equal(NtStatus.Success, context.Rename(directory, "renamed"), "Once the child is closed the rename succeeds.");
                        context.Close(directory);
                        TestAssertions.True(context.Exists("renamed\\child.txt"), "The child moved with its directory.");
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "DeleteOnCloseAndDispositionDeleteOnLastClose",
                    displayName: "FILE_DELETE_ON_CLOSE and FileDispositionInformation delete on the last close; pending deletes refuse new opens",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamDelete_");
                        context.WriteFile("doc.txt", "x");
                        Smb2CreateResponse first = context.Open("doc.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead | SeamTestContext.Delete, Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose);
                        Smb2CreateResponse second = context.Open("doc.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead);
                        context.Close(first);
                        TestAssertions.Equal(NtStatus.DeletePending, context.Create("doc.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead).Status, "A new open of a delete-pending file is STATUS_DELETE_PENDING ([MS-FSA] 2.1.5.1.2).");
                        TestAssertions.True(context.GetStandard(second).DeletePending, "FileStandardInformation reports DeletePending.");
                        context.Close(second);
                        TestAssertions.False(context.Exists("doc.txt"), "The file is gone after the last close.");

                        context.WriteFile("disp.txt", "y");
                        Smb2CreateResponse disposition = context.Open("disp.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead | SeamTestContext.Delete);
                        TestAssertions.Equal(NtStatus.Success, context.SetDeletePending(disposition, true), "Setting DeletePending succeeds.");
                        TestAssertions.Equal(NtStatus.Success, context.SetDeletePending(disposition, false), "Clearing DeletePending succeeds.");
                        context.Close(disposition);
                        TestAssertions.True(context.Exists("disp.txt"), "A cleared delete leaves the file.");

                        Smb2CreateResponse noDelete = context.Open("disp.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead);
                        TestAssertions.Equal(NtStatus.AccessDenied, context.SetDeletePending(noDelete, true), "FileDispositionInformation without DELETE access is STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.21.1).");
                        context.Close(noDelete);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "DeleteOfNonEmptyDirectoryIsDirectoryNotEmpty",
                    displayName: "Delete of a non-empty directory is STATUS_DIRECTORY_NOT_EMPTY ([MS-FSA] 2.1.5.15.3)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamDeleteDirectory_");
                        context.CreateDirectory("full");
                        context.WriteFile("full\\child.txt", "z");
                        Smb2CreateResponse directory = context.OpenDirectory("full", Smb2CreateDisposition.Open, 0x80010080U);
                        TestAssertions.Equal(NtStatus.DirectoryNotEmpty, context.SetDeletePending(directory, true), "Delete-pending on a non-empty directory is STATUS_DIRECTORY_NOT_EMPTY.");
                        context.Close(directory);

                        OpenCifsServerOperationResult<Smb2CreateResponse> deleteOnClose = context.Create("full", Smb2CreateDisposition.Open, 0x80010080U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile | Smb2CreateOptions.DeleteOnClose);
                        TestAssertions.Equal(NtStatus.DirectoryNotEmpty, deleteOnClose.Status, "FILE_DELETE_ON_CLOSE on a non-empty directory is STATUS_DIRECTORY_NOT_EMPTY ([MS-FSA] 2.1.5.1.2).");

                        context.CreateDirectory("empty");
                        Smb2CreateResponse empty = context.Open("empty", Smb2CreateDisposition.Open, 0x80010080U, Smb2CreateOptions.DirectoryFile | Smb2CreateOptions.DeleteOnClose);
                        context.Close(empty);
                        TestAssertions.False(context.Exists("empty"), "An empty directory opened with FILE_DELETE_ON_CLOSE is removed on close.");
                        TestAssertions.True(context.Exists("full\\child.txt"), "The non-empty directory keeps its content.");
                        return Task.CompletedTask;
                    })
            };
        }
    }
}
