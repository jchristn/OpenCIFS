namespace OpenCIFS.Server.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// CREATE semantics the server enforces over any file system: [MS-SMB2] 3.3.5.9 and [MS-FSA] 2.1.5.1.
    /// </summary>
    internal static class SeamCreateCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateDispositionsReportCreateActionsAndFailures",
                    displayName: "CREATE dispositions report the create action and fail with the [MS-FSA] 2.1.5.1 status codes",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamCreate_");
                        TestAssertions.Equal(NtStatus.ObjectNameNotFound, context.Create("missing.txt", Smb2CreateDisposition.Open).Status, "FILE_OPEN of a missing file fails with STATUS_OBJECT_NAME_NOT_FOUND.");
                        TestAssertions.Equal(NtStatus.ObjectNameNotFound, context.Create("missing.txt", Smb2CreateDisposition.Overwrite).Status, "FILE_OVERWRITE of a missing file fails with STATUS_OBJECT_NAME_NOT_FOUND.");
                        TestAssertions.Equal(NtStatus.ObjectPathNotFound, context.Create("nodir\\child.txt", Smb2CreateDisposition.Create).Status, "A missing parent fails with STATUS_OBJECT_PATH_NOT_FOUND.");

                        Smb2CreateResponse created = context.Open("file.txt", Smb2CreateDisposition.Create);
                        TestAssertions.Equal(Smb2CreateAction.Created, created.CreateAction, "FILE_CREATE reports FILE_CREATED.");
                        TestAssertions.Equal(NtStatus.Success, context.Write(created, 0, new byte[] { 1, 2, 3, 4 }), "Expected the write to succeed.");
                        context.Close(created);

                        TestAssertions.Equal(NtStatus.ObjectNameCollision, context.Create("file.txt", Smb2CreateDisposition.Create).Status, "FILE_CREATE of an existing file fails with STATUS_OBJECT_NAME_COLLISION.");

                        Smb2CreateResponse opened = context.Open("file.txt", Smb2CreateDisposition.OpenIf);
                        TestAssertions.Equal(Smb2CreateAction.Opened, opened.CreateAction, "FILE_OPEN_IF of an existing file reports FILE_OPENED.");
                        TestAssertions.Equal(4UL, opened.EndOfFile, "FILE_OPEN_IF keeps the content.");
                        context.Close(opened);

                        Smb2CreateResponse overwritten = context.Open("file.txt", Smb2CreateDisposition.OverwriteIf);
                        TestAssertions.Equal(Smb2CreateAction.Overwritten, overwritten.CreateAction, "FILE_OVERWRITE_IF of an existing file reports FILE_OVERWRITTEN.");
                        TestAssertions.Equal(0UL, context.GetStandard(overwritten).EndOfFile, "FILE_OVERWRITE_IF truncates the file.");
                        context.Write(overwritten, 0, new byte[] { 9 });
                        context.Close(overwritten);

                        Smb2CreateResponse superseded = context.Open("file.txt", Smb2CreateDisposition.Supersede);
                        TestAssertions.Equal(Smb2CreateAction.Superseded, superseded.CreateAction, "FILE_SUPERSEDE of an existing file reports FILE_SUPERSEDED.");
                        TestAssertions.Equal(0UL, context.GetStandard(superseded).EndOfFile, "FILE_SUPERSEDE replaces the content.");
                        context.Close(superseded);

                        Smb2CreateResponse supersedeCreated = context.Open("other.txt", Smb2CreateDisposition.Supersede);
                        TestAssertions.Equal(Smb2CreateAction.Created, supersedeCreated.CreateAction, "FILE_SUPERSEDE of a missing file reports FILE_CREATED.");
                        context.Close(supersedeCreated);

                        Smb2CreateResponse openIfCreated = context.Open("third.txt", Smb2CreateDisposition.OpenIf);
                        TestAssertions.Equal(Smb2CreateAction.Created, openIfCreated.CreateAction, "FILE_OPEN_IF of a missing file reports FILE_CREATED.");
                        context.Close(openIfCreated);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateEnforcesDirectoryAndFileTypeRules",
                    displayName: "CREATE enforces FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE and the directory disposition rules",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamCreateType_");
                        context.WriteFile("file.txt", "data");
                        context.CreateDirectory("folder");

                        TestAssertions.Equal(NtStatus.NotADirectory, context.Create("file.txt", Smb2CreateDisposition.Open, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile).Status, "FILE_DIRECTORY_FILE on a data file fails with STATUS_NOT_A_DIRECTORY.");
                        TestAssertions.Equal(NtStatus.FileIsADirectory, context.Create("folder", Smb2CreateDisposition.Open, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile).Status, "FILE_NON_DIRECTORY_FILE on a directory fails with STATUS_FILE_IS_A_DIRECTORY.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("folder", Smb2CreateDisposition.OverwriteIf, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile).Status, "FILE_DIRECTORY_FILE with an overwrite disposition is STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.1).");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("both", Smb2CreateDisposition.OpenIf, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile | Smb2CreateOptions.NonDirectoryFile).Status, "FILE_DIRECTORY_FILE with FILE_NON_DIRECTORY_FILE is STATUS_INVALID_PARAMETER ([MS-FSA] 2.1.5.1).");
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create(string.Empty, Smb2CreateDisposition.Create, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile).Status, "FILE_CREATE of the share root is STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.1.2).");
                        TestAssertions.Equal(NtStatus.ObjectNameCollision, context.Create("folder", Smb2CreateDisposition.Supersede, 0x80010000U, SeamTestContext.ShareAll, Smb2CreateOptions.None).Status, "An existing directory cannot be superseded ([MS-FSA] 2.1.5.1.2).");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("newdir", Smb2CreateDisposition.OverwriteIf, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile).Status, "A new directory cannot be created with an overwrite disposition ([MS-FSA] 2.1.5.1.1).");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("tempdir", Smb2CreateDisposition.Create, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.DirectoryFile, ProtocolFileAttributes.Temporary).Status, "A directory cannot be created with FILE_ATTRIBUTE_TEMPORARY ([MS-FSA] 2.1.5.1.1).");
                        TestAssertions.Equal(NtStatus.ObjectNameInvalid, context.Create("file.txt\\", Smb2CreateDisposition.Open).Status, "A trailing separator on a data file is STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.1).");
                        TestAssertions.False(context.Exists("newdir") || context.Exists("tempdir"), "Rejected directory creates leave nothing behind.");

                        Smb2CreateResponse folder = context.OpenDirectory("folder", Smb2CreateDisposition.OpenIf);
                        TestAssertions.Equal(Smb2CreateAction.Opened, folder.CreateAction, "FILE_OPEN_IF of an existing directory reports FILE_OPENED.");
                        TestAssertions.True((folder.FileAttributes & ProtocolFileAttributes.Directory) != 0, "A directory open reports FILE_ATTRIBUTE_DIRECTORY.");
                        context.Close(folder);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateValidatesDesiredAccessAndDeleteOnClose",
                    displayName: "CREATE rejects empty or reserved desired access and FILE_DELETE_ON_CLOSE without DELETE ([MS-FSA] 2.1.5.1)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamCreateAccess_");
                        context.WriteFile("file.txt", "data");
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("file.txt", Smb2CreateDisposition.Open, 0U).Status, "DesiredAccess of zero is STATUS_ACCESS_DENIED.");
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("file.txt", Smb2CreateDisposition.Open, 0x00000200U).Status, "A reserved access bit is STATUS_ACCESS_DENIED.");
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.Create("file.txt", Smb2CreateDisposition.Open, 0x80000000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose).Status, "FILE_DELETE_ON_CLOSE without DELETE access is STATUS_INVALID_PARAMETER.");
                        TestAssertions.True(context.Exists("file.txt"), "The rejected delete-on-close open leaves the file in place.");
                        TestAssertions.Equal(NtStatus.BadImpersonationLevel, context.Host.HandleCreate(context.SessionId, context.TreeId, new Smb2CreateRequest
                        {
                            ImpersonationLevel = (Smb2ImpersonationLevel)9,
                            DesiredAccess = SeamTestContext.GenericRead,
                            ShareAccess = SeamTestContext.ShareAll,
                            CreateDisposition = Smb2CreateDisposition.Open,
                            Name = "file.txt",
                            CreateContexts = System.Array.Empty<byte>()
                        }).Status, "An undefined impersonation level is STATUS_BAD_IMPERSONATION_LEVEL ([MS-SMB2] 3.3.5.9).");

                        Smb2CreateResponse superseded = context.Open("file.txt", Smb2CreateDisposition.Supersede, SeamTestContext.GenericRead | SeamTestContext.GenericWrite);
                        TestAssertions.Equal(Smb2CreateAction.Superseded, superseded.CreateAction, "FILE_SUPERSEDE does not need DELETE in the desired access ([MS-FSA] 2.1.5.1.2.1).");
                        context.Close(superseded);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateHonorsReadOnlyAndHiddenAttributeRules",
                    displayName: "CREATE refuses writes to read-only files and overwrites that drop HIDDEN or SYSTEM, independent of the caller's operating-system rights",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamCreateAttributes_");
                        Smb2CreateResponse readOnly = context.Open("readonly.txt", Smb2CreateDisposition.Create);
                        context.Write(readOnly, 0, new byte[] { 1 });
                        TestAssertions.Equal(NtStatus.Success, context.SetFile(readOnly, FileInformationClass.BasicInformation, new FileBasicInformation { FileAttributes = ProtocolFileAttributes.ReadOnly }.ToByteArray()), "Expected FILE_ATTRIBUTE_READONLY to be set.");
                        context.Close(readOnly);

                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("readonly.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericWrite).Status, "Write access to a read-only file is STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.1.2.1).");
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("readonly.txt", Smb2CreateDisposition.OverwriteIf, SeamTestContext.GenericRead | SeamTestContext.GenericWrite).Status, "Overwriting a read-only file is STATUS_ACCESS_DENIED.");
                        TestAssertions.Equal(NtStatus.CannotDelete, context.Create("readonly.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead | SeamTestContext.Delete, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile | Smb2CreateOptions.DeleteOnClose).Status, "Delete-on-close of a read-only file is STATUS_CANNOT_DELETE.");
                        Smb2CreateResponse reader = context.Open("readonly.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead);
                        TestAssertions.SequenceEqual(new byte[] { 1 }, context.Read(reader, 0, 16), "A read-only file stays readable.");
                        context.Close(reader);

                        Smb2CreateResponse hidden = context.Open("hidden.txt", Smb2CreateDisposition.Create, 0xC0010000U, Smb2CreateOptions.NonDirectoryFile);
                        context.Close(hidden);
                        OpenCifsServerOperationResult<Smb2CreateResponse> hiddenCreate = context.Create("flagged.txt", Smb2CreateDisposition.Create, 0xC0010000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, ProtocolFileAttributes.Hidden | ProtocolFileAttributes.System);
                        TestAssertions.Equal(NtStatus.Success, hiddenCreate.Status, "Expected the hidden and system create to succeed.");
                        TestAssertions.True((hiddenCreate.Response.FileAttributes & (ProtocolFileAttributes.Hidden | ProtocolFileAttributes.System)) == (ProtocolFileAttributes.Hidden | ProtocolFileAttributes.System), "The create response reports the requested attributes.");
                        TestAssertions.True((hiddenCreate.Response.FileAttributes & ProtocolFileAttributes.Archive) != 0, "New data files are archived ([MS-FSA] 2.1.5.1.1).");
                        context.Close(hiddenCreate.Response);
                        TestAssertions.Equal(NtStatus.AccessDenied, context.Create("flagged.txt", Smb2CreateDisposition.OverwriteIf, 0xC0010000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, ProtocolFileAttributes.Normal).Status, "Overwriting a hidden or system file without restating the attributes is STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.1.2).");
                        OpenCifsServerOperationResult<Smb2CreateResponse> restated = context.Create("flagged.txt", Smb2CreateDisposition.OverwriteIf, 0xC0010000U, SeamTestContext.ShareAll, Smb2CreateOptions.NonDirectoryFile, ProtocolFileAttributes.Hidden | ProtocolFileAttributes.System);
                        TestAssertions.Equal(NtStatus.Success, restated.Status, "Restating HIDDEN and SYSTEM allows the overwrite.");
                        context.Close(restated.Response);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "CreateGrantsGenericAllAndMaximumAllowed",
                    displayName: "GENERIC_ALL and MAXIMUM_ALLOWED grant read and write access to the open",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamGenericAll_");
                        Smb2CreateResponse all = context.Open("all.txt", Smb2CreateDisposition.Create, SeamTestContext.GenericAll);
                        TestAssertions.Equal(NtStatus.Success, context.Write(all, 0, new byte[] { 5, 6 }), "GENERIC_ALL grants write access.");
                        TestAssertions.SequenceEqual(new byte[] { 5, 6 }, context.Read(all, 0, 2), "GENERIC_ALL grants read access.");
                        context.Close(all);

                        Smb2CreateResponse maximum = context.Open("all.txt", Smb2CreateDisposition.Open, SeamTestContext.MaximumAllowed);
                        TestAssertions.Equal(NtStatus.Success, context.Write(maximum, 2, new byte[] { 7 }), "MAXIMUM_ALLOWED grants write access.");
                        TestAssertions.SequenceEqual(new byte[] { 5, 6, 7 }, context.Read(maximum, 0, 3), "MAXIMUM_ALLOWED grants read access.");
                        context.Close(maximum);
                        return Task.CompletedTask;
                    })
            };
        }
    }
}
