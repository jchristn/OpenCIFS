namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Share-access checks ([MS-FSA] 2.1.5.1.2.1, 2.1.5.1.2.2) and the destination-directory open of a rename
    /// ([MS-FSA] 2.1.5.15.12).
    /// </summary>
    internal static class SeamSharingCases
    {
        private const uint ReadAttributesAndSynchronize = 0x00100080U;
        private const uint DirectoryDataAndDelete = 0x00130087U;
        private const uint DirectoryData = 0x00120087U;
        private const uint FileDataAndDelete = 0x0017019FU;

        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "SharingChecksIgnoreAttributeOnlyOpens",
                    displayName: "Only data and DELETE access take part in sharing checks ([MS-FSA] 2.1.5.1.2.2)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamSharing_");
                        context.WriteFile("a.txt", "x");
                        OpenCifsServerOperationResult<Smb2CreateResponse> exclusive = context.Create("a.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead, 0);
                        TestAssertions.Equal(NtStatus.Success, exclusive.Status, "The first open succeeds.");
                        OpenCifsServerOperationResult<Smb2CreateResponse> attributes = context.Create("a.txt", Smb2CreateDisposition.Open, ReadAttributesAndSynchronize, 0);
                        TestAssertions.Equal(NtStatus.Success, attributes.Status, "An attribute-only open never conflicts, even with no sharing on either side.");
                        TestAssertions.Equal(NtStatus.SharingViolation, context.Create("a.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead, SeamTestContext.ShareAll).Status, "A second data open conflicts with the unshared first open.");
                        TestAssertions.Equal(NtStatus.SharingViolation, context.Create("a.txt", Smb2CreateDisposition.Open, 0x00000020U, SeamTestContext.ShareAll).Status, "FILE_EXECUTE takes part like FILE_READ_DATA.");
                        context.Close(attributes.Response);
                        context.Close(exclusive.Response);

                        OpenCifsServerOperationResult<Smb2CreateResponse> attributesWrite = context.Create("a.txt", Smb2CreateDisposition.Open, 0x00000100U, SeamTestContext.ShareAll);
                        OpenCifsServerOperationResult<Smb2CreateResponse> unsharedWrite = context.Create("a.txt", Smb2CreateDisposition.Open, 0x00000002U, 0);
                        TestAssertions.Equal(NtStatus.Success, unsharedWrite.Status, "FILE_WRITE_ATTRIBUTES on an existing open is not write access for sharing.");
                        context.Close(unsharedWrite.Response);
                        context.Close(attributesWrite.Response);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "RenameOpensTheDestinationDirectoryLikeWindows",
                    displayName: "Rename fails with STATUS_SHARING_VIOLATION when the destination directory is open with DELETE or without write sharing ([MS-FSA] 2.1.5.15.12)",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamRenameSharing_");
                        context.CreateDirectory("dir");
                        context.WriteFile("dir/file.txt", "x");

                        TestAssertions.Equal(NtStatus.SharingViolation, RenameWithParentOpen(context, DirectoryDataAndDelete, SeamTestContext.ShareAll), "A parent open holding DELETE conflicts with the read/write-shared destination open (<185>).");
                        TestAssertions.Equal(NtStatus.SharingViolation, RenameWithParentOpen(context, DirectoryDataAndDelete, 0), "A parent open holding DELETE without sharing conflicts.");
                        TestAssertions.Equal(NtStatus.SharingViolation, RenameWithParentOpen(context, DirectoryData, 0), "A parent open with data access that shares nothing conflicts with FILE_ADD_FILE.");
                        TestAssertions.Equal(NtStatus.Success, RenameWithParentOpen(context, ReadAttributesAndSynchronize, 0), "A parent open holding only FILE_READ_ATTRIBUTES does not conflict (smbtorture smb2.rename.msword).");
                        TestAssertions.True(context.Exists("dir/new.txt"), "The successful rename moved the file.");
                        return Task.CompletedTask;
                    })
            };
        }

        private static NtStatus RenameWithParentOpen(SeamTestContext context, uint parentAccess, uint parentShare)
        {
            string source = context.Exists("dir/file.txt") ? "dir/file.txt" : "dir/new.txt";
            OpenCifsServerOperationResult<Smb2CreateResponse> file = context.Create(source.Replace('/', '\\'), Smb2CreateDisposition.Open, FileDataAndDelete, 0);
            TestAssertions.Equal(NtStatus.Success, file.Status, "The file opens.");
            OpenCifsServerOperationResult<Smb2CreateResponse> parent = context.Create("dir", Smb2CreateDisposition.Open, parentAccess, parentShare, Smb2CreateOptions.DirectoryFile);
            TestAssertions.Equal(NtStatus.Success, parent.Status, "The parent directory opens.");

            try
            {
                return context.Rename(file.Response, "dir\\new.txt");
            }
            finally
            {
                context.Close(parent.Response);
                context.Close(file.Response);
            }
        }
    }
}
