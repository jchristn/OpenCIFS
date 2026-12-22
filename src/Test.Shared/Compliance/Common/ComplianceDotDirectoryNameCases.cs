namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Dot directory names in a CREATE path ([MS-FSCC] 2.1.5.1): "." is the current directory, ".." its parent, and
    /// ".." at the root of the share is equivalent to ".". The server resolves them rather than failing the name
    /// (smb2.notify.tree opens "dir\sub\..").
    /// </summary>
    internal static class ComplianceDotDirectoryNameCases
    {
        private const uint FileOpened = 1;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Create.DotDirectoryNamesResolved", "CREATE resolves \".\" and \"..\" path components: \"dir\\sub\\..\" opens dir, \"dir\\.\\sub\\..\\file\" opens dir\\file, and \"..\" at the share root is the root ([MS-FSCC] 2.1.5.1; [MS-SMB2] 3.3.5.9)",
                    ComplianceCase.Ids("CMD.CREATE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse directory = await tree.OpenDirectoryAsync("dotnames", token).ConfigureAwait(false);
                        ComplianceCreateResponse sub = await tree.OpenDirectoryAsync("dotnames\\sub", token).ConfigureAwait(false);
                        await tree.SeedFileAsync("dotnames\\file.txt", new byte[] { 1, 2, 3 }, token).ConfigureAwait(false);

                        ComplianceCreateResponse parent = await tree.OpenAsync("dotnames\\sub\\..", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                        TestAssertions.Equal(FileOpened, parent.CreateAction, "\"dotnames\\sub\\..\" opens the existing directory.");
                        TestAssertions.True((parent.FileAttributes & ComplianceRequests.AttributeDirectory) != 0, "\"dotnames\\sub\\..\" is a directory.");
                        TestAssertions.Equal(directory.CreationTime, parent.CreationTime, "\"dotnames\\sub\\..\" is dotnames itself.");

                        ComplianceCreateResponse file = await tree.OpenAsync("dotnames\\.\\sub\\..\\file.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        TestAssertions.Equal(FileOpened, file.CreateAction, "\"dotnames\\.\\sub\\..\\file.txt\" opens dotnames\\file.txt.");
                        TestAssertions.Equal(3UL, file.EndOfFile, "The file opened is dotnames\\file.txt.");

                        ComplianceCreateResponse fromRoot = await tree.OpenAsync("..\\dotnames\\file.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        TestAssertions.Equal(3UL, fromRoot.EndOfFile, "\"..\" at the share root is the root.");

                        await tree.CloseAsync(fromRoot, token).ConfigureAwait(false);
                        await tree.CloseAsync(file, token).ConfigureAwait(false);
                        await tree.CloseAsync(parent, token).ConfigureAwait(false);
                        await tree.CloseAsync(sub, token).ConfigureAwait(false);
                        await tree.CloseAsync(directory, token).ConfigureAwait(false);
                    }),
            };

            return cases;
        }
    }
}
