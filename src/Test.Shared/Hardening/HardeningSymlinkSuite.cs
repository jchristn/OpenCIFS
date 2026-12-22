namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Symbolic links inside a local share. A link whose target resolves inside the share is followed like the entry it
    /// names; one that resolves outside it (directly, through a chain, through a directory link in the middle of a
    /// path, or dangling) is never followed: opens through it fail with STATUS_ACCESS_DENIED, nothing is created,
    /// renamed, linked or deleted beyond the root, and enumeration does not list it. See docs/security.md.
    /// </summary>
    internal static class HardeningSymlinkSuite
    {
        internal const string SuiteId = "Hardening-Symlinks";

        private const string InsideContent = "inside the share";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Symbolic links in a local share never reach host paths outside it",
                cases: new List<TestCaseDescriptor>
                {
                    Case("Open.ThroughDirectoryLinkOutside", "CREATE of a file below a directory link that leaves the share (relative, absolute, to the host root, in the middle of the path, or through '..' after a link) fails with STATUS_ACCESS_DENIED", OpenThroughDirectoryLinkAsync),
                    Case("Open.FileLinkOutside", "CREATE of a file link whose target is outside the share fails with STATUS_ACCESS_DENIED and returns no data", OpenFileLinkAsync),
                    Case("Open.DirectoryLinkOutsideAsDirectory", "CREATE of a directory link that leaves the share, as a directory, fails with STATUS_ACCESS_DENIED, so it cannot be enumerated", OpenDirectoryLinkAsync),
                    Case("Create.UnderLinkOutside", "OPEN_IF, CREATE, SUPERSEDE and OVERWRITE_IF through a link that leaves the share (including a dangling one) fail with STATUS_ACCESS_DENIED and create or truncate nothing outside", CreateUnderLinkAsync),
                    Case("Rename.TargetThroughLinkOutside", "SET_INFO FileRenameInformation to a name below or onto a link that leaves the share fails with STATUS_ACCESS_DENIED and moves nothing outside", RenameTargetAsync),
                    Case("Link.TargetThroughLinkOutside", "SET_INFO FileLinkInformation to a name below a link that leaves the share fails and creates nothing outside", HardLinkTargetAsync),
                    Case("Delete.ThroughLinkOutside", "Delete-on-close CREATE of a link that leaves the share, or of a file below one, fails with STATUS_ACCESS_DENIED and deletes nothing", DeleteThroughLinkAsync),
                    Case("Enumerate.HidesLinksOutside", "QUERY_DIRECTORY lists links that stay inside the share and omits every link that leaves it", EnumerateAsync),
                    Case("Inside.LinksFollowed", "Links whose targets stay inside the share are followed for open, read, query and create", InsideLinksAsync),
                    Case("CaseVariant.NoBypass", "A case variant of a link's name (case-insensitive hosts find the link) still cannot reach outside the share", CaseVariantAsync),
                    Case("Loop.Fails", "A link that loops fails the CREATE and leaves the connection usable", LoopAsync),
                    Case("Swap.AfterOpen", "A directory replaced by a link to outside the share after it was opened cannot be enumerated or queried through the old handle", SwapAfterOpenAsync),
                    Case("Root.IsSymlink", "A share root reached through a symbolic link (as macOS /var is) still follows inside links and refuses outside ones", RootIsSymlinkAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: run,
                tags: new[] { "hardening", "paths", "symlinks" },
                skipReason: HardeningLocalShare.SymlinkSkipReason);
        }

        /// <summary>
        /// The layout every case starts from: real entries, links that stay inside, and links that leave the share.
        /// </summary>
        private static HardeningLocalShare Layout()
        {
            HardeningLocalShare share = HardeningLocalShare.Create();

            try
            {
                Directory.CreateDirectory(share.ShareChild("dir"));
                File.WriteAllText(share.ShareChild("dir\\f.txt"), InsideContent, Encoding.ASCII);
                File.WriteAllText(share.ShareChild("file.txt"), InsideContent, Encoding.ASCII);
                string hostRoot = Path.GetPathRoot(share.SharePath)!;
                share.Link("rootlink", hostRoot, isDirectory: true);
                share.Link("uplink", Path.Combine("..", "outside"), isDirectory: true);
                share.Link("abslink", share.OutsidePath, isDirectory: true);
                share.Link("filelink", Path.Combine("..", "outside", "secret.txt"), isDirectory: false);
                share.Link("dir\\inner", Path.Combine("..", "..", "outside"), isDirectory: true);
                share.Link("dangling", Path.Combine("..", "outside", "new.txt"), isDirectory: false);
                // Lexically "dir/inner/../outside" is share/dir/outside; resolved, dir/inner is outside and ".." is
                // the temporary base, so the link names base/outside.
                share.Link("sneaky", Path.Combine("dir", "inner", "..", "outside"), isDirectory: true);
                share.Link("inlink", "dir", isDirectory: true);
                share.Link("infile", Path.Combine("dir", "f.txt"), isDirectory: false);
                share.Link("loop", "loop", isDirectory: false);
                return share;
            }
            catch
            {
                share.Dispose();
                throw;
            }
        }

        private static string RootLinkSecretName(HardeningLocalShare share)
        {
            string root = Path.GetPathRoot(share.SecretPath)!;
            return "rootlink\\" + share.SecretPath.Substring(root.Length).Replace(Path.DirectorySeparatorChar, '\\');
        }

        private static void SecretIntact(HardeningLocalShare share, string because)
        {
            TestAssertions.True(File.Exists(share.SecretPath), because + ": outside/secret.txt still exists.");
            TestAssertions.Equal(HardeningLocalShare.SecretContent, File.ReadAllText(share.SecretPath, Encoding.ASCII), because + ": outside/secret.txt is unchanged.");
        }

        private static async Task OpenThroughDirectoryLinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "uplink\\secret.txt", "abslink\\secret.txt", "dir\\inner\\secret.txt", "sneaky\\secret.txt", "inlink\\inner\\secret.txt", RootLinkSecretName(share) };

            for (int index = 0; index < names.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync(names[index], token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, response, "CREATE '" + names[index] + "'");
            }

            SecretIntact(share, "After the opens");
        }

        private static async Task OpenFileLinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("filelink", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), "CREATE 'filelink'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("filelink", token, ComplianceRequests.FileReadAttributes, disposition: ComplianceRequests.DispositionOpen, options: 0).ConfigureAwait(false), "CREATE 'filelink' for attributes only");
            SecretIntact(share, "After the opens");
        }

        private static async Task OpenDirectoryLinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "uplink", "abslink", "rootlink", "dir\\inner", "sneaky" };

            for (int index = 0; index < names.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync(names[index], token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, response, "CREATE directory '" + names[index] + "'");
            }
        }

        private static async Task CreateUnderLinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string before = share.OutsideListing();

            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("uplink\\new.txt", token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), "OPEN_IF 'uplink\\new.txt'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("abslink\\new.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false), "CREATE 'abslink\\new.txt'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("dir\\inner\\newdir", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionCreate, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), "CREATE directory 'dir\\inner\\newdir'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("uplink\\secret.txt", token, disposition: ComplianceRequests.DispositionSupersede).ConfigureAwait(false), "SUPERSEDE 'uplink\\secret.txt'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("filelink", token, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false), "OVERWRITE_IF 'filelink'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("dangling", token, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false), "OVERWRITE_IF 'dangling'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("dangling", token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), "OPEN_IF 'dangling'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("sneaky\\new.txt", token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), "OPEN_IF 'sneaky\\new.txt'");

            TestAssertions.Equal(before, share.OutsideListing(), "Nothing was created outside the share.");
            SecretIntact(share, "After the creates");
        }

        private static async Task RenameTargetAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string before = share.OutsideListing();
            ComplianceCreateResponse open = await tree.OpenAsync("file.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            string[] targets = new string[] { "uplink\\moved.txt", "abslink\\moved.txt", "dir\\inner\\moved.txt", "sneaky\\moved.txt", "filelink", "dangling" };

            for (int index = 0; index < targets.Length; index++)
            {
                ComplianceMessage response = await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileRenameInformationClass, HardeningPathSupport.RenameBuffer(targets[index], replaceIfExists: true), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.AccessDenied, response, "Rename to '" + targets[index] + "'");
            }

            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            TestAssertions.True(File.Exists(share.ShareChild("file.txt")), "file.txt is still in the share.");
            TestAssertions.Equal(before, share.OutsideListing(), "Nothing was moved outside the share.");
            SecretIntact(share, "After the renames");
        }

        private static async Task HardLinkTargetAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string before = share.OutsideListing();
            ComplianceCreateResponse open = await tree.OpenAsync("file.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceMessage response = await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileLinkInformationClass, HardeningPathSupport.RenameBuffer("uplink\\hard.txt", replaceIfExists: true), token).ConfigureAwait(false);
            HardeningPathSupport.NotSuccess(response, "FileLinkInformation to 'uplink\\hard.txt' fails");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            TestAssertions.Equal(before, share.OutsideListing(), "No link was created outside the share.");
        }

        private static async Task DeleteThroughLinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            uint access = ComplianceRequests.GenericRead | ComplianceRequests.Delete;
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("filelink", token, access, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false), "Delete-on-close CREATE 'filelink'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("uplink\\secret.txt", token, access, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false), "Delete-on-close CREATE 'uplink\\secret.txt'");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("uplink", token, access, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false), "Delete-on-close CREATE directory 'uplink'");
            SecretIntact(share, "After the deletes");
            TestAssertions.True(Directory.Exists(share.OutsidePath), "outside still exists.");
        }

        private static async Task EnumerateAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceCreateResponse root = await tree.OpenAsync(string.Empty, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen, 0).ConfigureAwait(false);
            List<string> names = await HardeningPathSupport.ListAsync(tree, root, token).ConfigureAwait(false);
            names.Sort(StringComparer.Ordinal);
            TestAssertions.Equal("dir,file.txt,infile,inlink", string.Join(",", names), "The root lists the real entries and the inside links only.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(root, token).ConfigureAwait(false), "CLOSE root");

            ComplianceCreateResponse dir = await tree.OpenDirectoryAsync("dir", token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            List<string> dirNames = await HardeningPathSupport.ListAsync(tree, dir, token).ConfigureAwait(false);
            TestAssertions.Equal("f.txt", string.Join(",", dirNames), "dir lists f.txt and not the link that leaves the share.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(dir, token).ConfigureAwait(false), "CLOSE dir");

            ComplianceCreateResponse viaLink = await tree.OpenDirectoryAsync("inlink", token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            List<string> linkNames = await HardeningPathSupport.ListAsync(tree, viaLink, token).ConfigureAwait(false);
            TestAssertions.Equal("f.txt", string.Join(",", linkNames), "inlink (to dir) lists f.txt and not the link that leaves the share.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(viaLink, token).ConfigureAwait(false), "CLOSE inlink");
        }

        private static async Task InsideLinksAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "inlink\\f.txt", "infile" };

            for (int index = 0; index < names.Length; index++)
            {
                ComplianceCreateResponse open = await tree.OpenAsync(names[index], token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                byte[] data = await HardeningPathSupport.ReadAsync(tree, open, 4096, token).ConfigureAwait(false);
                TestAssertions.Equal(InsideContent, Encoding.ASCII.GetString(data), "READ of '" + names[index] + "' returns dir/f.txt.");
                ComplianceMessage query = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(HardeningPathSupport.InfoTypeFile, HardeningPathSupport.FileStandardInformationClass, open.PersistentFileId, open.VolatileFileId, 1024), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, query, "QUERY_INFO FileStandardInformation of '" + names[index] + "'");
                ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            }

            ComplianceCreateResponse created = await tree.OpenAsync("inlink\\new.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(created, token).ConfigureAwait(false), "CLOSE");
            TestAssertions.True(File.Exists(share.ShareChild("dir\\new.txt")), "A file created through inlink is dir/new.txt.");
        }

        private static async Task CaseVariantAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string before = share.OutsideListing();
            string[] names = new string[] { "UPLINK\\secret.txt", "Dir\\INNER\\secret.txt", "FileLink", "Sneaky\\secret.txt" };

            for (int index = 0; index < names.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync(names[index], token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                HardeningPathSupport.NotSuccess(response, "CREATE '" + names[index] + "' fails");
                ComplianceMessage create = await tree.CreateAsync(names[index] + ".new", token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);

                if (create.Status == NtStatus.Success)
                {
                    // A case-sensitive host has no such directory, so only a file in the share itself could be made.
                    ComplianceCreateResponse open = ComplianceCreateResponse.Parse(create.Body);
                    await tree.CloseAsync(open, token).ConfigureAwait(false);
                }
            }

            TestAssertions.Equal(before, share.OutsideListing(), "Nothing was created outside the share.");
            SecretIntact(share, "After the case variants");
        }

        private static async Task LoopAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            HardeningPathSupport.NotSuccess(await tree.CreateAsync("loop", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), "CREATE 'loop' fails");
            HardeningPathSupport.NotSuccess(await tree.CreateAsync("loop", token, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false), "OVERWRITE_IF 'loop' fails");
            HardeningPathSupport.NotSuccess(await tree.CreateAsync("loop\\x", token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), "OPEN_IF 'loop\\x' fails");
            ComplianceCreateResponse open = await tree.OpenAsync("file.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "The connection still works");
        }

        private static async Task SwapAfterOpenAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            Directory.CreateDirectory(share.ShareChild("swap"));
            File.WriteAllText(share.ShareChild("swap\\a.txt"), InsideContent, Encoding.ASCII);
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await tree.OpenDirectoryAsync("swap", token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);

            Directory.Move(share.ShareChild("swap"), share.ShareChild("swap-old"));
            share.Link("swap", Path.Combine("..", "outside"), isDirectory: true);

            ComplianceMessage list = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directory.PersistentFileId, directory.VolatileFileId, HardeningPathSupport.FileNamesInformationClass, HardeningPathSupport.QueryDirectoryRestartScans, "*", 65536), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, list, "QUERY_DIRECTORY on the swapped directory");
            ComplianceMessage query = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(HardeningPathSupport.InfoTypeFile, HardeningPathSupport.FileStandardInformationClass, directory.PersistentFileId, directory.VolatileFileId, 1024), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.AccessDenied, query, "QUERY_INFO on the swapped directory");
            await tree.CloseAsync(directory, token).ConfigureAwait(false);
            SecretIntact(share, "After the swap");
        }

        private static async Task RootIsSymlinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = Layout();
            string alias = Path.Combine(share.BasePath, "alias");
            Directory.CreateSymbolicLink(alias, "share");
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(alias, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("inlink\\f.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            TestAssertions.Equal(InsideContent, Encoding.ASCII.GetString(await HardeningPathSupport.ReadAsync(tree, open, 4096, token).ConfigureAwait(false)), "READ through an inside link under an aliased root.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("uplink\\secret.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), "CREATE 'uplink\\secret.txt' under an aliased root");
            ComplianceAssert.Status(NtStatus.AccessDenied, await tree.CreateAsync("abslink\\secret.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), "CREATE 'abslink\\secret.txt' under an aliased root");
        }
    }
}
