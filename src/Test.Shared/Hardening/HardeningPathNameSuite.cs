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
    /// Client names against a local share: no CREATE, rename, link or QUERY_DIRECTORY name reaches a host path outside
    /// the share root, and each malformed name fails with the status [MS-SMB2] 3.3.5.9 and 3.3.5.21.1, [MS-FSA]
    /// 2.1.5.1 and [MS-FSCC] 2.1.5 give it. Each case also checks that nothing appeared beside the share.
    /// </summary>
    internal static class HardeningPathNameSuite
    {
        internal const string SuiteId = "Hardening-PathNames";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Client path names never reach host paths outside a local share",
                cases: new List<TestCaseDescriptor>
                {
                    Case("DotDot.StaysAtRoot", "'..' and '.' components, at the root and below it, resolve inside the share: '..' at the root is the root ([MS-FSCC] 2.1.5.1; [MS-SMB2] 3.3.5.9 <304>)", DotDotAsync),
                    Case("Slash.IsASeparator", "'/' inside a name is a separator before '.' and '..' are resolved, so it never forms a host path component", SlashAsync),
                    Case("Leading.Separator", "A name that begins with '\\' or '/' (including '\\\\host\\share\\x', '\\\\?\\' and '\\??\\') fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9)", LeadingSeparatorAsync),
                    Case("Absolute.DriveAndDevice", "Drive letters and device prefixes ('C:\\x', 'C:x', '?\\x') fail with STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.1, [MS-FSCC] 2.1.5.2)", DriveAndDeviceAsync),
                    Case("Streams.Rejected", "Named streams and stream types ('f:s', 'f:s:$DATA', 'd::$INDEX_ALLOCATION', 'f:') fail with STATUS_OBJECT_NAME_INVALID and leave no host file with a colon; 'f::$DATA' opens f", StreamsAsync),
                    Case("Characters.ControlAndWildcards", "NUL, 0x01-0x1F and the characters '\"*<>?|' in a component fail with STATUS_OBJECT_NAME_INVALID ([MS-FSCC] 2.1.5.2)", CharactersAsync),
                    Case("Trailing.DotsAndSpaces", "Components that end in dots or spaces ('.. ', '...', 'x.', 'x ') are names, never parent references, and stay inside the share", TrailingAsync),
                    Case("Length.Component", "A 256-character component fails with STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.1); 255 characters succeed", ComponentLengthAsync),
                    Case("Length.HostPathLimit", "A path longer than the host allows fails without ending the connection", HostPathLimitAsync),
                    Case("Rename.TargetNames", "FileRenameInformation targets: '..' stays inside, a leading separator is trimmed, invalid characters are STATUS_OBJECT_NAME_INVALID, a stream is STATUS_NOT_SUPPORTED and a non-zero RootDirectory is STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.21.1)", RenameTargetsAsync),
                    Case("Link.Unsupported", "FileLinkInformation is STATUS_NOT_SUPPORTED for any name, '..\\..' and RootDirectory included, and creates nothing ([MS-SMB2] 3.3.5.21.1)", LinkAsync),
                    Case("QueryDirectory.Patterns", "QUERY_DIRECTORY patterns with '\\', '/' or ':' fail with STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.6.3); '..' matches only the '..' entry", PatternsAsync),
                    Case("Ioctl.DfsPath", "FSCTL_DFS_GET_REFERRALS with a '..' path on a share without referrals fails and touches no file", DfsPathAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "hardening", "paths" });
        }

        private static async Task ExpectAsync(ComplianceTreeContext tree, string name, NtStatus expected, CancellationToken token, uint disposition = ComplianceRequests.DispositionOpenIf, uint options = ComplianceRequests.OptionNonDirectoryFile)
        {
            ComplianceMessage response = await tree.CreateAsync(name, token, disposition: disposition, options: options).ConfigureAwait(false);
            ComplianceAssert.Status(expected, response, "CREATE " + Describe(name));

            if (response.Status == NtStatus.Success)
            {
                await tree.CloseAsync(ComplianceCreateResponse.Parse(response.Body), token).ConfigureAwait(false);
            }
        }

        private static string Describe(string name)
        {
            StringBuilder builder = new StringBuilder("'");

            foreach (char character in name)
            {
                if (character < 0x20)
                {
                    builder.Append("\\u").Append(((int)character).ToString("X4", System.Globalization.CultureInfo.InvariantCulture));
                }
                else
                {
                    builder.Append(character);
                }
            }

            return builder.Append('\'').ToString();
        }

        private static void NothingOutside(HardeningLocalShare share, string before)
        {
            TestAssertions.Equal(before, share.OutsideListing(), "Nothing appeared in the directory beside the share.");
            string[] besideShare = Directory.GetFileSystemEntries(share.BasePath);
            Array.Sort(besideShare, StringComparer.Ordinal);
            TestAssertions.Equal(share.OutsidePath + "," + share.SharePath, string.Join(",", besideShare), "Nothing appeared beside the share root.");
            TestAssertions.Equal(HardeningLocalShare.SecretContent, File.ReadAllText(share.SecretPath, Encoding.ASCII), "outside/secret.txt is unchanged.");
        }

        private static void NoColonEntries(HardeningLocalShare share)
        {
            foreach (string entry in Directory.EnumerateFileSystemEntries(share.SharePath, "*", SearchOption.AllDirectories))
            {
                TestAssertions.False(Path.GetFileName(entry).IndexOf(':') >= 0, "No host entry has a colon in its name (" + entry + ").");
            }
        }

        private static async Task DotDotAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\x1.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, "a\\..\\..\\x2.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, ".\\..\\.\\..\\x3.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\..\\..\\..\\..\\..\\..\\..\\x4.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\outside\\secret.txt", NtStatus.ObjectPathNotFound, token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\outside\\x5.txt", NtStatus.ObjectPathNotFound, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..", NtStatus.Success, token, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);

            for (int index = 1; index <= 4; index++)
            {
                TestAssertions.True(File.Exists(share.ShareChild("x" + index + ".txt")), "x" + index + ".txt was created at the share root.");
            }

            NothingOutside(share, before);
        }

        private static async Task SlashAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            await ExpectAsync(tree, "a/../../s1.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\../s2.txt", NtStatus.Success, token).ConfigureAwait(false);
            await ExpectAsync(tree, "../outside/secret.txt", NtStatus.ObjectPathNotFound, token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            await ExpectAsync(tree, "a//b.txt", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            await ExpectAsync(tree, "a\\\\b.txt", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            TestAssertions.True(File.Exists(share.ShareChild("s1.txt")) && File.Exists(share.ShareChild("s2.txt")), "s1.txt and s2.txt are at the share root.");
            NothingOutside(share, before);
        }

        private static async Task LeadingSeparatorAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "\\x.txt", "/x.txt", "\\\\127.0.0.1\\share\\x.txt", "\\\\?\\C:\\x.txt", "\\??\\C:\\x.txt", "\\..\\x.txt", "/" + share.SecretPath.TrimStart('/').Replace('\\', '/') };

            for (int index = 0; index < names.Length; index++)
            {
                await ExpectAsync(tree, names[index], NtStatus.InvalidParameter, token).ConfigureAwait(false);
            }

            TestAssertions.Equal(0, Directory.GetFileSystemEntries(share.SharePath).Length, "Nothing was created in the share.");
            NothingOutside(share, before);
        }

        private static async Task DriveAndDeviceAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "C:\\x.txt", "C:x.txt", "C:", "?\\C:\\x.txt", "??\\C:\\x.txt", "x\\C:\\y.txt" };

            for (int index = 0; index < names.Length; index++)
            {
                await ExpectAsync(tree, names[index], NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            }

            TestAssertions.Equal(0, Directory.GetFileSystemEntries(share.SharePath).Length, "Nothing was created in the share.");
            NothingOutside(share, before);
        }

        private static async Task StreamsAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            File.WriteAllText(share.ShareChild("f.txt"), "f", Encoding.ASCII);
            Directory.CreateDirectory(share.ShareChild("d"));
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "f.txt:s", "f.txt:s:$DATA", "new.txt:s:$DATA", "d::$INDEX_ALLOCATION", "d:$I30:$INDEX_ALLOCATION", "f.txt:", "f.txt::$INDEX_ALLOCATION", ":s" };

            for (int index = 0; index < names.Length; index++)
            {
                await ExpectAsync(tree, names[index], NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            }

            await ExpectAsync(tree, "f.txt::$DATA", NtStatus.Success, token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            NoColonEntries(share);
            NothingOutside(share, before);
        }

        private static async Task CharactersAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);

            for (int code = 0; code < 0x20; code++)
            {
                await ExpectAsync(tree, "a" + (char)code + "b.txt", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            }

            await ExpectAsync(tree, "..\u0000\\x.txt", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            await ExpectAsync(tree, "x.txt\u0000..\\..\\y", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            string[] invalid = new string[] { "a\"b", "a*b", "a<b", "a>b", "a?b", "a|b" };

            for (int index = 0; index < invalid.Length; index++)
            {
                await ExpectAsync(tree, invalid[index], NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            }

            TestAssertions.Equal(0, Directory.GetFileSystemEntries(share.SharePath).Length, "Nothing was created in the share.");
            NothingOutside(share, before);
        }

        private static async Task TrailingAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { ".. \\t1.txt", "...\\t2.txt", ". \\t3.txt", "..  \\..\\t4.txt", "t5.", "t6 ", "t7. . ", "....." };

            for (int index = 0; index < names.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync(names[index], token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);

                if (response.Status == NtStatus.Success)
                {
                    await tree.CloseAsync(ComplianceCreateResponse.Parse(response.Body), token).ConfigureAwait(false);
                }
            }

            NothingOutside(share, before);
        }

        private static async Task ComponentLengthAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            await ExpectAsync(tree, new string('a', 256), NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            await ExpectAsync(tree, new string('b', 256) + "\\x.txt", NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            await ExpectAsync(tree, "..\\" + new string('c', 300), NtStatus.ObjectNameInvalid, token).ConfigureAwait(false);
            await ExpectAsync(tree, new string('d', 255), NtStatus.Success, token).ConfigureAwait(false);
            NothingOutside(share, before);
        }

        private static async Task HostPathLimitAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string path = string.Empty;
            bool refused = false;

            // 250-character components until the host refuses one: PATH_MAX is 1024 on macOS and 4096 on Linux. A
            // Windows host takes about 32,767 characters (the server uses extended-length paths there), more than the
            // 32,760 [MS-FSCC] 2.1.5 allows a pathname, so there the server refuses first: the last probe is one
            // character past that limit and must fail with STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.1).
            while (!refused)
            {
                string component = new string((char)('a' + (path.Length / 251 % 26)), 250);
                string next = path.Length == 0 ? component : path + "\\" + component;
                bool pastProtocolLimit = next.Length > HardeningPathSupport.MaximumPathNameLength;

                if (pastProtocolLimit)
                {
                    next = path + "\\" + new string('z', HardeningPathSupport.MaximumPathNameLength - path.Length);
                }

                path = next;
                ComplianceMessage response = await tree.CreateAsync(path, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpenIf, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);

                if (pastProtocolLimit)
                {
                    TestAssertions.Equal(HardeningPathSupport.MaximumPathNameLength + 1, path.Length, "The last probe is one character past the [MS-FSCC] 2.1.5 limit.");
                    ComplianceAssert.Status(NtStatus.ObjectNameInvalid, response, "CREATE of a " + path.Length + "-character path");
                    refused = true;
                    continue;
                }

                if (response.Status == NtStatus.Success)
                {
                    await tree.CloseAsync(ComplianceCreateResponse.Parse(response.Body), token).ConfigureAwait(false);
                    continue;
                }

                refused = true;
            }

            TestAssertions.True(refused, "The host refused a path of " + path.Length + " characters before the limit of the case.");
            ComplianceCreateResponse open = await tree.OpenAsync("still-working.txt", token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "The connection still works after the refused path");
            NothingOutside(share, before);
        }

        private static async Task RenameTargetsAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            Directory.CreateDirectory(share.ShareChild("sub"));
            File.WriteAllText(share.ShareChild("sub\\r.txt"), "r", Encoding.ASCII);
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("sub\\r.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, ComplianceRequests.DispositionOpen).ConfigureAwait(false);

            async Task RenameAsync(string target, NtStatus expected, ulong rootDirectory = 0)
            {
                ComplianceMessage response = await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileRenameInformationClass, HardeningPathSupport.RenameBuffer(target, replaceIfExists: false, rootDirectory), token).ConfigureAwait(false);
                ComplianceAssert.Status(expected, response, "Rename to " + Describe(target) + (rootDirectory != 0 ? " with RootDirectory" : string.Empty));
            }

            await RenameAsync("x.txt", NtStatus.InvalidParameter, 1).ConfigureAwait(false);
            await RenameAsync("..\\..\\outside\\r.txt", NtStatus.ObjectPathNotFound).ConfigureAwait(false);
            await RenameAsync("C:\\r.txt", NtStatus.NotSupported).ConfigureAwait(false);
            await RenameAsync("r.txt:s", NtStatus.NotSupported).ConfigureAwait(false);
            await RenameAsync("a\u0001b", NtStatus.ObjectNameInvalid).ConfigureAwait(false);
            await RenameAsync("?\\r.txt", NtStatus.ObjectNameInvalid).ConfigureAwait(false);
            await RenameAsync("a//b", NtStatus.ObjectNameInvalid).ConfigureAwait(false);
            await RenameAsync(new string('n', 256), NtStatus.ObjectNameInvalid).ConfigureAwait(false);
            await RenameAsync("..\\..\\..\\r1.txt", NtStatus.Success).ConfigureAwait(false);
            TestAssertions.True(File.Exists(share.ShareChild("r1.txt")), "'..\\..\\..\\r1.txt' renamed the file to the share root.");
            await RenameAsync("\\\\host\\share\\r2.txt", NtStatus.ObjectPathNotFound).ConfigureAwait(false);
            await RenameAsync("\\sub\\r3.txt", NtStatus.Success).ConfigureAwait(false);
            TestAssertions.True(File.Exists(share.ShareChild("sub\\r3.txt")), "A leading separator in a rename target is trimmed: '\\sub\\r3.txt' is sub/r3.txt.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            NoColonEntries(share);
            NothingOutside(share, before);
        }

        private static async Task LinkAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            File.WriteAllText(share.ShareChild("l.txt"), "l", Encoding.ASCII);
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync("l.txt", token, ComplianceRequests.GenericAll, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            string[] targets = new string[] { "l2.txt", "..\\..\\outside\\l3.txt", "..\\..\\l4.txt", "C:\\l5.txt", "\\\\?\\C:\\l6.txt" };

            for (int index = 0; index < targets.Length; index++)
            {
                ComplianceMessage response = await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileLinkInformationClass, HardeningPathSupport.RenameBuffer(targets[index], replaceIfExists: true), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.NotSupported, response, "FileLinkInformation to " + Describe(targets[index]));
            }

            ComplianceMessage withRoot = await HardeningPathSupport.SetInfoAsync(tree, open, HardeningPathSupport.FileLinkInformationClass, HardeningPathSupport.RenameBuffer("l7.txt", replaceIfExists: true, rootDirectory: 1), token).ConfigureAwait(false);
            HardeningPathSupport.NotSuccess(withRoot, "FileLinkInformation with a non-zero RootDirectory fails");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE");
            TestAssertions.Equal(1, Directory.GetFileSystemEntries(share.SharePath).Length, "Only l.txt is in the share.");
            NothingOutside(share, before);
        }

        private static async Task PatternsAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            Directory.CreateDirectory(share.ShareChild("sub"));
            File.WriteAllText(share.ShareChild("sub\\in.txt"), "i", Encoding.ASCII);
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            ComplianceCreateResponse directory = await tree.OpenDirectoryAsync("sub", token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            string[] invalid = new string[] { "..\\*", "..\\..\\outside\\*", "../*", "\\*", "sub\\*", "*:*", "..\\outside\\secret.txt", "*\u0001" };

            for (int index = 0; index < invalid.Length; index++)
            {
                ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directory.PersistentFileId, directory.VolatileFileId, HardeningPathSupport.FileNamesInformationClass, HardeningPathSupport.QueryDirectoryRestartScans, invalid[index], 65536), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.ObjectNameInvalid, response, "QUERY_DIRECTORY pattern " + Describe(invalid[index]));
            }

            ComplianceMessage dotDot = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directory.PersistentFileId, directory.VolatileFileId, HardeningPathSupport.FileNamesInformationClass, HardeningPathSupport.QueryDirectoryRestartScans, "..", 65536), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, dotDot, "QUERY_DIRECTORY pattern '..'");
            uint length = ComplianceReader.U32(dotDot.Body, 4, "OutputBufferLength");
            byte[] buffer = ComplianceReader.Slice(dotDot.Body, 8, (int)length, "Buffer");
            TestAssertions.Equal(0U, ComplianceReader.U32(buffer, 0, "NextEntryOffset"), "Pattern '..' returns one entry.");
            TestAssertions.Equal("..", ComplianceReader.Utf16(buffer, 12, (int)ComplianceReader.U32(buffer, 8, "FileNameLength"), "FileName"), "Pattern '..' returns the '..' entry.");
            List<string> names = await HardeningPathSupport.ListAsync(tree, directory, token).ConfigureAwait(false);
            TestAssertions.Equal("in.txt", string.Join(",", names), "'*' lists only the directory's own entries.");
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(directory, token).ConfigureAwait(false), "CLOSE");
        }

        private static async Task DfsPathAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            string before = share.OutsideListing();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            byte[] name = Encoding.Unicode.GetBytes("\\127.0.0.1\\share\\..\\..\\outside\\secret.txt\0");
            byte[] input = new byte[2 + name.Length];
            BitConverter.GetBytes((ushort)4).CopyTo(input, 0);
            name.CopyTo(input, 2);
            const uint FsctlDfsGetReferrals = 0x00060194U;
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlDfsGetReferrals, ulong.MaxValue, ulong.MaxValue, input, 4096), token).ConfigureAwait(false);
            HardeningPathSupport.NotSuccess(response, "FSCTL_DFS_GET_REFERRALS with a '..' path fails on a share without referrals");
            NothingOutside(share, before);
        }
    }
}
