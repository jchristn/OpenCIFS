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
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// SMB names a host would rewrite or refuse: names that end in a dot or a space and DOS device names are ordinary
    /// names to SMB ([MS-FSCC] 2.1.5.2), so a local share stores each under its own name (Win32 path normalization would
    /// fold "n." into "n" and open the console for "CON"), and a pathname longer than [MS-FSCC] 2.1.5 allows fails
    /// with STATUS_OBJECT_NAME_INVALID whatever the store would take. The cases run on every host; Windows is the
    /// host where the names are at risk.
    /// </summary>
    internal static class HardeningHostNameSuite
    {
        internal const string SuiteId = "Hardening-HostNames";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Names a host would rewrite stay distinct files, and pathnames past the [MS-FSCC] limit are refused",
                cases: new List<TestCaseDescriptor>
                {
                    Case("HostPath.ExtendedLength", "Windows host paths: drive and UNC roots gain the extended-length prefix, names are appended unchanged, and '.', '..' and empty components are refused", ExtendedLengthAsync),
                    Case("Names.TrailingDotAndSpace", "'n', 'n.' and 'n ' are three files in a local share: FILE_CREATE succeeds for each, each keeps its own data, and the host holds all three names ([MS-FSCC] 2.1.5.2)", TrailingDotAndSpaceAsync),
                    Case("Names.DosDevices", "CON, AUX, NUL.txt, COM1 and LPT1.log are ordinary files in a local share: created, written, read back, listed and deleted on close", DosDevicesAsync),
                    Case("Length.PathName", "A CREATE pathname of 32,761 characters fails with STATUS_OBJECT_NAME_INVALID; 32,760 characters pass name validation ([MS-FSCC] 2.1.5, [MS-FSA] 2.1.5.1)", PathNameLengthAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "hardening", "paths" });
        }

        private static Task ExtendedLengthAsync(CancellationToken token)
        {
            TestAssertions.Equal("\\\\?\\C:\\shares\\a", OpenCifsServerLocalHostPath.ToExtendedLength("C:\\shares\\a"), "A drive path gains \\\\?\\.");
            TestAssertions.Equal("\\\\?\\C:\\", OpenCifsServerLocalHostPath.ToExtendedLength("C:\\"), "A drive root gains \\\\?\\.");
            TestAssertions.Equal("\\\\?\\UNC\\server\\share\\a", OpenCifsServerLocalHostPath.ToExtendedLength("\\\\server\\share\\a"), "A UNC path becomes \\\\?\\UNC\\.");
            TestAssertions.Equal("\\\\?\\C:\\a", OpenCifsServerLocalHostPath.ToExtendedLength("\\\\?\\C:\\a"), "An extended-length path is unchanged.");
            TestAssertions.Equal("\\\\.\\pipe\\x", OpenCifsServerLocalHostPath.ToExtendedLength("\\\\.\\pipe\\x"), "A device path is unchanged.");
            TestAssertions.Equal("\\\\?\\C:\\a\\b", OpenCifsServerLocalHostPath.ToExtendedLength("C:/a/b"), "Forward slashes become backslashes.");

            TestAssertions.Equal("C:\\a", OpenCifsServerLocalHostPath.StripExtendedLength("\\\\?\\C:\\a"), "\\\\?\\ is removed for comparison.");
            TestAssertions.Equal("\\\\server\\share\\a", OpenCifsServerLocalHostPath.StripExtendedLength("\\\\?\\UNC\\server\\share\\a"), "\\\\?\\UNC\\ becomes \\\\.");
            TestAssertions.Equal("C:\\a", OpenCifsServerLocalHostPath.StripExtendedLength("C:\\a"), "A path without the prefix is unchanged.");

            TestAssertions.True(OpenCifsServerLocalHostPath.TryCombine("\\\\?\\C:\\root", "d\\n.\\CON\\x ", out string combined), "Names ending in a dot or a space and device names are accepted.");
            TestAssertions.Equal("\\\\?\\C:\\root\\d\\n.\\CON\\x ", combined, "The names are appended as they are.");
            TestAssertions.True(OpenCifsServerLocalHostPath.TryCombine("\\\\?\\C:\\", "a", out string atDriveRoot), "A drive root combines.");
            TestAssertions.Equal("\\\\?\\C:\\a", atDriveRoot, "No separator is doubled after a root that ends in one.");
            TestAssertions.False(OpenCifsServerLocalHostPath.TryCombine("\\\\?\\C:\\root", "a\\..\\b", out _), "'..' is refused, since nothing would resolve it.");
            TestAssertions.False(OpenCifsServerLocalHostPath.TryCombine("\\\\?\\C:\\root", ".\\b", out _), "'.' is refused.");
            TestAssertions.False(OpenCifsServerLocalHostPath.TryCombine("\\\\?\\C:\\root", "a\\\\b", out _), "An empty component is refused.");
            return Task.CompletedTask;
        }

        private static async Task TrailingDotAndSpaceAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "n", "n.", "n " };
            await CreateEachAsync(tree, names, token).ConfigureAwait(false);
            await ReadEachBackAsync(tree, names, token).ConfigureAwait(false);
            HostHolds(share, names);
            await ListedAsync(tree, names, token).ConfigureAwait(false);
            await DeleteEachAsync(share, tree, names, token).ConfigureAwait(false);
        }

        private static async Task DosDevicesAsync(CancellationToken token)
        {
            using HardeningLocalShare share = HardeningLocalShare.Create();
            await using ComplianceTreeContext tree = await HardeningPathSupport.OpenLocalAsync(share.SharePath, token).ConfigureAwait(false);
            string[] names = new string[] { "CON", "AUX", "NUL.txt", "COM1", "LPT1.log" };
            await CreateEachAsync(tree, names, token).ConfigureAwait(false);
            await ReadEachBackAsync(tree, names, token).ConfigureAwait(false);
            HostHolds(share, names);
            await ListedAsync(tree, names, token).ConfigureAwait(false);
            await DeleteEachAsync(share, tree, names, token).ConfigureAwait(false);
        }

        private static async Task PathNameLengthAsync(CancellationToken token)
        {
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token).ConfigureAwait(false);
            string atLimit = PathOfLength(HardeningPathSupport.MaximumPathNameLength);
            string pastLimit = PathOfLength(HardeningPathSupport.MaximumPathNameLength + 1);

            ComplianceMessage longest = await tree.CreateAsync(atLimit, token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.ObjectPathNotFound, longest, "CREATE of a 32,760-character path whose directories do not exist");

            ComplianceMessage tooLong = await tree.CreateAsync(pastLimit, token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.ObjectNameInvalid, tooLong, "CREATE of a 32,761-character path");

            // A rename target cannot get there: FILE_RENAME_INFORMATION has 20 bytes before the name and SET_INFO's
            // BufferLength is bounded by Connection.MaxTransactSize, 65,536 here ([MS-SMB2] 3.3.5.21), so its name stops
            // at 32,758 characters.
        }

        private static string PathOfLength(int length)
        {
            // 254-character components and a shorter last one, so no component passes the 255-character limit.
            StringBuilder builder = new StringBuilder(length);

            while (builder.Length < length)
            {
                if (builder.Length != 0)
                {
                    builder.Append('\\');
                }

                builder.Append('p', Math.Min(254, length - builder.Length));
            }

            return builder.ToString();
        }

        private static async Task CreateEachAsync(ComplianceTreeContext tree, string[] names, CancellationToken token)
        {
            for (int index = 0; index < names.Length; index++)
            {
                ComplianceMessage response = await tree.CreateAsync(names[index], token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, response, "FILE_CREATE of '" + names[index] + "'");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                await tree.WriteAsync(open, 0, Encoding.ASCII.GetBytes("data " + index), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE '" + names[index] + "'");
            }
        }

        private static async Task ReadEachBackAsync(ComplianceTreeContext tree, string[] names, CancellationToken token)
        {
            for (int index = 0; index < names.Length; index++)
            {
                ComplianceCreateResponse open = await tree.OpenAsync(names[index], token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                byte[] content = await HardeningPathSupport.ReadAsync(tree, open, 64, token).ConfigureAwait(false);
                TestAssertions.Equal("data " + index, Encoding.ASCII.GetString(content), "'" + names[index] + "' keeps its own data.");
                ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(open, token).ConfigureAwait(false), "CLOSE '" + names[index] + "'");
            }
        }

        private static async Task DeleteEachAsync(HardeningLocalShare share, ComplianceTreeContext tree, string[] names, CancellationToken token)
        {
            foreach (string name in names)
            {
                ComplianceMessage open = await tree.CreateAsync(name, token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, open, "CREATE '" + name + "' with FILE_DELETE_ON_CLOSE");
                ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(ComplianceCreateResponse.Parse(open.Body), token).ConfigureAwait(false), "CLOSE '" + name + "'");
            }

            TestAssertions.Equal(0, Directory.GetFileSystemEntries(share.SharePath).Length, "Delete on close removed each file from the host.");
        }

        private static void HostHolds(HardeningLocalShare share, string[] names)
        {
            List<string> onHost = new List<string>();

            foreach (string entry in Directory.GetFileSystemEntries(share.SharePath))
            {
                onHost.Add(Path.GetFileName(entry));
            }

            onHost.Sort(StringComparer.Ordinal);
            List<string> expected = new List<string>(names);
            expected.Sort(StringComparer.Ordinal);
            TestAssertions.Equal(string.Join("|", expected), string.Join("|", onHost), "The host directory holds each name exactly as the client sent it.");
        }

        private static async Task ListedAsync(ComplianceTreeContext tree, string[] names, CancellationToken token)
        {
            ComplianceCreateResponse root = await tree.OpenDirectoryAsync(string.Empty, token, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            List<string> listed = await HardeningPathSupport.ListAsync(tree, root, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(root, token).ConfigureAwait(false), "CLOSE the share root");
            listed.Sort(StringComparer.Ordinal);
            List<string> expected = new List<string>(names);
            expected.Sort(StringComparer.Ordinal);
            TestAssertions.Equal(string.Join("|", expected), string.Join("|", listed), "QUERY_DIRECTORY returns each name exactly as the client sent it.");
        }
    }
}
