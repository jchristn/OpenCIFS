namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// QUERY_DIRECTORY flags, statuses and paging ([MS-SMB2] 3.3.5.18, [MS-FSA] 2.1.5.6.3, 2.1.4.4).
    /// </summary>
    internal static class SeamDirectoryCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "QueryDirectoryReportsNoSuchFileThenNoMoreFiles",
                    displayName: "QUERY_DIRECTORY reports STATUS_NO_SUCH_FILE for an empty first query and STATUS_NO_MORE_FILES at the end of a scan",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamDirStatus_");
                        context.CreateDirectory("dir");
                        context.WriteFile("dir\\a.txt", "a");
                        Smb2CreateResponse directory = context.OpenDirectory("dir");

                        TestAssertions.Equal(NtStatus.NoSuchFile, context.QueryDirectory(directory, "nomatch*").Status, "An empty first query is STATUS_NO_SUCH_FILE.");
                        TestAssertions.Equal(NtStatus.NoMoreFiles, context.QueryDirectory(directory, string.Empty).Status, "A later query of the exhausted scan is STATUS_NO_MORE_FILES.");

                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> reopened = context.QueryDirectory(directory, "*", Smb2QueryDirectoryFlags.Reopen);
                        TestAssertions.Equal(NtStatus.Success, reopened.Status, "SMB2_REOPEN starts a new scan with the new pattern.");
                        string[] names = Names(reopened.Response);
                        TestAssertions.Equal(3, names.Length, "\"*\" in a subdirectory lists \".\", \"..\" and the file ([MS-FSA] 2.1.5.6.3, as Windows and Samba do).");
                        TestAssertions.Equal(".", names[0], "\".\" comes first.");
                        TestAssertions.Equal("..", names[1], "\"..\" comes second.");
                        TestAssertions.Equal("a.txt", names[2], "Unexpected entry.");
                        TestAssertions.Equal(NtStatus.NoMoreFiles, context.QueryDirectory(directory, "*").Status, "The scan then ends with STATUS_NO_MORE_FILES.");

                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> restarted = context.QueryDirectory(directory, string.Empty, Smb2QueryDirectoryFlags.RestartScans);
                        TestAssertions.Equal(NtStatus.Success, restarted.Status, "SMB2_RESTART_SCANS starts over.");
                        TestAssertions.Equal(3, Names(restarted.Response).Length, "The restarted scan returns the dot entries and the file again.");
                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> filtered = context.QueryDirectory(directory, "*.txt", Smb2QueryDirectoryFlags.RestartScans);
                        TestAssertions.Equal(1, Names(filtered.Response).Length, "A pattern \".\" does not match leaves the dot entries out.");

                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> parent = context.QueryDirectory(directory, "..", Smb2QueryDirectoryFlags.RestartScans);
                        TestAssertions.Equal(NtStatus.Success, parent.Status, "\"..\" can be queried by name in a subdirectory.");
                        TestAssertions.Equal("..", Names(parent.Response)[0], "The \"..\" entry is returned for an explicit \"..\" pattern.");
                        context.Close(directory);

                        Smb2CreateResponse root = context.OpenDirectory(string.Empty);
                        TestAssertions.Equal(NtStatus.NoSuchFile, context.QueryDirectory(root, "..").Status, "The share root has no \"..\" entry ([MS-FSA] 2.1.5.6.3).");
                        context.Close(root);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "QueryDirectoryPagesSingleEntriesAndBufferLimits",
                    displayName: "QUERY_DIRECTORY returns every entry once across pages, honors RETURN_SINGLE_ENTRY and reports small buffers exactly",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamDirPaging_");
                        context.CreateDirectory("many");
                        const int fileCount = 300;

                        for (int index = 0; index < fileCount; index++)
                        {
                            Smb2CreateResponse created = context.Open("many\\f" + index.ToString("D4") + ".dat", Smb2CreateDisposition.Create);
                            context.Close(created);
                        }

                        Smb2CreateResponse directory = context.OpenDirectory("many");
                        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                        int queries = 0;

                        while (true)
                        {
                            OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> page = context.QueryDirectory(directory, "*.dat", Smb2QueryDirectoryFlags.None, FileInformationClass.DirectoryInformation, 4096);

                            if (page.Status == NtStatus.NoMoreFiles)
                            {
                                break;
                            }

                            TestAssertions.Equal(NtStatus.Success, page.Status, "Expected each page to succeed.");
                            queries++;

                            foreach (string name in Names(page.Response))
                            {
                                TestAssertions.True(seen.Add(name), "Entry '" + name + "' was returned twice.");
                            }
                        }

                        TestAssertions.Equal(fileCount, seen.Count, "Every entry is returned across pages.");
                        TestAssertions.True(queries > 1, "A 4096-byte buffer needs several queries.");

                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> single = context.QueryDirectory(directory, "*", Smb2QueryDirectoryFlags.RestartScans | Smb2QueryDirectoryFlags.ReturnSingleEntry);
                        TestAssertions.Equal(1, Names(single.Response).Length, "SMB2_RETURN_SINGLE_ENTRY returns one entry.");
                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> indexed = context.QueryDirectory(directory, "*", Smb2QueryDirectoryFlags.IndexSpecified | Smb2QueryDirectoryFlags.ReturnSingleEntry);
                        TestAssertions.Equal(NtStatus.Success, indexed.Status, "SMB2_INDEX_SPECIFIED continues the scan (the file index is not used, as on Windows).");
                        TestAssertions.True(Names(indexed.Response)[0] != Names(single.Response)[0], "The next entry follows.");

                        TestAssertions.Equal(NtStatus.InfoLengthMismatch, context.QueryDirectory(directory, "*", Smb2QueryDirectoryFlags.RestartScans, FileInformationClass.DirectoryInformation, 16).Status, "A buffer smaller than one fixed entry is STATUS_INFO_LENGTH_MISMATCH.");
                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> truncated = context.QueryDirectory(directory, "f0000.dat", Smb2QueryDirectoryFlags.RestartScans, FileInformationClass.DirectoryInformation, 66);
                        TestAssertions.Equal(NtStatus.BufferOverflow, truncated.Status, "A first entry whose name does not fit is STATUS_BUFFER_OVERFLOW ([MS-FSA] 2.1.5.6.3).");
                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> whole = context.QueryDirectory(directory, string.Empty);
                        TestAssertions.Equal("f0000.dat", Names(whole.Response)[0], "The truncated entry is returned whole by the next query.");
                        context.Close(directory);
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: SeamSuite.SuiteId,
                    caseId: "QueryDirectoryValidatesClassPatternAndHandle",
                    displayName: "QUERY_DIRECTORY rejects unlisted classes, invalid patterns and data-file handles with the [MS-SMB2] 3.3.5.18 statuses",
                    executeAsync: token =>
                    {
                        using SeamTestContext context = new SeamTestContext("OpenCifsSeamDirInvalid_");
                        context.WriteFile("file.txt", "x");
                        Smb2CreateResponse root = context.OpenDirectory(string.Empty);
                        TestAssertions.Equal(NtStatus.InvalidInfoClass, context.QueryDirectory(root, "*", Smb2QueryDirectoryFlags.None, FileInformationClass.BasicInformation).Status, "A class not listed in [MS-SMB2] 2.2.33 is STATUS_INVALID_INFO_CLASS.");
                        TestAssertions.Equal(NtStatus.ObjectNameInvalid, context.QueryDirectory(root, "a\\b").Status, "A pattern with a separator is STATUS_OBJECT_NAME_INVALID.");
                        // FILE_CASE_SENSITIVE_SEARCH ([MS-FSCC] 2.5.1): the local file system is case-sensitive on Linux.
                        bool caseSensitive = (BitConverter.ToUInt32(context.QueryFileSystemBuffer(root, FileSystemInformationClass.AttributeInformation), 0) & 0x00000001U) != 0;
                        OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> wildcards = context.QueryDirectory(root, caseSensitive ? "<.txt" : "<.TXT");
                        TestAssertions.Equal(NtStatus.Success, wildcards.Status, "DOS_STAR matches ([MS-FSA] 2.1.4.4).");
                        TestAssertions.Equal("file.txt", Names(wildcards.Response)[0], "Matching follows the file system's case sensitivity.");
                        context.Close(root);

                        Smb2CreateResponse file = context.Open("file.txt", Smb2CreateDisposition.Open, SeamTestContext.GenericRead);
                        TestAssertions.Equal(NtStatus.InvalidParameter, context.QueryDirectory(file, "*").Status, "QUERY_DIRECTORY on a data file is STATUS_INVALID_PARAMETER.");
                        context.Close(file);
                        return Task.CompletedTask;
                    })
            };
        }

        private static string[] Names(Smb2QueryDirectoryResponse response)
        {
            FileDirectoryInformationEntry[] entries = FileDirectoryInformationEntry.DecodeEntries(response.OutputBuffer);
            string[] names = new string[entries.Length];

            for (int index = 0; index < entries.Length; index++)
            {
                names[index] = entries[index].FileName;
            }

            return names;
        }
    }
}
