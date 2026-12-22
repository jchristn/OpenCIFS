namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// QUERY_DIRECTORY ([MS-SMB2] 2.2.33, 2.2.34, 3.3.5.18) and CHANGE_NOTIFY ([MS-SMB2] 2.2.35, 2.2.36, 3.3.5.19).
    /// </summary>
    internal static class ComplianceDirectoryCases
    {
        private const byte RestartScans = 0x01;
        private const byte ReturnSingleEntry = 0x02;
        private const byte Reopen = 0x10;

        /// <summary>
        /// The FILE_INFORMATION_CLASS values [MS-SMB2] 3.3.5.18 lists for QUERY_DIRECTORY, with the identifier the
        /// catalog uses for each.
        /// </summary>
        private static readonly byte[] _ImplementedClasses = new byte[] { 1, 2, 3, 12, 37, 38 };

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "QueryDirectory.ResponseFields", "QUERY_DIRECTORY: OutputBufferOffset 0x48, OutputBufferLength, and the entries of every listed class ([MS-SMB2] 2.2.34, 3.3.5.18)",
                    ComplianceCase.Ids("CMD.QUERY_DIRECTORY", "INFO.DIR.1", "INFO.DIR.2", "INFO.DIR.3", "INFO.DIR.12", "INFO.DIR.37", "INFO.DIR.38"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("listing", token).ConfigureAwait(false);
                        await tree.SeedFileAsync("listing\\alpha.txt", new byte[3], token).ConfigureAwait(false);
                        await tree.SeedFileAsync("listing\\beta.txt", new byte[5], token).ConfigureAwait(false);

                        for (int index = 0; index < _ImplementedClasses.Length; index++)
                        {
                            byte infoClass = _ImplementedClasses[index];
                            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, infoClass, RestartScans, "*", 65536), 9, "QUERY_DIRECTORY class " + infoClass, token).ConfigureAwait(false);
                            ushort offset = ComplianceReader.U16(response.Body, 2, "OutputBufferOffset");
                            uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");
                            TestAssertions.Equal((ushort)0x48, offset, "OutputBufferOffset is 0x48 for class " + infoClass + ".");
                            TestAssertions.True(length > 0 && 8 + length <= response.Body.Length, "OutputBufferLength covers the returned entries for class " + infoClass + ".");
                            List<string> names = EntryNames(response.Body.AsSpan(8, (int)length).ToArray(), infoClass);
                            TestAssertions.True(names.Contains("alpha.txt") && names.Contains("beta.txt"), "Both files are listed for class " + infoClass + ".");
                            TestAssertions.True(names.Contains(".") && names.Contains(".."), "The . and .. entries are listed for class " + infoClass + ".");
                            ComplianceMessage done = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, infoClass, 0, "*", 65536), token).ConfigureAwait(false);
                            ComplianceAssert.Error(NtStatus.NoMoreFiles, done, dialect, "The next QUERY_DIRECTORY after the last entry for class " + infoClass);
                        }

                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryDirectory.Flags", "QUERY_DIRECTORY RETURN_SINGLE_ENTRY, RESTART_SCANS and REOPEN ([MS-SMB2] 2.2.33, 3.3.5.18)",
                    ComplianceCase.Ids("FEAT.QUERY_DIRECTORY.FLAGS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("flags", token).ConfigureAwait(false);
                        await tree.SeedFileAsync("flags\\one.txt", new byte[1], token).ConfigureAwait(false);
                        await tree.SeedFileAsync("flags\\two.txt", new byte[1], token).ConfigureAwait(false);
                        ComplianceMessage single = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, ReturnSingleEntry | RestartScans, "*.txt", 65536), 9, "RETURN_SINGLE_ENTRY", token).ConfigureAwait(false);
                        List<string> first = EntryNames(single.Body.AsSpan(8, (int)ComplianceReader.U32(single.Body, 4, "OutputBufferLength")).ToArray(), 1);
                        TestAssertions.Equal(1, first.Count, "RETURN_SINGLE_ENTRY returns exactly one entry.");
                        ComplianceMessage second = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, ReturnSingleEntry, "*.txt", 65536), 9, "The next single entry", token).ConfigureAwait(false);
                        List<string> next = EntryNames(second.Body.AsSpan(8, (int)ComplianceReader.U32(second.Body, 4, "OutputBufferLength")).ToArray(), 1);
                        TestAssertions.True(next.Count == 1 && next[0] != first[0], "The scan continues with the other file.");
                        ComplianceMessage restart = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, RestartScans, "*.txt", 65536), 9, "RESTART_SCANS", token).ConfigureAwait(false);
                        TestAssertions.Equal(2, EntryNames(restart.Body.AsSpan(8, (int)ComplianceReader.U32(restart.Body, 4, "OutputBufferLength")).ToArray(), 1).Count, "RESTART_SCANS lists both files again.");
                        ComplianceMessage reopen = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, Reopen, "one.*", 65536), 9, "REOPEN with a new pattern", token).ConfigureAwait(false);
                        List<string> reopened = EntryNames(reopen.Body.AsSpan(8, (int)ComplianceReader.U32(reopen.Body, 4, "OutputBufferLength")).ToArray(), 1);
                        TestAssertions.True(reopened.Count == 1 && reopened[0] == "one.txt", "REOPEN restarts the scan with the new search pattern.");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryDirectory.NoSuchFile", "A first QUERY_DIRECTORY whose pattern matches nothing fails with STATUS_NO_SUCH_FILE ([MS-SMB2] 3.3.5.18, [MS-FSA] 2.1.5.6.3)",
                    ComplianceCase.Ids("STATUS.QUERY_DIRECTORY.NO_SUCH_FILE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("nomatch", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 37, RestartScans, "missing-*.bin", 65536), NtStatus.NoSuchFile, "A pattern that matches nothing", token).ConfigureAwait(false);
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryDirectory.InvalidInfoClass", "QUERY_DIRECTORY with a class not listed in [MS-SMB2] 3.3.5.18 fails with STATUS_INVALID_INFO_CLASS; a listed class the server does not implement fails with STATUS_NOT_SUPPORTED",
                    ComplianceCase.Ids("STATUS.QUERY_DIRECTORY.INVALID_INFO_CLASS", "INFO.DIR.60", "INFO.DIR.78", "INFO.DIR.79", "INFO.DIR.80", "INFO.DIR.81"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("classes", token).ConfigureAwait(false);
                        byte[] invalid = new byte[] { 4, 5, 9, 18, 0, 200 };

                        for (int index = 0; index < invalid.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, invalid[index], RestartScans, "*", 65536), NtStatus.InvalidInfoClass, "Class " + invalid[index], token).ConfigureAwait(false);
                        }

                        byte[] declined = new byte[] { 60, 78, 79, 80, 81 };

                        for (int index = 0; index < declined.Length; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, declined[index], RestartScans, "*", 65536), NtStatus.NotSupported, "Listed class " + declined[index] + " that the server does not implement", token).ConfigureAwait(false);
                        }

                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryDirectory.Errors", "QUERY_DIRECTORY on a file fails with STATUS_INVALID_PARAMETER, without FILE_LIST_DIRECTORY with STATUS_ACCESS_DENIED, for an unknown FileId with STATUS_FILE_CLOSED, and with a bad StructureSize with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.18, 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.QUERY_DIRECTORY.INVALID_PARAMETER", "STATUS.QUERY_DIRECTORY.ACCESS_DENIED", "STATUS.QUERY_DIRECTORY.FILE_CLOSED", "STATUS.STRUCTURE_SIZE.QUERY_DIRECTORY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse file = await tree.OpenAsync("not-a-folder.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(file.PersistentFileId, file.VolatileFileId, 1, RestartScans, "*", 65536), NtStatus.InvalidParameter, "QUERY_DIRECTORY on a file open", token).ConfigureAwait(false);
                        await tree.CloseAsync(file, token).ConfigureAwait(false);
                        await tree.OpenDirectoryAsync("noaccess", token).ConfigureAwait(false);
                        ComplianceCreateResponse noList = await tree.OpenAsync("noaccess", token, desiredAccess: ComplianceRequests.FileReadAttributes, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(noList.PersistentFileId, noList.VolatileFileId, 1, RestartScans, "*", 65536), NtStatus.AccessDenied, "A directory open without FILE_LIST_DIRECTORY", token).ConfigureAwait(false);
                        await tree.CloseAsync(noList, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(0x11, 0x22, 1, RestartScans, "*", 65536), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("noaccess", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, RestartScans, "*", 65536, structureSize: 32), NtStatus.InvalidParameter, "StructureSize 32", token).ConfigureAwait(false);
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "QueryDirectory.OutputAboveMaxTransactSize", "QUERY_DIRECTORY with OutputBufferLength above MaxTransactSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.18)",
                    ComplianceCase.Ids("STATUS.QUERY_DIRECTORY.MAX_TRANSACT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("big-listing", token).ConfigureAwait(false);
                        uint length = tree.Connection.MaxTransactSize + 1;
                        ComplianceRequest request = tree.Request(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 1, RestartScans, "*", length));
                        request.CreditCharge = dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)((length + 65535) / 65536);
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.InvalidParameter, dialect, "OutputBufferLength = MaxTransactSize + 1", token).ConfigureAwait(false);
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.CompletesOnChange", "CHANGE_NOTIFY goes async and completes with FILE_NOTIFY_INFORMATION when a file is added ([MS-SMB2] 2.2.36, 3.3.5.19)",
                    ComplianceCase.Ids("CMD.CHANGE_NOTIFY"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("watched", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000001U)), token).ConfigureAwait(false);
                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "CHANGE_NOTIFY is answered with an interim response ([MS-SMB2] 3.3.4.2)");
                        TestAssertions.True(interim.Header.IsAsync && interim.Header.AsyncId != 0, "The interim response carries SMB2_FLAGS_ASYNC_COMMAND and an AsyncId.");
                        await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse added = await peer.OpenAsync("watched\\new.txt", token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                        await peer.CloseAsync(added, token).ConfigureAwait(false);
                        ComplianceMessage final = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, final, "CHANGE_NOTIFY completion");
                        ComplianceAssert.StructureSize(9, final, "CHANGE_NOTIFY response");
                        TestAssertions.Equal((ushort)0x48, ComplianceReader.U16(final.Body, 2, "OutputBufferOffset"), "OutputBufferOffset is 0x48.");
                        uint length = ComplianceReader.U32(final.Body, 4, "OutputBufferLength");
                        TestAssertions.True(length >= 14, "At least one FILE_NOTIFY_INFORMATION is returned.");
                        TestAssertions.Equal(1U, ComplianceReader.U32(final.Body, 12, "Action"), "Action is FILE_ACTION_ADDED ([MS-FSCC] 2.7.1).");
                        uint nameLength = ComplianceReader.U32(final.Body, 16, "FileNameLength");
                        TestAssertions.Equal("new.txt", Encoding.Unicode.GetString(final.Body, 20, (int)nameLength), "FileName is relative to the watched directory.");
                        await tree.CloseAsync(folder, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.Errors", "CHANGE_NOTIFY on a file fails with STATUS_INVALID_PARAMETER, for an unknown FileId with STATUS_FILE_CLOSED, and without FILE_LIST_DIRECTORY with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.19)",
                    ComplianceCase.Ids("STATUS.CHANGE_NOTIFY.INVALID_PARAMETER", "STATUS.CHANGE_NOTIFY.FILE_CLOSED", "STATUS.CHANGE_NOTIFY.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse file = await tree.OpenAsync("notify-file.txt", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(file.PersistentFileId, file.VolatileFileId, 0, 4096, 0x00000001U), NtStatus.InvalidParameter, "CHANGE_NOTIFY on a file open", token).ConfigureAwait(false);
                        await tree.CloseAsync(file, token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(0x31, 0x32, 0, 4096, 0x00000001U), NtStatus.FileClosed, "An unknown FileId", token).ConfigureAwait(false);
                        await tree.OpenDirectoryAsync("notify-noaccess", token).ConfigureAwait(false);
                        ComplianceCreateResponse noList = await tree.OpenAsync("notify-noaccess", token, desiredAccess: ComplianceRequests.FileReadAttributes, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(noList.PersistentFileId, noList.VolatileFileId, 0, 4096, 0x00000001U), NtStatus.AccessDenied, "A directory open without FILE_LIST_DIRECTORY", token).ConfigureAwait(false);
                        await tree.CloseAsync(noList, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.CancelBeforeInterimAndFullFilter", "CHANGE_NOTIFY with every CompletionFilter bit (FILE_NOTIFY_CHANGE_ALL) is accepted, and a CANCEL by MessageId sent before the interim response still completes it with STATUS_CANCELLED; a TREE_DISCONNECT completes a pending one with STATUS_NOTIFY_CLEANUP ([MS-SMB2] 2.2.35, 3.3.5.16, 3.3.5.8, [MS-FSA] 2.1.5.5)",
                    ComplianceCase.Ids("STATUS.CHANGE_NOTIFY.CANCELLED", "STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("cancel-early", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 1, 4096, 0x00000FFFU)), token).ConfigureAwait(false);
                        ComplianceRequest cancel = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        cancel.MessageId = messageId;
                        cancel.CreditCharge = 0;
                        cancel.CreditRequest = 0;
                        await tree.Connection.SendAsync(cancel, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.Cancelled, await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false), dialect, "A CHANGE_NOTIFY canceled before its interim response");
                        ulong secondId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000FFFU)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(secondId, token, returnInterim: true).ConfigureAwait(false), "Interim response");
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        await tree.Connection.SendAsync(tree.Request(Smb2Command.TreeDisconnect, ComplianceRequests.Empty4()), token).ConfigureAwait(false);
                        ComplianceMessage cleanup = await tree.Connection.ReceiveResponseAsync(secondId, token, others: others).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.NotifyCleanup, cleanup, "CHANGE_NOTIFY pending when the tree is disconnected");
                    }),
                ComplianceCase.Create(dialect, "ChangeNotify.CancelAndClose", "A pending CHANGE_NOTIFY completes with STATUS_CANCELLED on CANCEL and with STATUS_NOTIFY_CLEANUP when the directory is closed ([MS-SMB2] 3.3.5.16, 3.3.5.10)",
                    ComplianceCase.Ids("STATUS.CHANGE_NOTIFY.CANCELLED", "STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse folder = await tree.OpenDirectoryAsync("cancel-watch", token).ConfigureAwait(false);
                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000001U)), token).ConfigureAwait(false);
                        ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(messageId, token, returnInterim: true).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, interim, "Interim response");
                        ComplianceRequest cancel = tree.Request(Smb2Command.Cancel, ComplianceRequests.Empty4());
                        cancel.AsyncId = interim.Header.AsyncId;
                        cancel.MessageId = 0;
                        cancel.CreditCharge = 0;
                        cancel.CreditRequest = 0;
                        await tree.Connection.SendAsync(cancel, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.Cancelled, await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false), dialect, "The canceled CHANGE_NOTIFY");
                        ulong secondId = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 0, 4096, 0x00000001U)), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Pending, await tree.Connection.ReceiveResponseAsync(secondId, token, returnInterim: true).ConfigureAwait(false), "Second interim response");
                        List<ComplianceMessage> others = new List<ComplianceMessage>();
                        ulong closeId = await tree.Connection.SendAsync(tree.Request(Smb2Command.Close, ComplianceRequests.Close(folder.PersistentFileId, folder.VolatileFileId)), token).ConfigureAwait(false);
                        ComplianceMessage cleanup = await tree.Connection.ReceiveResponseAsync(secondId, token, others: others).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.NotifyCleanup, cleanup, "CHANGE_NOTIFY pending when the directory is closed");

                        if (!others.Exists(message => message.Header.MessageId == closeId))
                        {
                            ComplianceAssert.Status(NtStatus.Success, await tree.Connection.ReceiveResponseAsync(closeId, token).ConfigureAwait(false), "CLOSE");
                        }
                    })
            };

            return cases;
        }

        private static List<string> EntryNames(byte[] buffer, byte infoClass)
        {
            List<string> names = new List<string>();
            int offset = 0;

            while (offset < buffer.Length)
            {
                uint next = BitConverter.ToUInt32(buffer, offset);
                int nameLengthOffset;
                int nameOffset;

                switch (infoClass)
                {
                    case 12:
                        nameLengthOffset = 8;
                        nameOffset = 12;
                        break;
                    case 1:
                        nameLengthOffset = 60;
                        nameOffset = 64;
                        break;
                    case 2:
                        nameLengthOffset = 60;
                        nameOffset = 68;
                        break;
                    case 3:
                        nameLengthOffset = 60;
                        nameOffset = 94;
                        break;
                    case 37:
                        nameLengthOffset = 60;
                        nameOffset = 104;
                        break;
                    default:
                        nameLengthOffset = 60;
                        nameOffset = 80;
                        break;
                }

                int nameLength = (int)BitConverter.ToUInt32(buffer, offset + nameLengthOffset);
                names.Add(Encoding.Unicode.GetString(buffer, offset + nameOffset, nameLength));

                if (next == 0)
                {
                    break;
                }

                offset += (int)next;
            }

            return names;
        }
    }
}
