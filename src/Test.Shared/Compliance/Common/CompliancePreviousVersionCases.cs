namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Linq;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using OpenCIFS.Server.Tests.Shared;
    using Touchstone.Core;

    /// <summary>
    /// Previous versions: opens with SMB2_CREATE_TIMEWARP_TOKEN ([MS-SMB2] 2.2.13.2.7, 3.3.5.9.4), the snapshot as a
    /// volume with Volume.IsReadOnly ([MS-FSA] 2.1.1.1), FSCTL_SRV_ENUMERATE_SNAPSHOTS ([MS-SMB2] 2.2.32.2,
    /// 3.3.5.15.1), and the separation of a version's state from the live file's. The store is
    /// <see cref="SnapshotInMemoryFileSystem" />, whose versions report the live file's FileId.
    /// </summary>
    internal static class CompliancePreviousVersionCases
    {
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const uint FsctlSrvEnumerateSnapshots = 0x00144064U;
        private const uint FsctlSrvRequestResumeKey = 0x00140078U;
        private const uint FsctlSrvCopyChunk = 0x001440F2U;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;
        private const uint LeaseWrite = 0x04;
        private const uint LockExclusiveNow = ComplianceLockElement.Exclusive | ComplianceLockElement.FailImmediately;
        private const byte InfoFile = 0x01;
        private const byte InfoSecurity = 0x03;
        private const uint DaclSecurityInformation = 0x04;
        private const uint FilterFileName = 0x00000001U;

        // FILE_WRITE_DATA, FILE_APPEND_DATA (FILE_ADD_SUBDIRECTORY) and FILE_DELETE_CHILD: the rights [MS-FSA]
        // 2.1.5.1.2.1 clears when Volume.IsReadOnly. It clears no other.
        private const uint WriteRights = 0x00000046U;
        private static readonly TimeSpan NoMessageWindow = TimeSpan.FromMilliseconds(400);

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                Case(dialect, "Open", "An open with SMB2_CREATE_TIMEWARP_TOKEN reads the file as it was in the snapshot, gets no response context, and the time reaches the store's lookups and create ([MS-SMB2] 3.3.5.9.4, 2.2.14.2.8)", "FEAT.TWRP.OPEN", OpenAsync),
                Case(dialect, "Directory", "A directory opened in a snapshot lists its entries as they were ([MS-SMB2] 3.3.5.9.4, 3.3.5.18)", "FEAT.TWRP.DIRECTORY", DirectoryAsync),
                Case(dialect, "Missing", "A snapshot that does not exist, a time no snapshot can have, and a name the snapshot lacks fail with STATUS_OBJECT_NAME_NOT_FOUND; a missing parent fails with STATUS_OBJECT_PATH_NOT_FOUND ([MS-SMB2] 3.3.5.9.4, [MS-FSA] 2.1.5.1)", "FEAT.TWRP.MISSING", MissingAsync),
                Case(dialect, "Malformed", "SMB2_CREATE_TIMEWARP_TOKEN data that is not 8 bytes fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9, 2.2.13.2.7)", "FEAT.TWRP.MALFORMED", MalformedAsync),
                Case(dialect, "Dispositions", "In a snapshot FILE_CREATE, FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF and a FILE_OPEN_IF that would create fail with STATUS_MEDIA_WRITE_PROTECTED, and FILE_DELETE_ON_CLOSE with STATUS_CANNOT_DELETE ([MS-FSA] 2.1.5.1, 2.1.5.1.2.1)", "FEAT.TWRP.READ_ONLY_CREATE", DispositionsAsync),
                Case(dialect, "Changes", "A version opens with write access, but WRITE, FLUSH, SET_INFO and a server-side copy to it fail with STATUS_MEDIA_WRITE_PROTECTED, after the access checks ([MS-FSA] 2.1.5.4, 2.1.5.7, 2.1.5.15)", "FEAT.TWRP.READ_ONLY_OPEN", ChangesAsync),
                Case(dialect, "MaximalAccess", "MAXIMUM_ALLOWED and SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST give no FILE_WRITE_DATA, FILE_APPEND_DATA or FILE_DELETE_CHILD on a version ([MS-FSA] 2.1.5.1.2.1)", "FEAT.TWRP.MAXIMAL_ACCESS", MaximalAccessAsync),
                Case(dialect, "ShareModesAndLocks", "Share modes and byte-range locks of a version, the live file and another version never meet, though they report one FileId; two opens of one version do", "FEAT.TWRP.STATE", ShareModesAndLocksAsync),
                Case(dialect, "Oplocks", "Opening and writing the live file does not break an oplock on a version, and deleting the live file leaves the version open", "FEAT.TWRP.STATE", OplocksAsync),
                Case(dialect, "Notify", "CHANGE_NOTIFY on a directory of a snapshot does not report changes to the live directory", "FEAT.TWRP.STATE", NotifyAsync),
                Case(dialect, "Restore", "FSCTL_SRV_COPYCHUNK copies a version onto the live file ([MS-SMB2] 3.3.5.15.6)", "FEAT.TWRP.RESTORE", RestoreAsync),
                Case(dialect, "DurableOplock", "A durable open of a version, reconnected after the connection is lost, still reads the version ([MS-SMB2] 3.3.5.9.7)", "FEAT.TWRP.DURABLE", DurableOplockAsync),
                Case(dialect, "Enumerate", "FSCTL_SRV_ENUMERATE_SNAPSHOTS lists the snapshots newest first, one for each second, on the live file and on a version ([MS-SMB2] 2.2.32.2, 3.3.5.15.1)", "FSCTL.SRV_ENUMERATE_SNAPSHOTS.LIST", EnumerateAsync),
                Case(dialect, "EnumerateSmallBuffer", "A MaxOutputResponse too small for the list gets NumberOfSnapShots, zero returned and the size needed, and exactly that size gets the list ([MS-SMB2] 2.2.32.2, 3.3.5.15.1)", "FSCTL.SRV_ENUMERATE_SNAPSHOTS.SMALL_BUFFER", EnumerateSmallBufferAsync),
                Case(dialect, "EnumerateCallback", "An IoctlCallback that answers FSCTL_SRV_ENUMERATE_SNAPSHOTS wins over the store, and one that returns null leaves it to the store", "FSCTL.SRV_ENUMERATE_SNAPSHOTS.LIST", EnumerateCallbackAsync),
                Case(dialect, "CapabilityOff", "A store that implements previous versions without the capability gets no time: TWrp fails with STATUS_OBJECT_NAME_NOT_FOUND and the list is empty", "FEAT.TWRP.CAPABILITY", CapabilityOffAsync),
                Case(dialect, "Client", "OpenCIFS.Client lists snapshots, reads files and directories in them, and reports a missing version ([MS-SMB2] 3.2.4.3, 3.2.4.20.1)", "CLIENT.E2E.PREVIOUS_VERSIONS", ClientAsync)
            };

            if (dialect >= SmbDialect.Smb21)
            {
                cases.Add(Case(dialect, "Leases", "One lease key on a version and the live file fails with STATUS_INVALID_PARAMETER, and a write to the live file does not break a lease on a version ([MS-SMB2] 3.3.5.9.8, 3.3.5.9.11)", "FEAT.TWRP.LEASE", LeasesAsync));
                cases.Add(Case(dialect, "DurableLease", "The reconnect of a leased durable open of a version must name the version: without SMB2_CREATE_TIMEWARP_TOKEN it names another file ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12)", "FEAT.TWRP.DURABLE", DurableLeaseAsync));
            }

            return cases;
        }

        private static TestCaseDescriptor Case(SmbDialect dialect, string caseId, string displayName, string catalogId, Func<SmbDialect, CancellationToken, Task> body)
        {
            return ComplianceCase.Create(dialect, "PreviousVersions." + caseId, displayName, ComplianceCase.Ids(catalogId), token => body(dialect, token));
        }

        private static async Task OpenAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateResponse live = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                TestAssertions.True(fileSystem.SnapshotRequests.IsEmpty, "An open without the context names no snapshot.");
                ComplianceCreateResponse old = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                ComplianceCreateResponse recent = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.RecentSnapshot, token).ConfigureAwait(false);
                TestAssertions.Equal(0U, old.CreateContextsLength, "SMB2_CREATE_TIMEWARP_TOKEN has no response context ([MS-SMB2] 2.2.14.2.8).");
                TestAssertions.Equal((ulong)SnapshotInMemoryFileSystem.OldReport.Length, old.EndOfFile, "EndOfFile is the version's size.");
                TestAssertions.Equal(SnapshotInMemoryFileSystem.LiveReport, await ReadAsync(tree, live, token).ConfigureAwait(false), "The live file.");
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(tree, old, token).ConfigureAwait(false), "The first version.");
                TestAssertions.Equal(SnapshotInMemoryFileSystem.RecentReport, await ReadAsync(tree, recent, token).ConfigureAwait(false), "The second version.");
                ulong liveId = await FileIdAsync(tree, live, token).ConfigureAwait(false);
                TestAssertions.Equal(liveId, await FileIdAsync(tree, old, token).ConfigureAwait(false), "Setup: a version reports the live file's FileId.");

                ComplianceCreateResponse deleted = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.DeletedPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                TestAssertions.Equal(SnapshotInMemoryFileSystem.DeletedContent, await ReadAsync(tree, deleted, token).ConfigureAwait(false), "A file deleted since the snapshot.");
                string[] expected = new string[] { "lookup", "create" };

                for (int index = 0; index < expected.Length; index++)
                {
                    TestAssertions.True(fileSystem.SnapshotRequests.Contains(expected[index] + " " + SnapshotInMemoryFileSystem.OldSnapshot.Ticks), "The time the client sent reached " + expected[index] + ".");
                }

                await CloseAllAsync(tree, token, live, old, recent, deleted).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task DirectoryAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceMessage created = await CreateVersionAsync(tree, "docs", SnapshotInMemoryFileSystem.OldSnapshot, token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory in a snapshot");
                ComplianceCreateResponse folder = ComplianceCreateResponse.Parse(created.Body);
                ComplianceMessage listing = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(folder.PersistentFileId, folder.VolatileFileId, 12, 0, "*", 4096), 9, "QUERY_DIRECTORY in a snapshot", token).ConfigureAwait(false);
                string names = Encoding.Unicode.GetString(listing.Body, 8, listing.Body.Length - 8);
                TestAssertions.True(names.Contains("report.txt", StringComparison.Ordinal), "The version lists report.txt.");
                TestAssertions.True(names.Contains("deleted.txt", StringComparison.Ordinal), "The version lists a file deleted since.");
                TestAssertions.False(names.Contains("new.txt", StringComparison.Ordinal), "The version does not list a file created since.");
                ComplianceMessage root = await CreateVersionAsync(tree, string.Empty, SnapshotInMemoryFileSystem.OldSnapshot, token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, root, "CREATE of the share root in a snapshot");
                await CloseAllAsync(tree, token, folder, ComplianceCreateResponse.Parse(root.Body)).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task MissingAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                DateTime unknown = SnapshotInMemoryFileSystem.OldSnapshot.AddSeconds(1);
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, unknown, token).ConfigureAwait(false), dialect, "A snapshot that does not exist");
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, string.Empty, unknown, token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false), dialect, "The root of a snapshot that does not exist");
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, "nowhere\\report.txt", unknown, token).ConfigureAwait(false), dialect, "A missing parent in a snapshot that does not exist");
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, "docs\\made.txt", unknown, token, disposition: ComplianceRequests.DispositionCreate).ConfigureAwait(false), dialect, "FILE_CREATE in a snapshot that does not exist");
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.NewPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), dialect, "A name created after the snapshot");
                ComplianceAssert.Error(NtStatus.ObjectPathNotFound, await CreateVersionAsync(tree, "nowhere\\report.txt", SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), dialect, "A missing parent in the snapshot");
                ulong[] impossible = new ulong[] { 0, UInt64.MaxValue, Int64.MaxValue };

                for (int index = 0; index < impossible.Length; index++)
                {
                    byte[] data = new byte[8];
                    BinaryPrimitives.WriteUInt64LittleEndian(data, impossible[index]);
                    ComplianceMessage response = await tree.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("TWrp", data) }).ConfigureAwait(false);
                    ComplianceAssert.Error(NtStatus.ObjectNameNotFound, response, dialect, "Timestamp " + impossible[index]);
                }
            }).ConfigureAwait(false);
        }

        private static async Task MalformedAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                int[] lengths = new int[] { 0, 7, 9, 16 };

                for (int index = 0; index < lengths.Length; index++)
                {
                    ComplianceMessage response = await tree.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, contexts: new ComplianceCreateContext[] { new ComplianceCreateContext("TWrp", new byte[lengths[index]]) }).ConfigureAwait(false);
                    ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "SMB2_CREATE_TIMEWARP_TOKEN of " + lengths[index] + " bytes");
                }

                TestAssertions.True(fileSystem.SnapshotRequests.IsEmpty, "The store is not asked.");
            }).ConfigureAwait(false);
        }

        private static async Task DispositionsAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                uint[] changing = new uint[] { ComplianceRequests.DispositionCreate, ComplianceRequests.DispositionSupersede, ComplianceRequests.DispositionOverwrite, ComplianceRequests.DispositionOverwriteIf };
                string[] names = new string[] { SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.NewPath };

                for (int name = 0; name < names.Length; name++)
                {
                    for (int index = 0; index < changing.Length; index++)
                    {
                        ComplianceMessage response = await CreateVersionAsync(tree, names[name], SnapshotInMemoryFileSystem.OldSnapshot, token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, changing[index]).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.MediaWriteProtected, response, dialect, "CreateDisposition " + changing[index] + " on " + names[name]);
                    }
                }

                ComplianceAssert.Error(NtStatus.MediaWriteProtected, await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.NewPath, SnapshotInMemoryFileSystem.OldSnapshot, token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false), dialect, "FILE_OPEN_IF of a name the snapshot lacks");
                ComplianceMessage existing = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, disposition: ComplianceRequests.DispositionOpenIf).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, existing, "FILE_OPEN_IF of a name the snapshot has");
                await CloseAllAsync(tree, token, ComplianceCreateResponse.Parse(existing.Body)).ConfigureAwait(false);
                ComplianceMessage deleteOnClose = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose).ConfigureAwait(false);
                ComplianceAssert.Error(NtStatus.CannotDelete, deleteOnClose, dialect, "FILE_DELETE_ON_CLOSE on a version");
            }).ConfigureAwait(false);
        }

        private static async Task ChangesAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceMessage created = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, ComplianceRequests.GenericAll).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "A version opens with GENERIC_ALL");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                ulong persistent = open.PersistentFileId;
                ulong temporary = open.VolatileFileId;
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(persistent, temporary, 0, new byte[] { 1 }), NtStatus.MediaWriteProtected, "WRITE to a version", token).ConfigureAwait(false);
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Flush, ComplianceRequests.Flush(persistent, temporary), NtStatus.MediaWriteProtected, "FLUSH of a version", token).ConfigureAwait(false);
                Dictionary<byte, byte[]> changes = new Dictionary<byte, byte[]>
                {
                    { 4, new ComplianceWriter().U64(0).U64(0).U64(0).U64(0).U32(ComplianceRequests.AttributeNormal).U32(0).ToArray() },
                    { 10, RenameBuffer("docs\\renamed.txt") },
                    { 13, new byte[] { 1 } },
                    { 19, new byte[8] },
                    { 20, new byte[8] }
                };

                foreach (KeyValuePair<byte, byte[]> change in changes)
                {
                    await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, change.Key, persistent, temporary, change.Value), NtStatus.MediaWriteProtected, "SET_INFO class " + change.Key + " on a version", token).ConfigureAwait(false);
                }

                ComplianceMessage descriptor = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, persistent, temporary, 4096, DaclSecurityInformation), 9, "QUERY_INFO security of a version", token).ConfigureAwait(false);
                byte[] sameDescriptor = ComplianceReader.Slice(descriptor.Body, 8, (int)ComplianceReader.U32(descriptor.Body, 4, "OutputBufferLength"), "Security descriptor");
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, persistent, temporary, sameDescriptor, DaclSecurityInformation), NtStatus.MediaWriteProtected, "SET_INFO security on a version", token).ConfigureAwait(false);

                ComplianceCreateResponse live = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                byte[] copy = CopyInput(await ResumeKeyAsync(tree, live, token).ConfigureAwait(false), 4);

                // A copy that fails while writing answers with SRV_COPYCHUNK_RESPONSE, not an SMB2 ERROR ([MS-SMB2] 3.3.5.15.6).
                ComplianceMessage copied = await tree.ExchangeAsync(Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, persistent, temporary, copy, 12), token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.MediaWriteProtected, copied, "FSCTL_SRV_COPYCHUNK to a version");

                ComplianceCreateResponse readOnly = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Write, ComplianceRequests.Write(readOnly.PersistentFileId, readOnly.VolatileFileId, 0, new byte[] { 1 }), NtStatus.AccessDenied, "WRITE through an open without write access", token).ConfigureAwait(false);
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 13, readOnly.PersistentFileId, readOnly.VolatileFileId, new byte[] { 1 }), NtStatus.AccessDenied, "Disposition through an open without DELETE", token).ConfigureAwait(false);
                await CloseAllAsync(tree, token, open, live, readOnly).ConfigureAwait(false);

                ComplianceCreateResponse after = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(tree, after, token).ConfigureAwait(false), "The version is unchanged.");
                await CloseAllAsync(tree, token, after).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task MaximalAccessAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateContext query = new ComplianceCreateContext("MxAc", Array.Empty<byte>());
                ComplianceMessage created = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, ComplianceRequests.MaximumAllowed, extra: query).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "MAXIMUM_ALLOWED on a version");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                ComplianceCreateContext? maximal = open.FindContext("MxAc");
                TestAssertions.True(maximal != null, "The MxAc response context is returned.");
                uint maximalAccess = ComplianceReader.U32(maximal!.Data, 4, "MaximalAccess");
                TestAssertions.Equal(0U, maximalAccess & WriteRights, "MaximalAccess of a version has no write rights.");
                TestAssertions.True((maximalAccess & ComplianceRequests.FileReadData) != 0, "MaximalAccess of a version has FILE_READ_DATA.");
                ComplianceMessage access = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 8, open.PersistentFileId, open.VolatileFileId, 4), 9, "FileAccessInformation", token).ConfigureAwait(false);
                TestAssertions.Equal(0U, ComplianceReader.U32(access.Body, 8, "AccessFlags") & WriteRights, "MAXIMUM_ALLOWED on a version grants no write rights.");
                ComplianceMessage live = await tree.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.MaximumAllowed, disposition: ComplianceRequests.DispositionOpen, contexts: new ComplianceCreateContext[] { query }).ConfigureAwait(false);
                ComplianceCreateResponse liveOpen = ComplianceCreateResponse.Parse(live.Body);
                TestAssertions.True((ComplianceReader.U32(liveOpen.FindContext("MxAc")!.Data, 4, "MaximalAccess") & ComplianceRequests.FileWriteData) != 0, "The live file keeps its write rights.");
                await CloseAllAsync(tree, token, open, liveOpen).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task ShareModesAndLocksAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateResponse live = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, ComplianceRequests.DispositionOpen, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                ComplianceMessage exclusive = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, exclusive, "A version opens without sharing beside a live open without sharing");
                ComplianceCreateResponse old = ComplianceCreateResponse.Parse(exclusive.Body);
                ComplianceMessage other = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.RecentSnapshot, token, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, other, "Another version opens without sharing");
                ComplianceCreateResponse recent = ComplianceCreateResponse.Parse(other.Body);
                ComplianceAssert.Error(NtStatus.SharingViolation, await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), dialect, "The same version again");
                ComplianceCreateResponse[] opens = new ComplianceCreateResponse[] { live, old, recent };

                for (int index = 0; index < opens.Length; index++)
                {
                    byte[] exclusiveLock = ComplianceRequests.Lock(opens[index].PersistentFileId, opens[index].VolatileFileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 100, LockExclusiveNow) });
                    await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, exclusiveLock, 4, "An exclusive lock of the same range on open " + index, token).ConfigureAwait(false);
                }

                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(tree, old, token).ConfigureAwait(false), "The locks of the others do not block a read.");
                await CloseAllAsync(tree, token, old).ConfigureAwait(false);
                ComplianceCreateResponse first = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                ComplianceCreateResponse second = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                byte[] held = ComplianceRequests.Lock(first.PersistentFileId, first.VolatileFileId, 0, new ComplianceLockElement[] { new ComplianceLockElement(0, 100, LockExclusiveNow) });
                await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Lock, held, 4, "A lock on a version", token).ConfigureAwait(false);
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Read, ComplianceRequests.Read(second.PersistentFileId, second.VolatileFileId, 0, 10), NtStatus.FileLockConflict, "A read of the same version against its lock", token).ConfigureAwait(false);
                await CloseAllAsync(tree, token, live, recent, first, second).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task OplocksAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceMessage created = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, oplock: ComplianceRequests.OplockBatch).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "A version opened with a batch oplock");
                ComplianceCreateResponse version = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.Equal(ComplianceRequests.OplockBatch, version.OplockLevel, "The oplock is granted.");
                await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                ComplianceCreateResponse live = await peer.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                await peer.WriteAsync(live, 0, Encoding.UTF8.GetBytes("changed"), token).ConfigureAwait(false);
                await ComplianceFixtures.ExpectSuccessAsync(peer, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 13, live.PersistentFileId, live.VolatileFileId, new byte[] { 1 }), 2, "Deleting the live file", token).ConfigureAwait(false);
                await CloseAllAsync(peer, token, live).ConfigureAwait(false);
                await ExpectNothingAsync(tree.Connection, "An open, a write and a delete of the live file", token).ConfigureAwait(false);
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await peer.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false), dialect, "The live file is gone");
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(tree, version, token).ConfigureAwait(false), "The version is still there.");
                await CloseAllAsync(tree, token, version).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task NotifyAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceMessage created = await CreateVersionAsync(tree, "docs", SnapshotInMemoryFileSystem.OldSnapshot, token, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "CREATE of a directory in a snapshot");
                ComplianceCreateResponse folder = ComplianceCreateResponse.Parse(created.Body);
                await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                ulong watch = await tree.Connection.SendAsync(tree.Request(Smb2Command.ChangeNotify, ComplianceRequests.ChangeNotify(folder.PersistentFileId, folder.VolatileFileId, 1, 1024, FilterFileName)), token).ConfigureAwait(false);
                ComplianceMessage interim = await tree.Connection.ReceiveResponseAsync(watch, token, returnInterim: true).ConfigureAwait(false);
                TestAssertions.Equal((uint)NtStatus.Pending, interim.Header.Status, "The watch waits.");
                await peer.SeedFileAsync("docs\\made-live.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                await ExpectNothingAsync(tree.Connection, "A file created in the live directory", token).ConfigureAwait(false);
                await tree.CloseAsync(folder, token).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task RestoreAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateResponse version = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                ComplianceCreateResponse live = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, disposition: ComplianceRequests.DispositionOverwrite).ConfigureAwait(false);
                byte[] copy = CopyInput(await ResumeKeyAsync(tree, version, token).ConfigureAwait(false), (uint)SnapshotInMemoryFileSystem.OldReport.Length);
                await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvCopyChunk, live.PersistentFileId, live.VolatileFileId, copy, 12), 49, "FSCTL_SRV_COPYCHUNK from a version", token).ConfigureAwait(false);
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(tree, live, token).ConfigureAwait(false), "The live file has the version's content.");
                await CloseAllAsync(tree, token, version, live).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task DurableOplockAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAfterDisconnectAsync(dialect, ComplianceRequests.OplockBatch, ComplianceRequests.DurableV1Request(), null, token, async (peer, open) =>
            {
                ComplianceMessage reconnect = await CreateVersionAsync(peer, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, oplock: ComplianceRequests.OplockBatch, extra: ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId)).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, reconnect, "DHnC of a version");
                ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(reconnect.Body);
                TestAssertions.Equal(open.PersistentFileId, reclaimed.PersistentFileId, "The durable open is reclaimed.");
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(peer, reclaimed, token).ConfigureAwait(false), "The reclaimed open reads the version.");
                await ComplianceFixtures.ExpectErrorAsync(peer, Smb2Command.Flush, ComplianceRequests.Flush(reclaimed.PersistentFileId, reclaimed.VolatileFileId), NtStatus.AccessDenied, "The reclaimed open has the access it was granted", token).ConfigureAwait(false);
                ComplianceCreateResponse live = await peer.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen, shareAccess: ComplianceRequests.ShareNone).ConfigureAwait(false);
                await CloseAllAsync(peer, token, reclaimed, live).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task DurableLeaseAsync(SmbDialect dialect, CancellationToken token)
        {
            Guid leaseKey = Guid.NewGuid();
            Guid createGuid = Guid.NewGuid();
            ComplianceCreateContext lease = LeaseFor(dialect, leaseKey);
            bool v2 = dialect >= SmbDialect.Smb30;
            ComplianceCreateContext durable = v2 ? ComplianceRequests.DurableV2Request(createGuid, 60000, 0) : ComplianceRequests.DurableV1Request();
            await RunAfterDisconnectAsync(dialect, ComplianceRequests.OplockLease, durable, lease, token, async (peer, open) =>
            {
                ComplianceCreateContext reconnect = v2
                    ? ComplianceRequests.DurableV2Reconnect(open.PersistentFileId, open.VolatileFileId, createGuid, 0)
                    : ComplianceRequests.DurableV1Reconnect(open.PersistentFileId, open.VolatileFileId);
                ComplianceMessage live = await peer.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease, reconnect }).ConfigureAwait(false);
                ComplianceAssert.Error(v2 ? NtStatus.ObjectNameNotFound : NtStatus.InvalidParameter, live, dialect, "A reconnect that names the live file");
                ComplianceMessage other = await CreateVersionAsync(peer, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.RecentSnapshot, token, oplock: ComplianceRequests.OplockLease, extra: lease, second: reconnect).ConfigureAwait(false);
                ComplianceAssert.Error(v2 ? NtStatus.ObjectNameNotFound : NtStatus.InvalidParameter, other, dialect, "A reconnect that names another version");
                ComplianceMessage same = await CreateVersionAsync(peer, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, oplock: ComplianceRequests.OplockLease, extra: lease, second: reconnect).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, same, "A reconnect that names the version");
                ComplianceCreateResponse reclaimed = ComplianceCreateResponse.Parse(same.Body);
                TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, await ReadAsync(peer, reclaimed, token).ConfigureAwait(false), "The reclaimed open reads the version.");
                await CloseAllAsync(peer, token, reclaimed).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task LeasesAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateContext lease = LeaseFor(dialect, Guid.NewGuid());
                ComplianceMessage created = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, oplock: ComplianceRequests.OplockLease, extra: lease).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "A version opened with a lease");
                ComplianceCreateResponse version = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.Equal(ComplianceRequests.OplockLease, version.OplockLevel, "The lease is granted.");
                ComplianceMessage live = await tree.CreateAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen, oplock: ComplianceRequests.OplockLease, contexts: new ComplianceCreateContext[] { lease }).ConfigureAwait(false);
                ComplianceAssert.Error(NtStatus.InvalidParameter, live, dialect, "The version's lease key on the live file");
                ComplianceMessage other = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.RecentSnapshot, token, oplock: ComplianceRequests.OplockLease, extra: lease).ConfigureAwait(false);
                ComplianceAssert.Error(NtStatus.InvalidParameter, other, dialect, "The version's lease key on another version");
                await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                await peer.SeedFileAsync(SnapshotInMemoryFileSystem.ReportPath, Encoding.UTF8.GetBytes("changed"), token).ConfigureAwait(false);
                await ExpectNothingAsync(tree.Connection, "An overwrite of the live file", token).ConfigureAwait(false);
                await CloseAllAsync(tree, token, version).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task EnumerateAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                fileSystem.Listed = new DateTime[] { SnapshotInMemoryFileSystem.OldSnapshot, SnapshotInMemoryFileSystem.RecentSnapshot.AddMilliseconds(700), SnapshotInMemoryFileSystem.RecentSnapshot };
                ComplianceCreateResponse live = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                ComplianceCreateResponse version = await OpenVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false);
                ComplianceCreateResponse[] opens = new ComplianceCreateResponse[] { live, version };

                for (int index = 0; index < opens.Length; index++)
                {
                    byte[] output = await SnapshotArrayAsync(tree, opens[index], 65536, token).ConfigureAwait(false);
                    TestAssertions.Equal(2U, ComplianceReader.U32(output, 0, "NumberOfSnapShots"), "NumberOfSnapShots.");
                    TestAssertions.Equal(2U, ComplianceReader.U32(output, 4, "NumberOfSnapShotsReturned"), "NumberOfSnapShotsReturned.");
                    TestAssertions.Equal(102U, ComplianceReader.U32(output, 8, "SnapShotArraySize"), "SnapShotArraySize is two tokens with their nulls and the final null.");
                    TestAssertions.Equal("@GMT-2025.06.07-08.09.10\0@GMT-2025.01.02-03.04.05\0\0", Encoding.Unicode.GetString(output, 12, 102), "SnapShots.");
                }

                fileSystem.Listed = Array.Empty<DateTime>();
                byte[] empty = await SnapshotArrayAsync(tree, live, 65536, token).ConfigureAwait(false);
                TestAssertions.Equal(16, empty.Length, "An empty list is 16 bytes.");
                TestAssertions.Equal(0U, ComplianceReader.U32(empty, 0, "NumberOfSnapShots"), "NumberOfSnapShots of an empty list.");
                await CloseAllAsync(tree, token, live, version).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task EnumerateSmallBufferAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceCreateResponse open = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.FileReadAttributes, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                uint[] small = new uint[] { 16, 64, 113 };

                for (int index = 0; index < small.Length; index++)
                {
                    byte[] output = await SnapshotArrayAsync(tree, open, small[index], token).ConfigureAwait(false);
                    TestAssertions.Equal(16, output.Length, "The count and the size without the list, with a buffer of " + small[index] + ".");
                    TestAssertions.Equal(2U, ComplianceReader.U32(output, 0, "NumberOfSnapShots"), "NumberOfSnapShots.");
                    TestAssertions.Equal(0U, ComplianceReader.U32(output, 4, "NumberOfSnapShotsReturned"), "NumberOfSnapShotsReturned.");
                    TestAssertions.Equal(102U, ComplianceReader.U32(output, 8, "SnapShotArraySize"), "SnapShotArraySize is the size needed.");
                }

                byte[] exact = await SnapshotArrayAsync(tree, open, 114, token).ConfigureAwait(false);
                TestAssertions.Equal(2U, ComplianceReader.U32(exact, 4, "NumberOfSnapShotsReturned"), "12 bytes and SnapShotArraySize are enough.");
                await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(FsctlSrvEnumerateSnapshots, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), 15), NtStatus.InvalidParameter, "MaxOutputResponse 15", token).ConfigureAwait(false);
                await CloseAllAsync(tree, token, open).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }

        private static async Task EnumerateCallbackAsync(SmbDialect dialect, CancellationToken token)
        {
            bool answer = true;
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequestCallbacks = new OpenCifsServerRequestCallbacks
            {
                IoctlCallback = context => answer && context.Request.CtlCode == FsctlSrvEnumerateSnapshots
                    ? new OpenCifsServerIoctlCallbackResult
                    {
                        Status = NtStatus.Success,
                        Response = new Smb2IoctlResponse
                        {
                            InputBuffer = Array.Empty<byte>(),
                            OutputBuffer = new SrvSnapshotArray { NumberOfSnapshots = 1, Snapshots = new string[] { "@GMT-2020.02.02-02.02.02" } }.ToByteArray()
                        }
                    }
                    : null
            }, wrapFileSystem: _ => fileSystem).ConfigureAwait(false);
            ComplianceCreateResponse open = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
            byte[] callback = await SnapshotArrayAsync(tree, open, 65536, token).ConfigureAwait(false);
            TestAssertions.Equal(1U, ComplianceReader.U32(callback, 0, "NumberOfSnapShots"), "The callback's list is returned.");
            answer = false;
            byte[] store = await SnapshotArrayAsync(tree, open, 65536, token).ConfigureAwait(false);
            TestAssertions.Equal(2U, ComplianceReader.U32(store, 0, "NumberOfSnapShots"), "The store's list is returned when the callback does not answer.");
            await CloseAllAsync(tree, token, open).ConfigureAwait(false);
        }

        private static async Task CapabilityOffAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync(dialect, token, async (tree, fileSystem) =>
            {
                ComplianceAssert.Error(NtStatus.ObjectNameNotFound, await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token).ConfigureAwait(false), dialect, "TWrp without the capability");
                ComplianceCreateResponse open = await tree.OpenAsync(SnapshotInMemoryFileSystem.ReportPath, token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                byte[] output = await SnapshotArrayAsync(tree, open, 65536, token).ConfigureAwait(false);
                TestAssertions.Equal(0U, ComplianceReader.U32(output, 0, "NumberOfSnapShots"), "The list is empty without the capability.");
                TestAssertions.True(fileSystem.SnapshotRequests.IsEmpty, "No snapshot time reaches the store.");
                await CloseAllAsync(tree, token, open).ConfigureAwait(false);
            }, supportsPreviousVersions: false).ConfigureAwait(false);
        }

        private static async Task ClientAsync(SmbDialect dialect, CancellationToken token)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.RequireSigning = true, token, wrapFileSystem: _ => fileSystem).ConfigureAwait(false);
            await using OpenCifsClient client = new OpenCifsClientBuilder()
                .WithServer("127.0.0.1", server.Port)
                .WithDialectRange(dialect, dialect)
                .WithSigningRequired()
                .WithPreferredEncryption(false)
                .Build();
            await client.ConnectAsync(ComplianceClientSupport.Credential(), token).ConfigureAwait(false);
            await using OpenCifsShareSession share = await client.OpenShareAsync(ComplianceServer.ShareName, token).ConfigureAwait(false);
            const string Path = SnapshotInMemoryFileSystem.ReportPath;

            DateTime[] snapshots = await share.PreviousVersions.ListAsync(Path, token).ConfigureAwait(false);
            TestAssertions.Equal(2, snapshots.Length, "Two snapshots.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.RecentSnapshot, snapshots[0], "The newest first.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.OldSnapshot, snapshots[1], "The oldest last.");
            TestAssertions.Equal(DateTimeKind.Utc, snapshots[0].Kind, "Times are UTC.");
            TestAssertions.Equal(2, (await share.PreviousVersions.ListAsync(string.Empty, token).ConfigureAwait(false)).Length, "The share root lists them too.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.RecentReport, Encoding.UTF8.GetString(await share.PreviousVersions.ReadAllBytesAsync(Path, snapshots[0], token).ConfigureAwait(false)), "The second version.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, Encoding.UTF8.GetString(await share.PreviousVersions.ReadAllBytesAsync(Path, snapshots[1], token).ConfigureAwait(false)), "The first version.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.OldReport, Encoding.UTF8.GetString(await share.PreviousVersions.ReadAllBytesAsync(Path, snapshots[1].ToLocalTime(), token).ConfigureAwait(false)), "A local time is converted.");
            TestAssertions.Equal(SnapshotInMemoryFileSystem.LiveReport, Encoding.UTF8.GetString(await share.Files.ReadAllBytesAsync(Path, token).ConfigureAwait(false)), "The live file.");
            OpenCifsClientDirectoryEntry[] entries = await share.PreviousVersions.EnumerateDirectoryAsync("docs", snapshots[1], cancellationToken: token).ConfigureAwait(false);
            TestAssertions.True(entries.Any(entry => entry.FileName == "deleted.txt"), "The snapshot's directory lists a file deleted since.");
            TestAssertions.False(entries.Any(entry => entry.FileName == "new.txt"), "The snapshot's directory does not list a file created since.");
            OpenCifsClientResult<byte[]> missing = await share.PreviousVersions.TryReadAllBytesAsync(Path, snapshots[1].AddDays(1), token).ConfigureAwait(false);
            TestAssertions.False(missing.IsSuccess, "A snapshot that does not exist.");
            TestAssertions.Equal(NtStatus.ObjectNameNotFound, ((OpenCifsStatusException)missing.Exception!).Status, "The status reaches the caller.");

            OpenCifsClientConnection connection = share.AdvancedConnection;
            OpenCifsClientOpenHandle version = await connection.OpenPreviousVersionAsync(share.AdvancedTreeHandle, Path, snapshots[1], ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite, cancellationToken: token).ConfigureAwait(false);
            OpenCifsClientResult<uint> write = await connection.TryWriteAsync(version, new byte[] { 1 }, 0, token).ConfigureAwait(false);
            TestAssertions.Equal(NtStatus.MediaWriteProtected, ((OpenCifsStatusException)write.Exception!).Status, "A version cannot be written.");
            await connection.CloseAsync(version, cancellationToken: token).ConfigureAwait(false);

            DateTime[] many = new DateTime[2000];

            for (int index = 0; index < many.Length; index++)
            {
                many[index] = SnapshotInMemoryFileSystem.OldSnapshot.AddHours(index);
            }

            fileSystem.Listed = many;
            DateTime[] newest = await share.PreviousVersions.ListAsync(Path, token).ConfigureAwait(false);
            TestAssertions.Equal(1310, newest.Length, "The newest times that fit in MaxTransactSize.");
            TestAssertions.Equal(many[many.Length - 1], newest[0], "The newest is there.");
            fileSystem.Listed = Array.Empty<DateTime>();
            TestAssertions.Equal(0, (await share.PreviousVersions.ListAsync(Path, token).ConfigureAwait(false)).Length, "No snapshots.");
            TestAssertions.True(fileSystem.VersionChanges.IsEmpty, "The server asked the store to change a version: " + string.Join(", ", fileSystem.VersionChanges));
        }

        private static async Task RunAsync(SmbDialect dialect, CancellationToken token, Func<ComplianceTreeContext, SnapshotInMemoryFileSystem, Task> body, bool supportsPreviousVersions = true)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            fileSystem.Capabilities.SupportsPreviousVersions = supportsPreviousVersions;
            await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: _ => fileSystem).ConfigureAwait(false);
            await body(tree, fileSystem).ConfigureAwait(false);
            TestAssertions.True(fileSystem.VersionChanges.IsEmpty, "The server asked the store to change a version: " + string.Join(", ", fileSystem.VersionChanges));
        }

        private static async Task RunAfterDisconnectAsync(SmbDialect dialect, byte oplock, ComplianceCreateContext durable, ComplianceCreateContext? lease, CancellationToken token, Func<ComplianceTreeContext, ComplianceCreateResponse, Task> afterDisconnect)
        {
            SnapshotInMemoryFileSystem fileSystem = await SnapshotInMemoryFileSystem.CreateAsync(token).ConfigureAwait(false);
            ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: _ => fileSystem).ConfigureAwait(false);

            try
            {
                Guid clientGuid = tree.Connection.ClientGuid;
                ComplianceMessage created = await CreateVersionAsync(tree, SnapshotInMemoryFileSystem.ReportPath, SnapshotInMemoryFileSystem.OldSnapshot, token, oplock: oplock, extra: durable, second: lease).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, created, "Durable CREATE of a version");
                ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                TestAssertions.True(open.FindContext("DHnQ") != null || open.FindContext("DH2Q") != null, "Durable handle granted.");
                await tree.Connection.DisposeAsync().ConfigureAwait(false);
                await Task.Delay(200, token).ConfigureAwait(false);
                await using ComplianceTreeContext peer = await tree.OpenPeerAsync(token, clientGuid).ConfigureAwait(false);
                await afterDisconnect(peer, open).ConfigureAwait(false);
            }
            finally
            {
                await tree.Server.DisposeAsync().ConfigureAwait(false);
            }
        }

        private static ComplianceCreateContext Timewarp(DateTime snapshot)
        {
            byte[] data = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(data, snapshot.ToFileTimeUtc());
            return new ComplianceCreateContext("TWrp", data);
        }

        private static ComplianceCreateContext LeaseFor(SmbDialect dialect, Guid leaseKey)
        {
            return dialect == SmbDialect.Smb21
                ? ComplianceRequests.LeaseV1(leaseKey, LeaseRead | LeaseHandle | LeaseWrite)
                : ComplianceRequests.LeaseV2(leaseKey, LeaseRead | LeaseHandle | LeaseWrite, Guid.Empty, 0, 0);
        }

        private static Task<ComplianceMessage> CreateVersionAsync(
            ComplianceTreeContext tree,
            string name,
            DateTime snapshot,
            CancellationToken token,
            uint desiredAccess = ComplianceRequests.GenericRead,
            uint disposition = ComplianceRequests.DispositionOpen,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            uint shareAccess = ComplianceRequests.ShareAll,
            byte oplock = ComplianceRequests.OplockNone,
            ComplianceCreateContext? extra = null,
            ComplianceCreateContext? second = null)
        {
            List<ComplianceCreateContext> contexts = new List<ComplianceCreateContext> { Timewarp(snapshot) };

            if (extra != null)
            {
                contexts.Add(extra);
            }

            if (second != null)
            {
                contexts.Add(second);
            }

            return tree.CreateAsync(name, token, desiredAccess, shareAccess, disposition, options, oplock, contexts);
        }

        private static async Task<ComplianceCreateResponse> OpenVersionAsync(ComplianceTreeContext tree, string name, DateTime snapshot, CancellationToken token)
        {
            ComplianceMessage created = await CreateVersionAsync(tree, name, snapshot, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, created, "CREATE of '" + name + "' in the snapshot of " + snapshot.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
            return ComplianceCreateResponse.Parse(created.Body);
        }

        private static async Task CloseAllAsync(ComplianceTreeContext tree, CancellationToken token, params ComplianceCreateResponse[] opens)
        {
            for (int index = 0; index < opens.Length; index++)
            {
                ComplianceAssert.Status(NtStatus.Success, await tree.CloseAsync(opens[index], token).ConfigureAwait(false), "CLOSE");
            }
        }

        private static async Task<string> ReadAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, 4096), 17, "READ", token).ConfigureAwait(false);
            int offset = response.Body[2] - ComplianceHeader.Size;
            return Encoding.UTF8.GetString(ComplianceReader.Slice(response.Body, offset, (int)ComplianceReader.U32(response.Body, 4, "DataLength"), "Data"));
        }

        private static async Task<ulong> FileIdAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 6, open.PersistentFileId, open.VolatileFileId, 8), 9, "FileInternalInformation", token).ConfigureAwait(false);
            return ComplianceReader.U64(response.Body, 8, "IndexNumber");
        }

        private static async Task<byte[]> SnapshotArrayAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, uint maxOutputResponse, CancellationToken token)
        {
            return await IoctlOutputAsync(tree, open, FsctlSrvEnumerateSnapshots, maxOutputResponse, "FSCTL_SRV_ENUMERATE_SNAPSHOTS", token).ConfigureAwait(false);
        }

        private static async Task<byte[]> ResumeKeyAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, CancellationToken token)
        {
            byte[] output = await IoctlOutputAsync(tree, open, FsctlSrvRequestResumeKey, 32, "FSCTL_SRV_REQUEST_RESUME_KEY", token).ConfigureAwait(false);
            return output.AsSpan(0, 24).ToArray();
        }

        private static async Task<byte[]> IoctlOutputAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, uint ctlCode, uint maxOutputResponse, string because, CancellationToken token)
        {
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Ioctl, ComplianceRequests.Ioctl(ctlCode, open.PersistentFileId, open.VolatileFileId, Array.Empty<byte>(), maxOutputResponse), 49, because, token).ConfigureAwait(false);
            int offset = (int)ComplianceReader.U32(response.Body, 32, "OutputOffset") - ComplianceHeader.Size;
            return ComplianceReader.Slice(response.Body, offset, (int)ComplianceReader.U32(response.Body, 36, "OutputCount"), "Output");
        }

        private static byte[] CopyInput(byte[] sourceKey, uint length)
        {
            return new ComplianceWriter().Bytes(sourceKey).U32(1).U32(0).U64(0).U64(0).U32(length).U32(0).ToArray();
        }

        private static byte[] RenameBuffer(string target)
        {
            byte[] name = Encoding.Unicode.GetBytes(target);
            return new ComplianceWriter().U8(0).Zeros(7).U64(0).U32((uint)name.Length).Bytes(name).ToArray();
        }

        private static async Task ExpectNothingAsync(ComplianceConnection connection, string because, CancellationToken token)
        {
            ComplianceFrame? frame;

            try
            {
                frame = await connection.TryReceiveFrameAsync(token, NoMessageWindow).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return;
            }

            TestAssertions.True(frame == null, because + ": the server sends nothing to the holder of the version" + (frame != null && frame.Messages[0].Header.MessageId == UnsolicitedMessageId ? ", but a break arrived." : "."));
        }
    }
}
