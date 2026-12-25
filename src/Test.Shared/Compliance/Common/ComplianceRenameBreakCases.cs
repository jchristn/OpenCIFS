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
    /// The breaks a rename makes before it gives up on its target or its destination directory ([MS-FSA] 2.1.5.15.12):
    /// a replacing rename breaks the target's oplocks as for SET_INFORMATION with FileEndOfFileInformation and fails with
    /// STATUS_ACCESS_DENIED only when there was nothing to break or the target is still open; a sharing conflict on the
    /// destination directory breaks the directory's handle caching first (OPEN_BREAK_H, 2.1.5.1.2).
    /// </summary>
    internal static class ComplianceRenameBreakCases
    {
        private const ulong UnsolicitedMessageId = UInt64.MaxValue;
        private const byte InfoTypeFile = 0x01;
        private const byte FileRenameInformation = 10;
        private const uint LeaseRead = 0x01;
        private const uint LeaseHandle = 0x02;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            cases.Add(ComplianceCase.Create(dialect, "Rename.TargetOplockIsBrokenFirst", "A rename with ReplaceIfExists onto a file held with a batch oplock breaks the oplock, and replaces the file once the holder closes it; onto a file open without an oplock it fails with STATUS_ACCESS_DENIED ([MS-FSA] 2.1.5.15.12, 2.1.4.12)",
                ComplianceCase.Ids("FEAT.RENAME.TARGET_BREAK"),
                async token =>
                {
                    await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    await using ComplianceTreeContext holder = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                    await tree.SeedFileAsync("rename-source.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                    await tree.SeedFileAsync("rename-target.txt", new byte[] { 2 }, token).ConfigureAwait(false);
                    ComplianceCreateResponse source = await tree.OpenAsync("rename-source.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);

                    // Without an oplock there is nothing to break, so the rename fails at once.
                    ComplianceCreateResponse plain = await holder.OpenAsync("rename-target.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                    await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, RenameRequest(source, "rename-target.txt"), NtStatus.AccessDenied, "Rename onto a file open without an oplock", token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, await holder.CloseAsync(plain, token).ConfigureAwait(false), "CLOSE of the plain open");

                    ComplianceMessage held = await holder.CreateAsync("rename-target.txt", token, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionNonDirectoryFile, ComplianceRequests.OplockBatch).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, held, "CREATE of the target with a batch oplock");
                    ComplianceCreateResponse target = ComplianceCreateResponse.Parse(held.Body);
                    TestAssertions.Equal(ComplianceRequests.OplockBatch, target.OplockLevel, "The batch oplock is granted.");

                    ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.SetInfo, RenameRequest(source, "rename-target.txt")), token).ConfigureAwait(false);
                    ComplianceMessage notification = await ReceiveUnsolicitedAsync(holder.Connection, token).ConfigureAwait(false);
                    ComplianceAssert.StructureSize(24, notification, "Oplock Break Notification");
                    TestAssertions.Equal(target.PersistentFileId, ComplianceReader.U64(notification.Body, 8, "FileId.Persistent"), "The break names the target's open.");
                    ComplianceAssert.Status(NtStatus.Success, await holder.CloseAsync(target, token).ConfigureAwait(false), "The holder closes the target instead of acknowledging");
                    ComplianceMessage renamed = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, renamed, "The rename replaces the target once its open is gone");
                    await tree.CloseAsync(source, token).ConfigureAwait(false);
                }));

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(dialect, "Rename.DestinationDirectoryHandleBreak", "A rename into a directory held open with DELETE access and a read-handle lease breaks the lease's handle caching, and succeeds once the holder closes the directory ([MS-FSA] 2.1.5.15.12 <185>, 2.1.5.1.2 OPEN_BREAK_H)",
                    ComplianceCase.Ids("FEAT.RENAME.DEST_DIR_BREAK"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        await using ComplianceTreeContext holder = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceCreateResponse made = await tree.OpenDirectoryAsync("rename-dst", token, ComplianceRequests.DispositionCreate).ConfigureAwait(false);
                        await tree.CloseAsync(made, token).ConfigureAwait(false);
                        await tree.SeedFileAsync("rename-moving.txt", new byte[] { 1 }, token).ConfigureAwait(false);
                        ComplianceCreateResponse moving = await tree.OpenAsync("rename-moving.txt", token, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        Guid key = Guid.NewGuid();
                        ComplianceMessage held = await holder.CreateAsync("rename-dst", token, ComplianceRequests.GenericRead | ComplianceRequests.Delete, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpen, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.OplockLease, new ComplianceCreateContext[] { ComplianceRequests.LeaseV2(key, LeaseRead | LeaseHandle, Guid.Empty) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, held, "CREATE of the destination directory with DELETE access and a read-handle lease");
                        ComplianceCreateResponse directory = ComplianceCreateResponse.Parse(held.Body);

                        ulong messageId = await tree.Connection.SendAsync(tree.Request(Smb2Command.SetInfo, RenameRequest(moving, "rename-dst\\moved.txt")), token).ConfigureAwait(false);
                        ComplianceMessage notification = await ReceiveUnsolicitedAsync(holder.Connection, token).ConfigureAwait(false);
                        ComplianceAssert.StructureSize(44, notification, "Lease Break Notification");
                        TestAssertions.Equal(key, new Guid(notification.Body.AsSpan(8, 16)), "The break names the directory lease.");
                        TestAssertions.Equal(LeaseRead, ComplianceReader.U32(notification.Body, 28, "NewLeaseState"), "Handle caching is broken.");
                        ComplianceAssert.Status(NtStatus.Success, await holder.CloseAsync(directory, token).ConfigureAwait(false), "The holder closes the directory instead of acknowledging");
                        ComplianceMessage renamed = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, renamed, "The rename succeeds once the conflicting open is gone");
                        await tree.CloseAsync(moving, token).ConfigureAwait(false);
                    }));
            }

            return cases;
        }

        private static byte[] RenameRequest(ComplianceCreateResponse open, string target)
        {
            byte[] name = new ComplianceWriter().Utf16(target).ToArray();
            byte[] buffer = new ComplianceWriter().U8(1).Zeros(7).U64(0).U32((uint)name.Length).Bytes(name).ToArray();
            return ComplianceRequests.SetInfo(InfoTypeFile, FileRenameInformation, open.PersistentFileId, open.VolatileFileId, buffer);
        }

        private static async Task<ComplianceMessage> ReceiveUnsolicitedAsync(ComplianceConnection connection, CancellationToken token)
        {
            while (true)
            {
                ComplianceFrame frame = await connection.ReceiveFrameAsync(token).ConfigureAwait(false);

                for (int index = 0; index < frame.Messages.Count; index++)
                {
                    if (frame.Messages[index].Header.MessageId == UnsolicitedMessageId)
                    {
                        return frame.Messages[index];
                    }
                }
            }
        }
    }
}
