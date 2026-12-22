namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using FileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// The operations every client compliance lane drives through <see cref="OpenCifsClientConnection" />: tree
    /// connect, create, write and read (multi-credit on SMB 2.1 and later), query and set info, lock and unlock, flush,
    /// related compounds, query directory, change notify cancelled with SMB2 CANCEL, rename, delete, an oplock or lease
    /// open, a durable open, echo and tree disconnect. Each step checks the server's answer, so the same sequence is the
    /// end-to-end check against the in-process server and Samba and the traffic the wire checks inspect.
    /// </summary>
    internal static class ComplianceClientWorkload
    {
        internal const uint GenericReadWrite = 0xC0000000U;
        internal const uint GenericRead = 0x80000000U;
        internal const uint Delete = 0x00010000U;
        internal const uint DirectoryAccess = 0x00100081U;
        internal const uint LargeTransferLength = (3 * 65536) + 17;

        internal static async Task RunAsync(OpenCifsClientConnection client, SmbDialect dialect, string shareName, CancellationToken token)
        {
            string prefix = "cw" + Guid.NewGuid().ToString("N").Substring(0, 8);
            OpenCifsClientTreeHandle tree = await client.TreeConnectAsync(shareName, token).ConfigureAwait(false);

            // CREATE, WRITE, READ ([MS-SMB2] 3.2.4.3, 3.2.4.7, 3.2.4.6). On 2.1 and later the large transfer needs a
            // multi-credit request ([MS-SMB2] 3.2.4.1.5).
            string dataName = prefix + "-data.bin";
            OpenCifsClientOpenHandle file = await client.OpenAsync(tree, dataName, desiredAccess: GenericReadWrite, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token).ConfigureAwait(false);
            uint transferLength = dialect >= SmbDialect.Smb21 ? LargeTransferLength : 65536U;
            transferLength = Math.Min(transferLength, Math.Min(client.Session.NegotiatedMaxWriteSize, client.Session.NegotiatedMaxReadSize));
            byte[] payload = Pattern((int)transferLength);
            uint written = await client.WriteAsync(file, payload, 0, token).ConfigureAwait(false);
            TestAssertions.Equal(transferLength, written, "WRITE must report every byte written.");
            byte[] readBack = await client.ReadAsync(file, transferLength, 0, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.SequenceEqual(payload, readBack, "READ must return the bytes WRITE stored.");
            byte[] small = Encoding.ASCII.GetBytes("client compliance");
            await client.WriteAsync(file, small, 7, token).ConfigureAwait(false);

            // QUERY_INFO and SET_INFO ([MS-SMB2] 3.2.4.12, 3.2.4.13).
            byte[] standard = await client.QueryInfoAsync(file, FileInformationClass.StandardInformation, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.True(standard.Length >= 24, "FileStandardInformation is 24 bytes ([MS-FSCC] 2.4.47).");
            TestAssertions.Equal((ulong)transferLength, BitConverter.ToUInt64(standard, 8), "EndOfFile after the write.");
            await client.SetEndOfFileAsync(file, 4096, token).ConfigureAwait(false);
            standard = await client.QueryInfoAsync(file, FileInformationClass.StandardInformation, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.Equal(4096UL, BitConverter.ToUInt64(standard, 8), "EndOfFile after SET_INFO FileEndOfFileInformation.");

            // LOCK and unlock ([MS-SMB2] 3.2.4.19), then FLUSH and CLOSE.
            await client.LockAsync(file, new[] { new Smb2LockElement { Offset = 0, Length = 128, Flags = Smb2LockFlags.ExclusiveLock | Smb2LockFlags.FailImmediately } }, token).ConfigureAwait(false);
            await client.LockAsync(file, new[] { new Smb2LockElement { Offset = 0, Length = 128, Flags = Smb2LockFlags.Unlock } }, token).ConfigureAwait(false);
            await client.FlushAsync(file, token).ConfigureAwait(false);
            await client.CloseAsync(file, cancellationToken: token).ConfigureAwait(false);

            // Related compounds ([MS-SMB2] 3.2.4.1.4).
            string compoundName = prefix + "-compound.txt";
            byte[] compoundData = Encoding.ASCII.GetBytes("related compound payload");
            uint compoundWritten = await client.CompoundCreateWriteFlushCloseAsync(tree, compoundName, compoundData, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.Equal((uint)compoundData.Length, compoundWritten, "The compound WRITE must report every byte.");
            byte[] compoundRead = await client.CompoundOpenReadCloseAsync(tree, compoundName, (uint)compoundData.Length, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.SequenceEqual(compoundData, compoundRead, "The compound READ must return the compound WRITE's bytes.");
            byte[] compoundInfo = await client.CompoundCreateQueryInfoCloseAsync(tree, compoundName, FileInformationClass.StandardInformation, desiredAccess: GenericRead, cancellationToken: token).ConfigureAwait(false);
            TestAssertions.Equal((ulong)compoundData.Length, BitConverter.ToUInt64(compoundInfo, 8), "The compound QUERY_INFO must see the compound WRITE.");

            // QUERY_DIRECTORY ([MS-SMB2] 3.2.4.17) and CHANGE_NOTIFY cancelled by the application, which the client
            // turns into SMB2 CANCEL ([MS-SMB2] 3.2.4.18, 3.2.4.24).
            OpenCifsClientOpenHandle root = await client.OpenAsync(tree, string.Empty, desiredAccess: DirectoryAccess, fileAttributes: FileAttributes.Directory, createDisposition: Smb2CreateDisposition.Open, createOptions: Smb2CreateOptions.DirectoryFile, cancellationToken: token).ConfigureAwait(false);
            byte[] listing = await client.QueryDirectoryAsync(root, FileInformationClass.BothDirectoryInformation, 65536, prefix + "*", cancellationToken: token).ConfigureAwait(false);
            string listingText = Encoding.Unicode.GetString(listing);
            TestAssertions.True(listingText.Contains(dataName, StringComparison.Ordinal) && listingText.Contains(compoundName, StringComparison.Ordinal), "QUERY_DIRECTORY must list both files.");

            using (CancellationTokenSource notifyCancel = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                notifyCancel.CancelAfter(TimeSpan.FromMilliseconds(750));

                try
                {
                    FileNotifyInformation[] changes = await client.ChangeNotifyAsync(root, FileNotifyChangeFilter.FileName, cancellationToken: notifyCancel.Token).ConfigureAwait(false);
                    TestAssertions.True(changes.Length == 0, "Nothing changed, so the cancelled CHANGE_NOTIFY reports no changes.");
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                {
                }
                catch (OpenCifsStatusException exception) when (exception.Status == NtStatus.Cancelled)
                {
                }
            }

            await client.CloseAsync(root, cancellationToken: token).ConfigureAwait(false);

            // Rename and delete ([MS-SMB2] 3.2.4.13 FileRenameInformation, FileDispositionInformation).
            string renamed = prefix + "-renamed.txt";
            OpenCifsClientOpenHandle renameHandle = await client.OpenAsync(tree, compoundName, desiredAccess: Delete | GenericRead, createDisposition: Smb2CreateDisposition.Open, cancellationToken: token).ConfigureAwait(false);
            await client.SetRenameAsync(renameHandle, renamed, cancellationToken: token).ConfigureAwait(false);
            await client.CloseAsync(renameHandle, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(client, tree, renamed, token).ConfigureAwait(false);

            // Caching: a batch oplock on 2.0.2, a lease on 2.1 and later ([MS-SMB2] 3.2.4.3.8), together with a durable
            // handle request ([MS-SMB2] 3.2.4.3.5).
            string cachedName = prefix + "-cached.txt";
            OpenCifsClientOpenHandle cached = dialect == SmbDialect.Smb2002
                ? await client.OpenAsync(tree, cachedName, desiredAccess: GenericReadWrite, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Batch, requestDurableHandle: true).ConfigureAwait(false)
                : await client.OpenAsync(tree, cachedName, desiredAccess: GenericReadWrite, createDisposition: Smb2CreateDisposition.OverwriteIf, cancellationToken: token, requestedOplockLevel: Smb2OplockLevel.Lease, requestDurableHandle: true, requestedLeaseState: Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching).ConfigureAwait(false);
            await client.CloseAsync(cached, cancellationToken: token).ConfigureAwait(false);
            await DeleteAsync(client, tree, cachedName, token).ConfigureAwait(false);
            await DeleteAsync(client, tree, dataName, token).ConfigureAwait(false);

            await client.EchoAsync(token).ConfigureAwait(false);
            await client.TreeDisconnectAsync(tree, token).ConfigureAwait(false);
        }

        internal static async Task DeleteAsync(OpenCifsClientConnection client, OpenCifsClientTreeHandle tree, string path, CancellationToken token)
        {
            OpenCifsClientOpenHandle handle = await client.OpenAsync(tree, path, desiredAccess: Delete | GenericRead, createDisposition: Smb2CreateDisposition.Open, cancellationToken: token).ConfigureAwait(false);
            await client.SetDeletePendingAsync(handle, true, token).ConfigureAwait(false);
            await client.CloseAsync(handle, cancellationToken: token).ConfigureAwait(false);
        }

        internal static byte[] Pattern(int length)
        {
            byte[] value = new byte[length];

            for (int index = 0; index < length; index++)
            {
                value[index] = (byte)((index * 31) + (index >> 8));
            }

            return value;
        }
    }
}
