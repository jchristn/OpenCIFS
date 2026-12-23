namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;

    /// <summary>
    /// Wire helpers shared by the path containment and handle isolation suites: a server over a local share, and the
    /// requests the cases send with names, FileIds, TreeIds and SessionIds of their choosing.
    /// </summary>
    internal static class HardeningPathSupport
    {
        internal const byte InfoTypeFile = 1;
        internal const byte FileBasicInformationClass = 4;
        internal const byte FileRenameInformationClass = 10;
        internal const byte FileLinkInformationClass = 11;
        internal const byte FileDispositionInformationClass = 13;
        internal const byte FileAllocationInformationClass = 19;
        internal const byte FileEndOfFileInformationClass = 20;
        internal const byte FileStandardInformationClass = 5;
        internal const byte FileNamesInformationClass = 12;
        internal const byte QueryDirectoryRestartScans = 0x01;

        // [MS-FSCC] 2.1.5: "A pathname MUST be no more than 32,760 characters in length."
        internal const int MaximumPathNameLength = 32760;

        /// <summary>
        /// A server whose share is an <see cref="OpenCifsServerLocalFileSystem" /> rooted at
        /// <paramref name="rootPath" />, one SMB 3.1.1 connection, a session and a tree connect.
        /// </summary>
        internal static Task<ComplianceTreeContext> OpenLocalAsync(string rootPath, CancellationToken token, Action<OpenCifsServerOptions>? configure = null)
        {
            return ComplianceTreeContext.OpenAsync(SmbDialect.Smb311, token, configure, null, _ => new OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing: false));
        }

        internal static async Task<byte[]> ReadAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, uint length, CancellationToken token)
        {
            ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.Read, ComplianceRequests.Read(open.PersistentFileId, open.VolatileFileId, 0, length), token).ConfigureAwait(false);

            if (response.Status == NtStatus.EndOfFile)
            {
                return Array.Empty<byte>();
            }

            ComplianceAssert.Status(NtStatus.Success, response, "READ");
            byte dataOffset = ComplianceReader.U8(response.Body, 2, "DataOffset");
            uint dataLength = ComplianceReader.U32(response.Body, 4, "DataLength");
            return ComplianceReader.Slice(response.Body, dataOffset - ComplianceHeader.Size, (int)dataLength, "Data");
        }

        /// <summary>
        /// Every name QUERY_DIRECTORY (FileNamesInformation, pattern <c>*</c>) returns for an open directory, "." and
        /// ".." excluded.
        /// </summary>
        internal static async Task<List<string>> ListAsync(ComplianceTreeContext tree, ComplianceCreateResponse directory, CancellationToken token)
        {
            List<string> names = new List<string>();
            byte flags = QueryDirectoryRestartScans;

            while (true)
            {
                ComplianceMessage response = await tree.ExchangeAsync(Smb2Command.QueryDirectory, ComplianceRequests.QueryDirectory(directory.PersistentFileId, directory.VolatileFileId, FileNamesInformationClass, flags, "*", 65536), token).ConfigureAwait(false);
                flags = 0;

                if (response.Status == NtStatus.NoMoreFiles)
                {
                    return names;
                }

                ComplianceAssert.Status(NtStatus.Success, response, "QUERY_DIRECTORY");
                uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");
                byte[] buffer = ComplianceReader.Slice(response.Body, 8, (int)length, "Buffer");
                int offset = 0;

                while (offset < buffer.Length)
                {
                    uint next = ComplianceReader.U32(buffer, offset, "NextEntryOffset");
                    uint nameLength = ComplianceReader.U32(buffer, offset + 8, "FileNameLength");
                    string name = ComplianceReader.Utf16(buffer, offset + 12, (int)nameLength, "FileName");

                    if (name != "." && name != "..")
                    {
                        names.Add(name);
                    }

                    if (next == 0)
                    {
                        break;
                    }

                    offset += (int)next;
                }
            }
        }

        /// <summary>
        /// FILE_RENAME_INFORMATION_TYPE_2 or FILE_LINK_INFORMATION_TYPE_2 ([MS-FSCC] 2.4.42.2, 2.4.27.2): the two share
        /// a layout.
        /// </summary>
        internal static byte[] RenameBuffer(string fileName, bool replaceIfExists, ulong rootDirectory = 0)
        {
            byte[] name = Encoding.Unicode.GetBytes(fileName);
            byte[] buffer = new byte[20 + Math.Max(name.Length, 2)];
            buffer[0] = replaceIfExists ? (byte)1 : (byte)0;
            BitConverter.GetBytes(rootDirectory).CopyTo(buffer, 8);
            BitConverter.GetBytes((uint)name.Length).CopyTo(buffer, 16);
            name.CopyTo(buffer, 20);
            return buffer;
        }

        internal static Task<ComplianceMessage> SetInfoAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, byte informationClass, byte[] buffer, CancellationToken token)
        {
            return tree.ExchangeAsync(Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoTypeFile, informationClass, open.PersistentFileId, open.VolatileFileId, buffer), token);
        }

        internal static void NotSuccess(ComplianceMessage response, string because)
        {
            TestAssertions.True(response.Status != NtStatus.Success, because + " (got " + response.Status + ").");
        }
    }
}
