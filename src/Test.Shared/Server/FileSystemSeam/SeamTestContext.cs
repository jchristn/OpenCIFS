namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.IO;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// An authenticated tree on an in-process host whose share uses the current <see cref="ServerTestBackend" />. All
    /// setup and checks go through SMB2 requests, so cases run unchanged on the local-disk and in-memory file systems.
    /// </summary>
    internal sealed class SeamTestContext : IDisposable
    {
        internal const uint GenericRead = 0x80000000U;
        internal const uint GenericWrite = 0x40000000U;
        internal const uint GenericAll = 0x10000000U;
        internal const uint MaximumAllowed = 0x02000000U;
        internal const uint Delete = 0x00010000U;
        internal const uint ReadAttributes = 0x00000080U;
        internal const uint WriteAttributes = 0x00000100U;
        internal const uint ReadData = 0x00000001U;
        internal const uint WriteData = 0x00000002U;
        internal const uint ShareAll = 0x00000007U;

        internal SeamTestContext(string prefix)
        {
            SharePath = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(SharePath);
            Host = ServerTestSupport.CreateServerHost(SharePath);
            AuthenticatedTreeContext tree = ServerTestSupport.AuthenticateAndConnectTree(Host);
            SessionId = tree.SessionId;
            TreeId = tree.TreeId;
        }

        internal string SharePath { get; }

        internal OpenCifsServerHost Host { get; }

        internal ulong SessionId { get; }

        internal uint TreeId { get; }

        internal OpenCifsServerOperationResult<Smb2CreateResponse> Create(
            string path,
            Smb2CreateDisposition disposition,
            uint desiredAccess = 0xC0010000U,
            uint shareAccess = ShareAll,
            Smb2CreateOptions createOptions = Smb2CreateOptions.NonDirectoryFile,
            ProtocolFileAttributes fileAttributes = ProtocolFileAttributes.Normal)
        {
            return Host.HandleCreate(SessionId, TreeId, new Smb2CreateRequest
            {
                RequestedOplockLevel = Smb2OplockLevel.None,
                ImpersonationLevel = Smb2ImpersonationLevel.Impersonation,
                DesiredAccess = desiredAccess,
                FileAttributes = fileAttributes,
                ShareAccess = shareAccess,
                CreateDisposition = disposition,
                CreateOptions = createOptions,
                Name = path,
                CreateContexts = Array.Empty<byte>()
            });
        }

        internal Smb2CreateResponse Open(string path, Smb2CreateDisposition disposition, uint desiredAccess = 0xC0010000U, Smb2CreateOptions createOptions = Smb2CreateOptions.NonDirectoryFile)
        {
            OpenCifsServerOperationResult<Smb2CreateResponse> result = Create(path, disposition, desiredAccess, ShareAll, createOptions);
            TestAssertions.Equal(NtStatus.Success, result.Status, "Expected the open of '" + path + "' to succeed.");
            return result.Response;
        }

        internal Smb2CreateResponse OpenDirectory(string path, Smb2CreateDisposition disposition = Smb2CreateDisposition.Open, uint desiredAccess = 0x80010080U)
        {
            return Open(path, disposition, desiredAccess, Smb2CreateOptions.DirectoryFile);
        }

        internal NtStatus Close(Smb2CreateResponse open)
        {
            return Host.HandleClose(SessionId, TreeId, new Smb2CloseRequest
            {
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId
            }).Status;
        }

        internal NtStatus Write(Smb2CreateResponse open, long offset, byte[] data)
        {
            return Host.HandleWrite(SessionId, TreeId, new Smb2WriteRequest
            {
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                Offset = (ulong)offset,
                DataBuffer = data
            }).Status;
        }

        internal byte[] Read(Smb2CreateResponse open, long offset, int length)
        {
            OpenCifsServerOperationResult<Smb2ReadResponse> result = Host.HandleRead(SessionId, TreeId, new Smb2ReadRequest
            {
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                Offset = (ulong)offset,
                Length = (uint)length
            });

            if (result.Status == NtStatus.EndOfFile)
            {
                return Array.Empty<byte>();
            }

            TestAssertions.Equal(NtStatus.Success, result.Status, "Expected the read to succeed.");
            return result.Response.DataBuffer;
        }

        internal void WriteFile(string path, string content)
        {
            Smb2CreateResponse open = Open(path, Smb2CreateDisposition.OverwriteIf);
            TestAssertions.Equal(NtStatus.Success, Write(open, 0, Encoding.UTF8.GetBytes(content)), "Expected the seed write to succeed.");
            TestAssertions.Equal(NtStatus.Success, Close(open), "Expected the seed open to close.");
        }

        internal string ReadFile(string path)
        {
            Smb2CreateResponse open = Open(path, Smb2CreateDisposition.Open, GenericRead);

            try
            {
                return Encoding.UTF8.GetString(Read(open, 0, 65536));
            }
            finally
            {
                Close(open);
            }
        }

        internal void CreateDirectory(string path)
        {
            Smb2CreateResponse open = OpenDirectory(path, Smb2CreateDisposition.Create);
            Close(open);
        }

        internal bool Exists(string path)
        {
            OpenCifsServerOperationResult<Smb2CreateResponse> result = Create(path, Smb2CreateDisposition.Open, ReadAttributes, ShareAll, Smb2CreateOptions.None);

            if (result.Status == NtStatus.Success)
            {
                Close(result.Response);
                return true;
            }

            return false;
        }

        internal OpenCifsServerOperationResult<Smb2QueryInfoResponse> QueryFile(Smb2CreateResponse open, FileInformationClass informationClass, uint outputBufferLength = 4096)
        {
            return Host.HandleQueryInfo(SessionId, TreeId, new Smb2QueryInfoRequest
            {
                InfoType = Smb2InfoType.File,
                FileInfoClass = informationClass,
                OutputBufferLength = outputBufferLength,
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                InputBuffer = Array.Empty<byte>()
            });
        }

        internal byte[] QueryFileBuffer(Smb2CreateResponse open, FileInformationClass informationClass)
        {
            OpenCifsServerOperationResult<Smb2QueryInfoResponse> result = QueryFile(open, informationClass);
            TestAssertions.Equal(NtStatus.Success, result.Status, "Expected the " + informationClass + " query to succeed.");
            return result.Response.OutputBuffer;
        }

        internal byte[] QueryFileSystemBuffer(Smb2CreateResponse open, FileSystemInformationClass informationClass)
        {
            OpenCifsServerOperationResult<Smb2QueryInfoResponse> result = Host.HandleQueryInfo(SessionId, TreeId, new Smb2QueryInfoRequest
            {
                InfoType = Smb2InfoType.FileSystem,
                FileInfoClass = (FileInformationClass)(byte)informationClass,
                OutputBufferLength = 4096,
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                InputBuffer = Array.Empty<byte>()
            });
            TestAssertions.Equal(NtStatus.Success, result.Status, "Expected the " + informationClass + " query to succeed.");
            return result.Response.OutputBuffer;
        }

        internal ulong GetFileId(Smb2CreateResponse open)
        {
            return FileInternalInformation.ReadFrom(QueryFileBuffer(open, FileInformationClass.InternalInformation)).IndexNumber;
        }

        internal FileStandardInformation GetStandard(Smb2CreateResponse open)
        {
            return FileStandardInformation.ReadFrom(QueryFileBuffer(open, FileInformationClass.StandardInformation));
        }

        internal FileBasicInformation GetBasic(Smb2CreateResponse open)
        {
            return FileBasicInformation.ReadFrom(QueryFileBuffer(open, FileInformationClass.BasicInformation));
        }

        internal NtStatus SetFile(Smb2CreateResponse open, FileInformationClass informationClass, byte[] buffer)
        {
            return Host.HandleSetInfo(SessionId, TreeId, new Smb2SetInfoRequest
            {
                InfoType = Smb2InfoType.File,
                FileInfoClass = informationClass,
                PersistentFileId = open.PersistentFileId,
                VolatileFileId = open.VolatileFileId,
                Buffer = buffer
            }).Status;
        }

        internal NtStatus Rename(Smb2CreateResponse open, string newName, bool replaceIfExists = false, ulong rootDirectory = 0)
        {
            return SetFile(open, FileInformationClass.RenameInformation, new FileRenameInformationType2
            {
                ReplaceIfExists = replaceIfExists,
                RootDirectory = rootDirectory,
                FileName = newName
            }.ToByteArray());
        }

        internal NtStatus SetDeletePending(Smb2CreateResponse open, bool deletePending)
        {
            return SetFile(open, FileInformationClass.DispositionInformation, new FileDispositionInformation
            {
                DeletePending = deletePending
            }.ToByteArray());
        }

        internal OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> QueryDirectory(
            Smb2CreateResponse directory,
            string pattern,
            Smb2QueryDirectoryFlags flags = Smb2QueryDirectoryFlags.None,
            FileInformationClass informationClass = FileInformationClass.DirectoryInformation,
            uint outputBufferLength = 65536)
        {
            return Host.HandleQueryDirectory(SessionId, TreeId, new Smb2QueryDirectoryRequest
            {
                FileInfoClass = informationClass,
                Flags = flags,
                PersistentFileId = directory.PersistentFileId,
                VolatileFileId = directory.VolatileFileId,
                OutputBufferLength = outputBufferLength,
                FileNamePattern = pattern
            });
        }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(SharePath))
                {
                    ServerTestSupport.DeleteDirectoryForcefully(SharePath);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
