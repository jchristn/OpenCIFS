namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Detached durable-open state preserved across a direct-TCP connection loss.
    /// </summary>
    internal sealed class OpenCifsServerDurableOpenRecord
    {
        public ulong PersistentFileId { get; set; }

        public bool UsesDurableHandleV2 { get; set; }

        public Guid DurableCreateGuid { get; set; } = Guid.Empty;

        public uint DurableTimeoutMs { get; set; }

        public bool IsPersistent { get; set; }

        public string DurableOwnerUserName { get; set; } = string.Empty;

        public string DurableOwnerUserDomain { get; set; } = string.Empty;

        public string ShareName { get; set; } = string.Empty;

        public IOpenCifsFileSystem FileSystem { get; set; } = null!;

        public IOpenCifsFileHandle? Handle { get; set; }

        /// <summary>
        /// Completed once the record is in the detached table. A break that reaches the record between the switch of
        /// the open's break handler and that moment waits for it, so it can take and release the open.
        /// </summary>
        public TaskCompletionSource<bool> Published { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        public OpenCifsServerCallerContext? CallerContext { get; set; }

        public ulong FileId { get; set; }

        public bool IsDirectory { get; set; }

        public string ShareRelativePath { get; set; } = string.Empty;

        public string FullPath { get; set; } = string.Empty;

        /// <summary>
        /// Time of the snapshot the open reads, or <c>null</c> for an open of the live file.
        /// </summary>
        public DateTime? SnapshotTimestampUtc { get; set; }

        public string RelativePath { get; set; } = string.Empty;

        public uint GrantedAccess { get; set; }

        public uint ShareAccess { get; set; }

        public bool CanRead { get; set; }

        public bool CanWrite { get; set; }

        public bool CanReadData { get; set; }

        public bool CanWriteData { get; set; }

        public bool CanDelete { get; set; }

        public Smb2OplockLevel GrantedOplockLevel { get; set; } = Smb2OplockLevel.None;

        public OpenCifsServerLeaseRecord? LeaseRecord { get; set; }

        public bool IsDeletePending { get; set; }

        /// <summary>
        /// The open was created with FILE_DELETE_ON_CLOSE: closing it, after a reconnect or when a break releases the
        /// detached open, deletes the file ([MS-FSA] 2.1.5.5).
        /// </summary>
        public bool DeleteOnClose { get; set; }

        public bool SuppressAccessTimeUpdates { get; set; }

        public bool SuppressModificationTimeUpdates { get; set; }

        public bool SuppressChangeTimeUpdates { get; set; }

        /// <summary>
        /// Open.LocalOpen's CurrentByteOffset ([MS-FSA] 2.1.5.15.10), kept so the reconnected open resumes at it
        /// ([MS-SMB2] 3.3.5.9.7 reattaches the existing open).
        /// </summary>
        public long CurrentByteOffset { get; set; }

        /// <summary>
        /// Open.AppInstanceId and its version ([MS-SMB2] 3.3.5.9.13), kept so another client can reclaim the open.
        /// </summary>
        public OpenCifsServerAppInstance? AppInstance { get; set; }

        /// <summary>
        /// Connection.ClientGuid of the connection the open was detached from.
        /// </summary>
        public Guid ClientGuid { get; set; }

        /// <summary>
        /// Open.CreateOptions of the original CREATE.
        /// </summary>
        public Smb2CreateOptions CreateOptions { get; set; }

        public DateTimeOffset DetachedAtUtc { get; set; }

        public string SharedOpenId { get; set; } = string.Empty;

        public OpenCifsSharedFileKey? FileKey { get; set; }

        /// <summary>
        /// Stable file ID of the directory holding the file, when the open recorded it.
        /// </summary>
        public ulong? ParentFileId { get; set; }

        /// <summary>
        /// Open.ParentOplockKey of the original CREATE ([MS-FSA] 2.1.1.6).
        /// </summary>
        public Guid? ParentLeaseKey { get; set; }

        /// <summary>
        /// Whether data was written through the open before it was detached.
        /// </summary>
        public bool WroteData { get; set; }


        public bool IsExpired(DateTimeOffset utcNow)
        {
            if (DurableTimeoutMs == 0)
            {
                return false;
            }

            return utcNow >= DetachedAtUtc.AddMilliseconds(DurableTimeoutMs);
        }
    }
}
