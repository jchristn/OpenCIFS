namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// One open of a file as an <see cref="IOpenCifsSharedStateStore" /> records it: who owns it, the access it was
    /// granted and the sharing it allows ([MS-FSA] 2.1.5.1.2.2), and the caching (oplock or lease) it holds
    /// ([MS-SMB2] 3.3.1.4, [MS-FSA] 2.1.4.12).
    /// </summary>
    /// <remarks>
    /// Instances are immutable and safe to share between threads; the <c>With</c> methods return modified copies.
    /// A store keeps them as opaque values: it only needs <see cref="OpenId" /> and <see cref="InstanceId" />.
    /// </remarks>
    public sealed class OpenCifsSharedOpen
    {
        private const uint FileReadData = 0x00000001U;
        private const uint FileWriteData = 0x00000002U;
        private const uint FileAppendData = 0x00000004U;
        private const uint FileExecute = 0x00000020U;
        private const uint DeleteAccess = 0x00010000U;
        private const uint GenericExecute = 0x20000000U;
        private const uint GenericWrite = 0x40000000U;
        private const uint GenericRead = 0x80000000U;
        private const uint GenericAll = 0x10000000U;
        private const uint MaximumAllowed = 0x02000000U;

        /// <summary>
        /// Initialize an open record.
        /// </summary>
        /// <param name="openId">Identifier of the open, unique across every instance sharing the store. 1 to 256 characters.</param>
        /// <param name="instanceId">Identifier of the server instance that owns the open. 1 to 256 characters.</param>
        /// <param name="desiredAccess">Access mask the open was granted (Open.GrantedAccess: the CREATE DesiredAccess with generic rights mapped and MAXIMUM_ALLOWED resolved).</param>
        /// <param name="shareAccess">Share access the open allows others (FILE_SHARE_READ 0x1, FILE_SHARE_WRITE 0x2, FILE_SHARE_DELETE 0x4).</param>
        /// <param name="isDirectory">Whether the open is of a directory.</param>
        /// <param name="oplockLevel">Oplock level held; <see cref="Smb2OplockLevel.Lease" /> when the open holds a lease.</param>
        /// <param name="clientGuid">ClientGuid of the connection that owns the lease; <see cref="Guid.Empty" /> without a lease.</param>
        /// <param name="leaseKey">Lease key, or <c>null</c> when the open has no lease.</param>
        /// <param name="leaseState">Lease state held (read, handle, and write caching bits).</param>
        /// <param name="isBreaking">Whether a break of the open's oplock or lease is in progress.</param>
        /// <param name="isDetached">Whether the open is a durable open whose connection is gone, awaiting reconnect.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="openId" /> or <paramref name="instanceId" /> is null or whitespace.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when an identifier is longer than 256 characters.</exception>
        public OpenCifsSharedOpen(
            string openId,
            string instanceId,
            uint desiredAccess,
            uint shareAccess,
            bool isDirectory,
            Smb2OplockLevel oplockLevel,
            Guid clientGuid,
            Guid? leaseKey,
            Smb2LeaseState leaseState,
            bool isBreaking,
            bool isDetached)
        {
            ValidateIdentifier(openId, nameof(openId));
            ValidateIdentifier(instanceId, nameof(instanceId));
            OpenId = openId;
            InstanceId = instanceId;
            DesiredAccess = desiredAccess;
            ShareAccess = shareAccess & 0x7U;
            IsDirectory = isDirectory;
            OplockLevel = oplockLevel;
            ClientGuid = clientGuid;
            LeaseKey = leaseKey;
            LeaseState = leaseState & (Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching);
            IsBreaking = isBreaking;
            IsDetached = isDetached;
        }

        /// <summary>
        /// Identifier of the open, unique across every instance sharing the store.
        /// </summary>
        public string OpenId { get; }

        /// <summary>
        /// Identifier of the owning server instance.
        /// </summary>
        public string InstanceId { get; }

        /// <summary>
        /// Access mask the open was granted (Open.GrantedAccess, [MS-FSA] 2.1.5.1.2.2 compares it for sharing).
        /// </summary>
        public uint DesiredAccess { get; }

        /// <summary>
        /// Share access the open allows (bits 0x1, 0x2, 0x4 only).
        /// </summary>
        public uint ShareAccess { get; }

        /// <summary>
        /// Whether the open is of a directory.
        /// </summary>
        public bool IsDirectory { get; }

        /// <summary>
        /// Oplock level held; <see cref="Smb2OplockLevel.Lease" /> for a lease.
        /// </summary>
        public Smb2OplockLevel OplockLevel { get; }

        /// <summary>
        /// ClientGuid that owns the lease; <see cref="Guid.Empty" /> without a lease.
        /// </summary>
        public Guid ClientGuid { get; }

        /// <summary>
        /// Lease key, or <c>null</c> without a lease.
        /// </summary>
        public Guid? LeaseKey { get; }

        /// <summary>
        /// Lease state held.
        /// </summary>
        public Smb2LeaseState LeaseState { get; }

        /// <summary>
        /// Whether a break of the oplock or lease is in progress.
        /// </summary>
        public bool IsBreaking { get; }

        /// <summary>
        /// Whether the open is a detached durable open.
        /// </summary>
        public bool IsDetached { get; }

        /// <summary>
        /// Whether the open holds FILE_READ_DATA or FILE_EXECUTE for the sharing check ([MS-FSA] 2.1.5.1.2.2).
        /// </summary>
        public bool HasReadAccess
        {
            get
            {
                return (DesiredAccess & (FileReadData | FileExecute | GenericRead | GenericExecute | GenericAll | MaximumAllowed)) != 0;
            }
        }

        /// <summary>
        /// Whether the open holds FILE_WRITE_DATA or FILE_APPEND_DATA for the sharing check ([MS-FSA] 2.1.5.1.2.2).
        /// </summary>
        public bool HasWriteAccess
        {
            get
            {
                return (DesiredAccess & (FileWriteData | FileAppendData | GenericWrite | GenericAll | MaximumAllowed)) != 0;
            }
        }

        /// <summary>
        /// Whether the open holds DELETE for the sharing check ([MS-FSA] 2.1.5.1.2.2).
        /// </summary>
        public bool HasDeleteAccess
        {
            get
            {
                return (DesiredAccess & (DeleteAccess | GenericAll | MaximumAllowed)) != 0;
            }
        }

        /// <summary>
        /// Caching the open holds, expressed as lease-state bits: a lease's state, or for an oplock read caching
        /// (level II), read and write caching (exclusive), or read, write, and handle caching (batch).
        /// </summary>
        public Smb2LeaseState EffectiveCaching
        {
            get
            {
                switch (OplockLevel)
                {
                    case Smb2OplockLevel.Lease:
                        return LeaseState;
                    case Smb2OplockLevel.Batch:
                        return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching | Smb2LeaseState.HandleCaching;
                    case Smb2OplockLevel.Exclusive:
                        return Smb2LeaseState.ReadCaching | Smb2LeaseState.WriteCaching;
                    case Smb2OplockLevel.LevelII:
                        return Smb2LeaseState.ReadCaching;
                    default:
                        return Smb2LeaseState.None;
                }
            }
        }

        /// <summary>
        /// Return a copy with different caching state.
        /// </summary>
        /// <param name="oplockLevel">Oplock level.</param>
        /// <param name="leaseState">Lease state.</param>
        /// <param name="isBreaking">Whether a break is in progress.</param>
        /// <returns>Modified copy.</returns>
        public OpenCifsSharedOpen WithCaching(Smb2OplockLevel oplockLevel, Smb2LeaseState leaseState, bool isBreaking)
        {
            return new OpenCifsSharedOpen(OpenId, InstanceId, DesiredAccess, ShareAccess, IsDirectory, oplockLevel, ClientGuid, LeaseKey, leaseState, isBreaking, IsDetached);
        }

        /// <summary>
        /// Return a copy with a different detached state.
        /// </summary>
        /// <param name="isDetached">Whether the open is detached.</param>
        /// <returns>Modified copy.</returns>
        public OpenCifsSharedOpen WithDetached(bool isDetached)
        {
            return new OpenCifsSharedOpen(OpenId, InstanceId, DesiredAccess, ShareAccess, IsDirectory, OplockLevel, ClientGuid, LeaseKey, LeaseState, IsBreaking, isDetached);
        }

        /// <summary>
        /// Whether this open and <paramref name="other" /> hold the same lease (same ClientGuid and lease key), which
        /// makes their oplock keys equal ([MS-FSA] 2.1.4.12.2).
        /// </summary>
        /// <param name="other">Other open.</param>
        /// <returns><c>true</c> when both carry the same lease.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="other" /> is null.</exception>
        public bool SharesLeaseWith(OpenCifsSharedOpen other)
        {
            ArgumentNullException.ThrowIfNull(other);
            return LeaseKey.HasValue && other.LeaseKey.HasValue && LeaseKey.Value == other.LeaseKey.Value && ClientGuid == other.ClientGuid;
        }

        internal static void ValidateIdentifier(string value, string parameterName)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentNullException(parameterName, parameterName + " cannot be null or whitespace.");
            }

            if (value.Length > 256)
            {
                throw new ArgumentOutOfRangeException(parameterName, parameterName + " cannot be longer than 256 characters.");
            }
        }
    }
}
