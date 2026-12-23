namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Net;
    using System.Threading;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        /// <summary>
        /// Register a share for the current host instance. The share's file system is used as is (not copied), so
        /// several hosts that register the same <see cref="OpenCifsServerShare" /> share one file system and observe
        /// each other's changes.
        /// </summary>
        /// <param name="share">Share definition.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="share" /> is null.</exception>
        /// <exception cref="OpenCifsServerConfigurationException">Thrown when a share with the same name is already registered.</exception>
        public void RegisterShare(OpenCifsServerShare share)
        {
            ArgumentNullException.ThrowIfNull(share);

            if (_RegisteredShares.ContainsKey(share.ShareName))
            {
                throw new OpenCifsServerConfigurationException("A share with the same name is already registered.");
            }

            _RegisteredShares.Add(share.ShareName, new RegisteredShareRecord
            {
                ShareName = share.ShareName,
                FileSystem = share.FileSystem,
                IsNamedPipeShare = false,
                IsImplicitOptionsShare = false
            });
        }

        /// <summary>
        /// Get immutable snapshots for the shares exposed by this host.
        /// </summary>
        /// <returns>Available share snapshots.</returns>
        public IReadOnlyList<OpenCifsServerShareInfo> GetAvailableShares()
        {
            bool exposeIpcShare = ShouldExposeIpcShare();
            List<OpenCifsServerShareInfo> shareInfos = new List<OpenCifsServerShareInfo>();

            if (_RegisteredShares.Count == 0)
            {
                shareInfos.Add(OpenCifsServerShareInfo.ForLocalRoot(Options.ShareName, ResolveShareRootPath(Options.SharePath), createRootIfMissing: true, isImplicitOptionsShare: true));
            }
            else
            {
                foreach (RegisteredShareRecord shareRecord in _RegisteredShares.Values)
                {
                    shareInfos.Add(OpenCifsServerShareInfo.ForFileSystem(shareRecord.ShareName, shareRecord.FileSystem!, isImplicitOptionsShare: false));
                }
            }

            if (exposeIpcShare)
            {
                shareInfos.Add(OpenCifsServerShareInfo.ForIpc());
            }

            return shareInfos;
        }

        /// <summary>
        /// Remote endpoint of the connection this host serves, reported to file systems through
        /// <see cref="OpenCifsServerCallerContext.ClientEndPoint" />.
        /// </summary>
        internal IPEndPoint? RemoteEndPoint { get; set; }

        /// <summary>
        /// Handle an SMB2 tree-connect request.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="request">Tree-connect request body.</param>
        /// <returns>Tree-connect result.</returns>
        public OpenCifsServerTreeConnectResult HandleTreeConnect(ulong sessionId, Smb2TreeConnectRequest request)
        {
            Smb2TreeConnectRequestValidator.Validate(request);
            WriteDiagnostic("Tree connect request received for session " + sessionId + " and path '" + request.Path + "'.");

            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) || !sessionRecord.State.IsAuthenticated)
            {
                WriteDiagnostic("Tree connect denied because session " + sessionId + " is not authenticated.");
                return new OpenCifsServerTreeConnectResult
                {
                    Status = NtStatus.AccessDenied,
                    TreeId = 0,
                    Response = new Smb2TreeConnectResponse()
                };
            }

            // [MS-SMB2] 3.3.5.7: on SMB 3.1.1 a TREE_CONNECT from a session that is neither anonymous nor guest, and
            // that is not signed or not encrypted, disconnects the connection (for packets read from a connection).
            if (CurrentRequest.AllowAsync &&
                _NegotiatedDialect == SmbDialect.Smb311 &&
                !sessionRecord.IsAnonymous &&
                !sessionRecord.IsGuest &&
                !CurrentRequest.Signed &&
                !CurrentRequest.Encrypted)
            {
                throw TerminateConnection("An SMB 3.1.1 TREE_CONNECT from an authenticated session was neither signed nor encrypted ([MS-SMB2] 3.3.5.7).");
            }

            // [MS-SMB2] 2.2.9, 3.3.5.7: the path is \\server\share; any other form fails with
            // STATUS_INVALID_PARAMETER.
            if (!IsUncSharePath(request.Path))
            {
                WriteDiagnostic("Tree connect path '" + request.Path + "' is not in \\\\server\\share form.");
                return new OpenCifsServerTreeConnectResult
                {
                    Status = NtStatus.InvalidParameter,
                    TreeId = 0,
                    Response = new Smb2TreeConnectResponse()
                };
            }

            string shareName = ExtractShareName(request.Path);

            // [MS-SMB2] 3.3.5.7: a share that is not found fails with STATUS_BAD_NETWORK_NAME.
            if (!TryGetEffectiveShare(shareName, out RegisteredShareRecord? shareRecord) || shareRecord == null)
            {
                WriteDiagnostic("Tree connect could not resolve share '" + shareName + "'.");
                return new OpenCifsServerTreeConnectResult
                {
                    Status = NtStatus.BadNetworkName,
                    TreeId = 0,
                    Response = new Smb2TreeConnectResponse()
                };
            }

            if (Options.RequestCallbacks?.TreeConnectCallback != null)
            {
                NtStatus? callbackStatus = Options.RequestCallbacks.TreeConnectCallback(new OpenCifsServerTreeConnectContext
                {
                    SessionId = sessionId,
                    ShareName = shareRecord.ShareName,
                    ShareRootPath = GetLocalRootPath(shareRecord.FileSystem),
                    Request = request,
                    Identity = sessionRecord.Identity
                });

                if (callbackStatus.HasValue && callbackStatus.Value != NtStatus.Success)
                {
                    WriteDiagnostic("Tree connect callback rejected share '" + shareRecord.ShareName + "' with status " + callbackStatus.Value + ".");
                    return new OpenCifsServerTreeConnectResult
                    {
                        Status = callbackStatus.Value,
                        TreeId = 0,
                        Response = new Smb2TreeConnectResponse()
                    };
                }
            }

            // [MS-SMB2] 3.3.5.7: a TREE_CONNECT beyond OpenCifsServerOptions.MaximumTreeConnectsPerSession fails with
            // STATUS_INSUFFICIENT_RESOURCES.
            if (sessionRecord.Trees.Count >= Options.MaximumTreeConnectsPerSession)
            {
                WriteDiagnostic("Tree connect refused with STATUS_INSUFFICIENT_RESOURCES: the session has reached MaximumTreeConnectsPerSession.");
                return new OpenCifsServerTreeConnectResult
                {
                    Status = NtStatus.InsufficientResources,
                    TreeId = 0,
                    Response = new Smb2TreeConnectResponse()
                };
            }

            uint treeId = (uint)Interlocked.Increment(ref _NextTreeId);
            ServerTreeRecord treeRecord = new ServerTreeRecord
            {
                ShareName = shareRecord.ShareName,
                FileSystem = shareRecord.FileSystem,
                IsNamedPipeShare = shareRecord.IsNamedPipeShare
            };
            Smb2ShareFlags shareFlags = GetShareFlags(shareRecord.ShareName, shareRecord.IsNamedPipeShare);
            treeRecord.State.Connect(treeId, shareRecord.ShareName, shareFlags);
            sessionRecord.Trees[treeId] = treeRecord;

            Smb2TreeConnectResponse response = new Smb2TreeConnectResponse
            {
                ShareType = shareRecord.IsNamedPipeShare ? Smb2ShareType.Pipe : Smb2ShareType.Disk,
                ShareFlags = (uint)shareFlags,
                Capabilities = 0,
                MaximalAccess = 0x001F01FF
            };
            Smb2TreeConnectResponseValidator.Validate(response);
            WriteDiagnostic("Tree connect accepted session " + sessionId + " for share '" + shareRecord.ShareName + "' with tree id " + treeId + ".");
            return new OpenCifsServerTreeConnectResult
            {
                Status = NtStatus.Success,
                TreeId = treeId,
                Response = response
            };
        }

        private bool ShouldExposeIpcShare()
        {
            return _NamedPipeEndpoints.Count != 0 || HasAnyDfsReferrals();
        }

        private bool TryGetEffectiveShare(string shareName, out RegisteredShareRecord? shareRecord)
        {
            if (_RegisteredShares.TryGetValue(shareName, out shareRecord))
            {
                return true;
            }

            if (ShouldExposeIpcShare() && string.Equals(shareName, IpcShareName, StringComparison.OrdinalIgnoreCase))
            {
                shareRecord = new RegisteredShareRecord
                {
                    ShareName = IpcShareName,
                    FileSystem = null,
                    IsNamedPipeShare = true
                };
                return true;
            }

            if (_RegisteredShares.Count == 0 && string.Equals(shareName, Options.ShareName, StringComparison.OrdinalIgnoreCase))
            {
                shareRecord = new RegisteredShareRecord
                {
                    ShareName = Options.ShareName,
                    FileSystem = _SharedState.GetOrCreateImplicitFileSystem(ResolveShareRootPath(Options.SharePath)),
                    IsNamedPipeShare = false,
                    IsImplicitOptionsShare = true
                };
                return true;
            }

            shareRecord = null;
            return false;
        }

        private static string? GetLocalRootPath(IOpenCifsFileSystem? fileSystem)
        {
            return (fileSystem as OpenCifsServerLocalFileSystem)?.RootPath;
        }

        private static string ResolveShareRootPath(string rootPath)
        {
            try
            {
                return Path.GetFullPath(rootPath);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                throw new ArgumentException("RootPath could not be resolved to a filesystem location.", nameof(rootPath), exception);
            }
        }

        private OpenCifsServerCallerContext CreateCallerContext(ServerSessionRecord sessionRecord, uint treeId, string shareName)
        {
            OpenCifsServerSessionIdentity? identity = sessionRecord.Identity;
            return new OpenCifsServerCallerContext(
                sessionRecord.State.SessionId,
                treeId,
                shareName,
                identity?.UserName ?? sessionRecord.UserName,
                identity?.UserDomain ?? sessionRecord.UserDomain,
                identity?.IsGuest ?? false,
                identity?.IsAnonymous ?? string.IsNullOrEmpty(sessionRecord.UserName),
                RemoteEndPoint,
                _NegotiatedDialect,
                CurrentRequest.Signed,
                CurrentRequest.Encrypted,
                identity?.AuthenticationMechanism,
                identity);
        }

        private static bool IsUncSharePath(string path)
        {
            if (path == null || !path.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return false;
            }

            string[] parts = path.Substring(2).Split('\\');
            return parts.Length >= 2 && parts[0].Length != 0 && parts[1].Length != 0;
        }

        private static bool IsStorageException(Exception exception)
        {
            return exception is OpenCifsFileSystemException ||
                exception is IOException ||
                exception is UnauthorizedAccessException ||
                exception is NotSupportedException ||
                exception is ArgumentOutOfRangeException;
        }

        private static NtStatus MapStorageException(Exception exception)
        {
            switch (exception)
            {
                case OpenCifsFileSystemException fileSystemException:
                    return fileSystemException.Status;
                case UnauthorizedAccessException:
                    return NtStatus.AccessDenied;
                case FileNotFoundException:
                    return NtStatus.ObjectNameNotFound;
                case DirectoryNotFoundException:
                    return NtStatus.ObjectPathNotFound;
                case NotSupportedException:
                    return NtStatus.NotSupported;
                case ArgumentOutOfRangeException:
                    return NtStatus.InvalidParameter;
                case IOException ioException when IsDiskFull(ioException):
                    return NtStatus.DiskFull;
                default:
                    return NtStatus.AccessDenied;
            }
        }

        private static bool IsDiskFull(IOException exception)
        {
            // ERROR_HANDLE_DISK_FULL (0x27) and ERROR_DISK_FULL (0x70) on Windows; ENOSPC (28) elsewhere.
            int code = exception.HResult & 0xFFFF;
            return code == 0x27 || code == 0x70 || (!OperatingSystem.IsWindows() && code == 28);
        }

        private static FileMetadata ToFileMetadata(OpenCifsFileInformation information, IOpenCifsFileSystem? fileSystem)
        {
            return new FileMetadata
            {
                CreationTime = OpenCifsServerDirectoryEntryEncoder.ToFileTime(information.CreationTimeUtc),
                LastAccessTime = OpenCifsServerDirectoryEntryEncoder.ToFileTime(information.LastAccessTimeUtc),
                LastWriteTime = OpenCifsServerDirectoryEntryEncoder.ToFileTime(information.LastWriteTimeUtc),
                ChangeTime = OpenCifsServerDirectoryEntryEncoder.ToFileTime(information.ChangeTimeUtc),
                AllocationSize = information.IsDirectory ? 0UL : BlockAlignAllocationSize(information, fileSystem),
                EndOfFile = information.IsDirectory ? 0UL : (ulong)information.EndOfFile,
                FileAttributes = OpenCifsServerDirectoryEntryEncoder.NormalizeAttributes(information),
                NumberOfLinks = information.NumberOfLinks,
                ReparseTag = information.ReparseTag
            };
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.4, 2.1.5.15.1: Open.Stream.AllocationSize is BlockAlign(size, ClusterSize) and never below the
        /// end of file. The file system reports bytes; the server rounds them up to the file system's cluster size
        /// (<see cref="OpenCifsFileSystemCapabilities.ClusterSize" />) so every backend reports what the spec gives.
        /// </summary>
        internal static ulong BlockAlignAllocationSize(OpenCifsFileInformation information, IOpenCifsFileSystem? fileSystem)
        {
            ulong clusterSize = fileSystem?.Capabilities.ClusterSize ?? OpenCifsFileSystemCapabilities.DefaultClusterSize;
            ulong size = (ulong)Math.Max(information.AllocationSize, information.EndOfFile);

            if (size == 0)
            {
                return 0;
            }

            ulong remainder = size % clusterSize;
            return remainder == 0 ? size : size + (clusterSize - remainder);
        }

        private static StringComparison GetPathComparison(IOpenCifsFileSystem? fileSystem)
        {
            return fileSystem != null && fileSystem.Capabilities.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        }

        private static bool IsSameFile(IOpenCifsFileSystem? leftFileSystem, ulong leftFileId, IOpenCifsFileSystem? rightFileSystem, ulong rightFileId)
        {
            return leftFileSystem != null && ReferenceEquals(leftFileSystem, rightFileSystem) && leftFileId == rightFileId;
        }
    }
}
