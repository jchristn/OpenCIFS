namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.CompilerServices;
    using System.Threading;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// Selects the file system behind the in-process server helpers. Cases set up their share by writing to a temporary
    /// directory; under <see cref="ServerTestBackendKind.InMemory" /> that directory is copied into a fresh in-memory
    /// file system when the share is registered, so the same case body exercises both shipped implementations.
    /// Hosts that share one <see cref="OpenCifsServerSharedState" /> also share one file system per root, as the hosts
    /// of a direct-TCP listener do.
    /// </summary>
    internal static class ServerTestBackend
    {
        /// <summary>
        /// Backend for the current asynchronous flow. Default: <see cref="ServerTestBackendKind.LocalDisk" />.
        /// </summary>
        internal static ServerTestBackendKind Current
        {
            get
            {
                return _Current.Value;
            }
        }

        /// <summary>
        /// Run the rest of the current asynchronous flow against <paramref name="kind" />.
        /// </summary>
        /// <param name="kind">Backend.</param>
        /// <returns>Scope that restores the previous backend when disposed.</returns>
        internal static IDisposable Use(ServerTestBackendKind kind)
        {
            ServerTestBackendKind previous = _Current.Value;
            _Current.Value = kind;
            return new Scope(previous);
        }

        /// <summary>
        /// Create (or reuse, for hosts that share state) the file system for a share rooted at <paramref name="rootPath" />.
        /// </summary>
        /// <param name="rootPath">Temporary directory holding the case's seed content.</param>
        /// <param name="sharedState">Shared state of the host, when the case links several hosts.</param>
        /// <returns>File system.</returns>
        internal static IOpenCifsFileSystem CreateFileSystem(string rootPath, OpenCifsServerSharedState? sharedState = null)
        {
            ArgumentNullException.ThrowIfNull(rootPath);

            if (sharedState == null)
            {
                return CreateUncached(rootPath);
            }

            Dictionary<string, IOpenCifsFileSystem> cache = _SharedFileSystems.GetValue(sharedState, state => new Dictionary<string, IOpenCifsFileSystem>(StringComparer.Ordinal));

            lock (cache)
            {
                string key = Current + "|" + Path.GetFullPath(rootPath);

                if (!cache.TryGetValue(key, out IOpenCifsFileSystem? fileSystem))
                {
                    fileSystem = CreateUncached(rootPath);
                    cache[key] = fileSystem;
                }

                return fileSystem;
            }
        }

        private static IOpenCifsFileSystem CreateUncached(string rootPath)
        {
            if (Current == ServerTestBackendKind.LocalDisk)
            {
                return new OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing: true);
            }

            OpenCifsServerInMemoryFileSystem fileSystem = new OpenCifsServerInMemoryFileSystem();

            if (Directory.Exists(rootPath))
            {
                SeedDirectory(fileSystem, rootPath, string.Empty);
            }

            return fileSystem;
        }

        private static void SeedDirectory(OpenCifsServerInMemoryFileSystem fileSystem, string localDirectory, string relativeDirectory)
        {
            List<string> entries = new List<string>(Directory.EnumerateFileSystemEntries(localDirectory));
            entries.Sort(StringComparer.Ordinal);

            for (int index = 0; index < entries.Count; index++)
            {
                string localPath = entries[index];
                string relativePath = relativeDirectory.Length == 0 ? Path.GetFileName(localPath) : relativeDirectory + "\\" + Path.GetFileName(localPath);
                bool isDirectory = Directory.Exists(localPath);
                IOpenCifsFileHandle handle = Create(fileSystem, relativePath, isDirectory);

                try
                {
                    FileSystemInfo info = isDirectory ? new DirectoryInfo(localPath) : new FileInfo(localPath);

                    if (!isDirectory)
                    {
                        byte[] content = File.ReadAllBytes(localPath);
                        fileSystem.WriteAsync(_SeedContext, handle, 0, content, OpenCifsFileTimestampUpdates.None, CancellationToken.None).GetAwaiter().GetResult();
                    }

                    fileSystem.SetBasicInformationAsync(
                        _SeedContext,
                        handle,
                        new OpenCifsFileBasicInformationChange
                        {
                            CreationTimeUtc = info.CreationTimeUtc,
                            LastAccessTimeUtc = info.LastAccessTimeUtc,
                            LastWriteTimeUtc = info.LastWriteTimeUtc,
                            ChangeTimeUtc = info.LastWriteTimeUtc,
                            FileAttributes = MapAttributes(info.Attributes, isDirectory)
                        },
                        CancellationToken.None).GetAwaiter().GetResult();
                }
                finally
                {
                    fileSystem.CloseAsync(_SeedContext, handle, CancellationToken.None).GetAwaiter().GetResult();
                }

                if (isDirectory)
                {
                    SeedDirectory(fileSystem, localPath, relativePath);
                }
            }
        }

        private static IOpenCifsFileHandle Create(OpenCifsServerInMemoryFileSystem fileSystem, string relativePath, bool isDirectory)
        {
            OpenCifsFileSystemCreateResult result = fileSystem.CreateAsync(
                _SeedContext,
                new OpenCifsFileSystemCreateRequest
                {
                    Path = relativePath,
                    Disposition = Smb2CreateDisposition.Create,
                    CreateOptions = isDirectory ? Smb2CreateOptions.DirectoryFile : Smb2CreateOptions.NonDirectoryFile,
                    IsDirectory = isDirectory,
                    DesiredAccess = 0x001F01FFU,
                    ShareAccess = 0x00000007U,
                    FileAttributes = isDirectory ? ProtocolFileAttributes.Directory : ProtocolFileAttributes.Archive
                },
                CancellationToken.None).GetAwaiter().GetResult();

            if (result.Status != NtStatus.Success || result.Handle == null)
            {
                throw new InvalidOperationException("Seeding the in-memory file system failed for '" + relativePath + "' with " + result.Status + ".");
            }

            return result.Handle;
        }

        private static ProtocolFileAttributes MapAttributes(System.IO.FileAttributes attributes, bool isDirectory)
        {
            ProtocolFileAttributes mapped = isDirectory ? ProtocolFileAttributes.Directory : ProtocolFileAttributes.None;

            if ((attributes & System.IO.FileAttributes.ReadOnly) != 0)
            {
                mapped |= ProtocolFileAttributes.ReadOnly;
            }

            if ((attributes & System.IO.FileAttributes.Hidden) != 0 && OperatingSystem.IsWindows())
            {
                mapped |= ProtocolFileAttributes.Hidden;
            }

            if ((attributes & System.IO.FileAttributes.System) != 0)
            {
                mapped |= ProtocolFileAttributes.System;
            }

            if (!isDirectory && (attributes & System.IO.FileAttributes.Archive) != 0)
            {
                mapped |= ProtocolFileAttributes.Archive;
            }

            return mapped == ProtocolFileAttributes.None ? ProtocolFileAttributes.Normal : mapped;
        }

        private sealed class Scope : IDisposable
        {
            public Scope(ServerTestBackendKind previous)
            {
                _Previous = previous;
            }

            public void Dispose()
            {
                _Current.Value = _Previous;
            }

            private readonly ServerTestBackendKind _Previous;
        }

        private static readonly AsyncLocal<ServerTestBackendKind> _Current = new AsyncLocal<ServerTestBackendKind>();
        private static readonly ConditionalWeakTable<OpenCifsServerSharedState, Dictionary<string, IOpenCifsFileSystem>> _SharedFileSystems = new ConditionalWeakTable<OpenCifsServerSharedState, Dictionary<string, IOpenCifsFileSystem>>();
        private static readonly OpenCifsServerCallerContext _SeedContext = new OpenCifsServerCallerContext(0, 0, string.Empty, string.Empty, string.Empty, isGuest: false, isAnonymous: true, clientEndPoint: null, dialect: null, isSigned: false, isEncrypted: false);
    }
}
