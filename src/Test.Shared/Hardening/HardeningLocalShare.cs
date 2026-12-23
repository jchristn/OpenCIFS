namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.IO;
    using System.Text;
    using System.Threading;

    /// <summary>
    /// A temporary directory for the path containment cases: <c>share</c> (the share root of an
    /// <see cref="OpenCIFS.Server.OpenCifsServerLocalFileSystem" />) beside <c>outside</c>, which holds
    /// <c>secret.txt</c>, a file no client of the share may reach. <see cref="Dispose" /> removes the tree without
    /// following any symbolic link in it.
    /// </summary>
    internal sealed class HardeningLocalShare : IDisposable
    {
        internal const string SecretContent = "outside the share";

        private static readonly Lazy<string?> _SymlinkSkipReason = new Lazy<string?>(ProbeSymlinks, LazyThreadSafetyMode.ExecutionAndPublication);

        private bool _Disposed;

        private HardeningLocalShare(string basePath)
        {
            BasePath = basePath;
            SharePath = Path.Combine(basePath, "share");
            OutsidePath = Path.Combine(basePath, "outside");
            SecretPath = Path.Combine(OutsidePath, "secret.txt");
        }

        /// <summary>
        /// Reason the symbolic link cases cannot run on this host, or null when links can be created.
        /// </summary>
        internal static string? SymlinkSkipReason => _SymlinkSkipReason.Value;

        internal string BasePath { get; }

        internal string SharePath { get; }

        internal string OutsidePath { get; }

        internal string SecretPath { get; }

        internal static HardeningLocalShare Create()
        {
            string basePath = Path.Combine(Path.GetTempPath(), "ocifs-hard-paths-" + Guid.NewGuid().ToString("N"));
            HardeningLocalShare share = new HardeningLocalShare(basePath);
            Directory.CreateDirectory(share.SharePath);
            Directory.CreateDirectory(share.OutsidePath);
            File.WriteAllText(share.SecretPath, SecretContent, Encoding.ASCII);
            return share;
        }

        /// <summary>
        /// Create a symbolic link at <paramref name="relativeLinkPath" /> under the share root whose target text is
        /// <paramref name="target" /> exactly (relative targets resolve against the link's directory).
        /// </summary>
        internal void Link(string relativeLinkPath, string target, bool isDirectory)
        {
            string linkPath = ShareChild(relativeLinkPath);

            if (isDirectory)
            {
                Directory.CreateSymbolicLink(linkPath, target);
            }
            else
            {
                File.CreateSymbolicLink(linkPath, target);
            }
        }

        internal string ShareChild(string relativePath)
        {
            return Path.Combine(SharePath, relativePath.Replace('\\', Path.DirectorySeparatorChar));
        }

        internal string OutsideChild(string relativePath)
        {
            return Path.Combine(OutsidePath, relativePath.Replace('\\', Path.DirectorySeparatorChar));
        }

        /// <summary>
        /// Every entry name directly under <c>outside</c>, sorted, for checks that nothing was created there.
        /// </summary>
        internal string OutsideListing()
        {
            string[] entries = Directory.GetFileSystemEntries(OutsidePath);

            for (int index = 0; index < entries.Length; index++)
            {
                entries[index] = Path.GetFileName(entries[index]);
            }

            Array.Sort(entries, StringComparer.Ordinal);
            return string.Join(",", entries);
        }

        public void Dispose()
        {
            if (_Disposed)
            {
                return;
            }

            _Disposed = true;

            try
            {
                // Extended-length on Windows, so names the server stores literally ("n.", "CON") are deleted too.
                DeleteTree(OperatingSystem.IsWindows() ? OpenCIFS.Server.OpenCifsServerLocalHostPath.ToExtendedLength(BasePath) : BasePath);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static void DeleteTree(string directoryPath)
        {
            if (!Directory.Exists(directoryPath))
            {
                return;
            }

            foreach (FileSystemInfo entry in new DirectoryInfo(directoryPath).EnumerateFileSystemInfos())
            {
                if (entry.LinkTarget != null)
                {
                    // Remove the link itself; never descend into, or delete, what it points at.
                    if (OperatingSystem.IsWindows() && entry is DirectoryInfo)
                    {
                        Directory.Delete(entry.FullName, recursive: false);
                    }
                    else
                    {
                        File.Delete(entry.FullName);
                    }

                    continue;
                }

                if (entry is DirectoryInfo)
                {
                    DeleteTree(entry.FullName);
                    continue;
                }

                entry.Attributes = FileAttributes.Normal;
                entry.Delete();
            }

            Directory.Delete(directoryPath, recursive: false);
        }

        private static string? ProbeSymlinks()
        {
            string probe = Path.Combine(Path.GetTempPath(), "ocifs-hard-paths-probe-" + Guid.NewGuid().ToString("N"));

            try
            {
                Directory.CreateDirectory(probe);
                string target = Path.Combine(probe, "target");
                Directory.CreateDirectory(target);
                string link = Path.Combine(probe, "link");
                Directory.CreateSymbolicLink(link, "target");
                return Directory.Exists(Path.Combine(link)) ? null : "A directory symbolic link created in the temporary directory does not resolve.";
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException || exception is PlatformNotSupportedException)
            {
                return "Symbolic links cannot be created in the temporary directory: " + exception.Message;
            }
            finally
            {
                try
                {
                    DeleteTree(probe);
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
}
