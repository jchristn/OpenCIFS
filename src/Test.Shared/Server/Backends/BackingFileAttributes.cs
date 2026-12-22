namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.IO;
    using OpenCIFS.Server;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// Reads the DOS attributes the local-disk file system stored for a backing file: the native attributes on Windows,
    /// the <c>user.DOSATTRIB</c> extended attribute on Linux and macOS (the value Samba reads and writes).
    /// </summary>
    internal static class BackingFileAttributes
    {
        /// <summary>
        /// Whether the backing file carries FILE_ATTRIBUTE_HIDDEN.
        /// </summary>
        /// <param name="fullPath">Local path of the backing file.</param>
        /// <returns>True when the attribute is stored.</returns>
        internal static bool IsHidden(string fullPath)
        {
            ArgumentNullException.ThrowIfNull(fullPath);

            if (OperatingSystem.IsWindows())
            {
                return (File.GetAttributes(fullPath) & System.IO.FileAttributes.Hidden) != 0;
            }

            ProtocolFileAttributes? stored = new OpenCifsServerDosAttributeStore().TryRead(fullPath, 0);
            return stored.HasValue && (stored.Value & ProtocolFileAttributes.Hidden) != 0;
        }
    }
}
