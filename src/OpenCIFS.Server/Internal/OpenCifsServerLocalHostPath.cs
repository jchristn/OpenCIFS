namespace OpenCIFS.Server
{
    using System;
    using System.Text;

    /// <summary>
    /// Windows host paths for <see cref="OpenCifsServerLocalFileSystem" />. A Win32 path is normalized before the file
    /// system sees it: trailing dots and spaces are removed from each component ("a." and "a " open "a") and a final
    /// component that is a DOS device name (CON, NUL, COM1, LPT1, with or without an extension) can open the device.
    /// Neither applies to an SMB name, which [MS-FSCC] 2.1.5.2 allows to end in a dot or a space and which names a file
    /// even when it reads "CON". Extended-length paths (<c>\\?\</c>) are passed to the file system as they are, so
    /// the local file system uses them on Windows. They also lift the MAX_PATH limit.
    /// The methods only manipulate strings, so they behave the same on every operating system.
    /// </summary>
    internal static class OpenCifsServerLocalHostPath
    {
        /// <summary>
        /// Prefix of an extended-length path.
        /// </summary>
        internal const string ExtendedLengthPrefix = "\\\\?\\";

        /// <summary>
        /// Prefix of an extended-length UNC path.
        /// </summary>
        internal const string ExtendedLengthUncPrefix = "\\\\?\\UNC\\";

        /// <summary>
        /// The extended-length form of <paramref name="fullPath" />, a fully qualified Windows path. A drive path
        /// ("C:\dir") gains <c>\\?\</c>, a UNC path ("\\server\share\dir") becomes <c>\\?\UNC\server\share\dir</c>, and
        /// a path that already has a device prefix (<c>\\?\</c> or <c>\\.\</c>) is returned unchanged. Forward slashes
        /// become backslashes, since an extended-length path is not normalized.
        /// </summary>
        /// <param name="fullPath">Fully qualified path, as <c>Path.GetFullPath</c> returns it.</param>
        /// <returns>The extended-length path.</returns>
        internal static string ToExtendedLength(string fullPath)
        {
            ArgumentNullException.ThrowIfNull(fullPath);
            string path = fullPath.Replace('/', '\\');

            if (path.StartsWith(ExtendedLengthPrefix, StringComparison.Ordinal) || path.StartsWith("\\\\.\\", StringComparison.Ordinal))
            {
                return path;
            }

            if (path.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return ExtendedLengthUncPrefix + path.Substring(2);
            }

            return ExtendedLengthPrefix + path;
        }

        /// <summary>
        /// The ordinary form of an extended-length path, for comparing it with paths that have no prefix (a link
        /// target, for example). A path without the prefix is returned unchanged.
        /// </summary>
        /// <param name="path">Path.</param>
        /// <returns>The path without <c>\\?\</c> (or with <c>\\?\UNC\</c> turned back into <c>\\</c>).</returns>
        internal static string StripExtendedLength(string path)
        {
            ArgumentNullException.ThrowIfNull(path);

            if (path.StartsWith(ExtendedLengthUncPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return "\\\\" + path.Substring(ExtendedLengthUncPrefix.Length);
            }

            if (path.StartsWith(ExtendedLengthPrefix, StringComparison.Ordinal))
            {
                return path.Substring(ExtendedLengthPrefix.Length);
            }

            return path;
        }

        /// <summary>
        /// Append a share-relative path (backslash or slash separated) to an extended-length root. Nothing is
        /// normalized, so the components must already be resolved: the server resolves "." and ".." before a name
        /// reaches the store ([MS-FSCC] 2.1.5.1).
        /// </summary>
        /// <param name="extendedRoot">Extended-length root, from <see cref="ToExtendedLength" />.</param>
        /// <param name="relativePath">Share-relative path.</param>
        /// <param name="hostPath">The combined path, or an empty string when the method returns false.</param>
        /// <returns>False when a component is empty, "." or "..".</returns>
        internal static bool TryCombine(string extendedRoot, string relativePath, out string hostPath)
        {
            ArgumentNullException.ThrowIfNull(extendedRoot);
            ArgumentNullException.ThrowIfNull(relativePath);
            hostPath = string.Empty;
            string[] components = relativePath.Split(new char[] { '\\', '/' });
            StringBuilder builder = new StringBuilder(extendedRoot.Length + relativePath.Length + 1);
            builder.Append(extendedRoot);

            for (int index = 0; index < components.Length; index++)
            {
                string component = components[index];

                if (component.Length == 0 || string.Equals(component, ".", StringComparison.Ordinal) || string.Equals(component, "..", StringComparison.Ordinal))
                {
                    return false;
                }

                if (builder.Length == 0 || builder[builder.Length - 1] != '\\')
                {
                    builder.Append('\\');
                }

                builder.Append(component);
            }

            hostPath = builder.ToString();
            return true;
        }
    }
}
