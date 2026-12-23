namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// Share-relative and logical path helpers. Logical paths identify a name across shares for change notification and
    /// delete-pending checks: <c>\ShareName</c> for the share root and <c>\ShareName\dir\file</c> below it. They always
    /// use backslash separators regardless of the host operating system.
    /// </summary>
    internal static class OpenCifsServerPathUtilities
    {
        internal const char Separator = '\\';

        /// <summary>
        /// Longest pathname [MS-FSCC] 2.1.5 allows: "A pathname MUST be no more than 32,760 characters in length."
        /// </summary>
        internal const int MaximumPathNameLength = 32760;

        internal static string GetLogicalShareRoot(string shareName)
        {
            return Separator + shareName;
        }

        internal static string CombineLogical(string shareName, string relativePath)
        {
            return relativePath.Length == 0
                ? GetLogicalShareRoot(shareName)
                : GetLogicalShareRoot(shareName) + Separator + relativePath;
        }

        internal static string? GetParent(string path)
        {
            int index = path.LastIndexOf(Separator);

            if (index < 0)
            {
                return path.Length == 0 ? null : string.Empty;
            }

            return path.Substring(0, index);
        }

        internal static string GetLeafName(string path)
        {
            int index = path.LastIndexOf(Separator);
            return index < 0 ? path : path.Substring(index + 1);
        }

        internal static string CombineRelative(string parent, string child)
        {
            if (parent.Length == 0)
            {
                return child;
            }

            if (child.Length == 0)
            {
                return parent;
            }

            return parent + Separator + child;
        }

        internal static bool IsDescendantOf(string path, string directoryPath, StringComparison comparison)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(directoryPath))
            {
                return false;
            }

            return path.Length > directoryPath.Length + 1 &&
                path[directoryPath.Length] == Separator &&
                path.StartsWith(directoryPath, comparison);
        }

        /// <summary>
        /// Normalize an SMB path from a CREATE or rename request to the share-relative form. Accepts either separator,
        /// trims leading and trailing separators, resolves "." and ".." components ([MS-FSCC] 2.1.5.1), and validates
        /// each component per [MS-FSCC] 2.1.5. A path longer than <see cref="MaximumPathNameLength" /> characters is not a
        /// valid pathname ([MS-FSCC] 2.1.5) and fails with STATUS_OBJECT_NAME_INVALID ([MS-FSA] 2.1.5.1), whatever the
        /// host file system would allow.
        /// </summary>
        /// <param name="path">Path as sent by the client.</param>
        /// <param name="maximumComponentLength">Maximum component length declared by the file system.</param>
        /// <param name="normalizedPath">Normalized share-relative path.</param>
        /// <param name="status">Failure status when the path is invalid.</param>
        /// <returns>Whether the path is valid.</returns>
        internal static bool TryNormalizeRelativePath(string path, int maximumComponentLength, out string normalizedPath, out OpenCIFS.Protocol.NtStatus status)
        {
            normalizedPath = string.Empty;

            if (path.Length > MaximumPathNameLength)
            {
                status = OpenCIFS.Protocol.NtStatus.ObjectNameInvalid;
                return false;
            }

            string trimmed = path.Replace('/', Separator).Trim(Separator);

            if (trimmed.Length == 0)
            {
                status = OpenCIFS.Protocol.NtStatus.Success;
                return true;
            }

            string[] components = trimmed.Split(Separator);
            List<string> resolved = new List<string>(components.Length);

            for (int index = 0; index < components.Length; index++)
            {
                string component = components[index];

                if (component.Length == 0)
                {
                    // Consecutive separators ([MS-FSCC] 2.1.5.1).
                    status = OpenCIFS.Protocol.NtStatus.ObjectNameInvalid;
                    return false;
                }

                // [MS-FSCC] 2.1.5.1: "." is the current directory and ".." its parent; ".." at the root of the share is
                // equivalent to ".", so a path never resolves outside the share. [MS-SMB2] 3.3.5.9 fails a name only
                // when it cannot be resolved this way.
                if (string.Equals(component, ".", StringComparison.Ordinal))
                {
                    continue;
                }

                if (string.Equals(component, "..", StringComparison.Ordinal))
                {
                    if (resolved.Count != 0)
                    {
                        resolved.RemoveAt(resolved.Count - 1);
                    }

                    continue;
                }

                if (component.Length > maximumComponentLength)
                {
                    status = OpenCIFS.Protocol.NtStatus.ObjectNameInvalid;
                    return false;
                }

                if (!IsValidComponent(component))
                {
                    status = OpenCIFS.Protocol.NtStatus.ObjectNameInvalid;
                    return false;
                }

                resolved.Add(component);
            }

            StringBuilder builder = new StringBuilder(trimmed.Length);

            for (int index = 0; index < resolved.Count; index++)
            {
                if (index != 0)
                {
                    builder.Append(Separator);
                }

                builder.Append(resolved[index]);
            }

            normalizedPath = builder.ToString();
            status = OpenCIFS.Protocol.NtStatus.Success;
            return true;
        }

        /// <summary>
        /// Whether a single path component contains only characters [MS-FSCC] 2.1.5.2 allows in a file name. A colon is
        /// accepted only when it separates a named stream, which the server rejects separately.
        /// </summary>
        /// <param name="component">Path component.</param>
        /// <returns>Whether the component is valid.</returns>
        internal static bool IsValidComponent(string component)
        {
            for (int index = 0; index < component.Length; index++)
            {
                char character = component[index];

                if (character < 0x20)
                {
                    return false;
                }

                switch (character)
                {
                    case '"':
                    case '*':
                    case '/':
                    case '<':
                    case '>':
                    case '?':
                    case '\\':
                    case '|':
                        return false;
                }
            }

            return true;
        }
    }
}
