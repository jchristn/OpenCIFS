namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.IO;

    /// <summary>
    /// Resolves a host path the way the operating system does when it opens it: every existing component that is a
    /// symbolic link (or, on Windows, a junction) is replaced by its target, and "." and ".." are applied to the path
    /// resolved so far, so ".." after a link goes to the parent of the link's target and not to the parent of the
    /// link. Components that do not exist are appended as they are, since nothing below them can be a link.
    /// <see cref="OpenCifsServerLocalFileSystem" /> uses the result to keep every host call inside the share root.
    /// </summary>
    internal static class OpenCifsServerLocalPathResolver
    {
        /// <summary>
        /// Most links followed while resolving one path, the limit Linux applies (MAXSYMLINKS is 40).
        /// </summary>
        internal const int MaximumLinkTraversals = 40;

        /// <summary>
        /// Resolve <paramref name="fullPath" />, an absolute path.
        /// </summary>
        /// <param name="fullPath">Absolute host path.</param>
        /// <param name="resolvedPath">The path with every link replaced by its target.</param>
        /// <returns>False when more than <see cref="MaximumLinkTraversals" /> links had to be followed (a loop) or a link could not be read.</returns>
        internal static bool TryResolve(string fullPath, out string resolvedPath)
        {
            resolvedPath = string.Empty;
            string? root = Path.GetPathRoot(fullPath);

            if (string.IsNullOrEmpty(root))
            {
                return false;
            }

            Stack<string> pending = new Stack<string>();
            PushComponents(pending, fullPath.Substring(root.Length));
            string current = root;
            bool existing = true;
            int traversals = 0;

            while (pending.Count != 0)
            {
                string component = pending.Pop();

                if (component.Length == 0 || string.Equals(component, ".", StringComparison.Ordinal))
                {
                    continue;
                }

                if (string.Equals(component, "..", StringComparison.Ordinal))
                {
                    // current is already resolved, so its lexical parent is its real parent.
                    current = Path.GetDirectoryName(current) ?? current;
                    continue;
                }

                string candidate = Path.Join(current, component);

                if (!existing)
                {
                    current = candidate;
                    continue;
                }

                string? target;

                try
                {
                    // FileInfo.LinkTarget reads the entry itself (lstat and readlink, or the reparse point on Windows),
                    // so it reports a link to a directory and a dangling link as well.
                    target = new FileInfo(candidate).LinkTarget;

                    if (target == null)
                    {
                        // Not a link: once a component is missing, nothing below it can be a link.
                        existing = File.Exists(candidate) || Directory.Exists(candidate);
                        current = candidate;
                        continue;
                    }
                }
                catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException)
                {
                    return false;
                }

                traversals++;

                if (traversals > MaximumLinkTraversals)
                {
                    return false;
                }

                string? targetRoot = Path.GetPathRoot(target);

                if (!string.IsNullOrEmpty(targetRoot))
                {
                    // An absolute target restarts resolution at its root. On Windows a rooted but drive-relative
                    // target ("\dir") keeps the drive of the link.
                    current = Path.IsPathFullyQualified(target) ? targetRoot : Path.GetPathRoot(current) ?? targetRoot;
                    PushComponents(pending, target.Substring(targetRoot.Length));
                }
                else
                {
                    PushComponents(pending, target);
                }
            }

            resolvedPath = current;
            return true;
        }

        /// <summary>
        /// Whether <paramref name="path" /> is <paramref name="rootPath" /> or below it; both must be resolved.
        /// </summary>
        internal static bool IsWithin(string path, string rootPath, StringComparison comparison)
        {
            string root = Path.TrimEndingDirectorySeparator(rootPath);

            if (string.Equals(path, root, comparison) || string.Equals(Path.TrimEndingDirectorySeparator(path), root, comparison))
            {
                return true;
            }

            string prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
            return path.StartsWith(prefix, comparison);
        }

        private static void PushComponents(Stack<string> pending, string relativePath)
        {
            string[] components = relativePath.Split(new char[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar });

            for (int index = components.Length - 1; index >= 0; index--)
            {
                pending.Push(components[index]);
            }
        }
    }
}
