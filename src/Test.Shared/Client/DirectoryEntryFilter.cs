namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Drops the "." and ".." entries a server returns for "*" in a subdirectory ([MS-FSA] 2.1.5.6.3), for cases that
    /// count a directory's children through the low-level connection.
    /// </summary>
    internal static class DirectoryEntryFilter
    {
        internal static FileFullDirectoryInformationEntry[] WithoutDotEntries(FileFullDirectoryInformationEntry[] entries)
        {
            List<FileFullDirectoryInformationEntry> children = new List<FileFullDirectoryInformationEntry>(entries.Length);

            for (int index = 0; index < entries.Length; index++)
            {
                string name = entries[index].FileName;

                if (!string.Equals(name, ".", StringComparison.Ordinal) && !string.Equals(name, "..", StringComparison.Ordinal))
                {
                    children.Add(entries[index]);
                }
            }

            return children.ToArray();
        }
    }
}
