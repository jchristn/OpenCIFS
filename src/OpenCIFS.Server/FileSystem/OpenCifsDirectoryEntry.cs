namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// One entry returned by <see cref="IOpenCifsFileSystem.EnumerateDirectoryAsync" />.
    /// </summary>
    public sealed class OpenCifsDirectoryEntry
    {
        /// <summary>
        /// Initialize a directory entry.
        /// </summary>
        /// <param name="name">Entry name (a single path component, never <c>.</c> or <c>..</c>).</param>
        /// <param name="information">Entry metadata.</param>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null or <paramref name="name" /> is empty.</exception>
        public OpenCifsDirectoryEntry(string name, OpenCifsFileInformation information)
        {
            if (string.IsNullOrEmpty(name))
            {
                throw new ArgumentNullException(nameof(name), "Name cannot be null or empty.");
            }

            ArgumentNullException.ThrowIfNull(information);
            Name = name;
            Information = information;
        }

        /// <summary>
        /// Entry name.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// Optional 8.3 short name, or <c>null</c> when the file system has none.
        /// </summary>
        public string? ShortName { get; set; }

        /// <summary>
        /// Entry metadata.
        /// </summary>
        public OpenCifsFileInformation Information { get; }
    }
}
