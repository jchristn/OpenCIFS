namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// One page of directory entries returned by <see cref="IOpenCifsFileSystem.EnumerateDirectoryAsync" />.
    /// </summary>
    public sealed class OpenCifsDirectoryPage
    {
        /// <summary>
        /// Initialize a page.
        /// </summary>
        /// <param name="entries">Entries in this page; at most the requested maximum.</param>
        /// <param name="resumeToken">Token that resumes after the last entry of this page, or <c>null</c> when the enumeration is complete.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="entries" /> is null.</exception>
        public OpenCifsDirectoryPage(IReadOnlyList<OpenCifsDirectoryEntry> entries, string? resumeToken)
        {
            ArgumentNullException.ThrowIfNull(entries);
            Entries = entries;
            ResumeToken = resumeToken;
        }

        /// <summary>
        /// Entries in this page.
        /// </summary>
        public IReadOnlyList<OpenCifsDirectoryEntry> Entries { get; }

        /// <summary>
        /// Token that resumes the enumeration after the last entry of this page, or <c>null</c> when no entries remain.
        /// </summary>
        public string? ResumeToken { get; }

        /// <summary>
        /// Whether the enumeration is complete (no entries remain after this page).
        /// </summary>
        public bool IsComplete
        {
            get
            {
                return ResumeToken == null;
            }
        }
    }
}
