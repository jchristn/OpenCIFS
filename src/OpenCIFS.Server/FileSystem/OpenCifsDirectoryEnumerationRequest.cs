namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// One page request for <see cref="IOpenCifsFileSystem.EnumerateDirectoryAsync" />.
    /// </summary>
    /// <remarks>
    /// The server evaluates search patterns itself (including the DOS wildcards of [MS-FSA] 2.1.4.4) using the file
    /// system's declared case sensitivity, and synthesizes the <c>.</c> and <c>..</c> entries. The file system returns
    /// every child of the directory, in an order of its choosing that stays stable across the pages of one
    /// enumeration, and never returns <c>.</c> or <c>..</c>.
    /// </remarks>
    public sealed class OpenCifsDirectoryEnumerationRequest
    {
        /// <summary>
        /// Resume point returned as <see cref="OpenCifsDirectoryPage.ResumeToken" /> by the previous page of the same
        /// enumeration, or <c>null</c> to start from the beginning. Opaque to the server.
        /// </summary>
        public string? ResumeToken { get; set; }

        /// <summary>
        /// Maximum number of entries to return in this page. The file system may return fewer. Default: <c>256</c>.
        /// Minimum: <c>1</c>. Maximum: <c>65536</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumEntries
        {
            get
            {
                return _MaximumEntries;
            }
            set
            {
                if (value < 1 || value > 65536)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumEntries), "MaximumEntries must be between 1 and 65536.");
                }

                _MaximumEntries = value;
            }
        }

        private int _MaximumEntries = 256;
    }
}
