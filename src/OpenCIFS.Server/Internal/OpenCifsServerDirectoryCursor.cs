namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// Per-open QUERY_DIRECTORY state ([MS-FSA] 2.1.5.6.3 Open.QueryPattern and Open.QueryLastEntry).
    /// </summary>
    internal sealed class OpenCifsServerDirectoryCursor
    {
        public string Pattern { get; set; } = string.Empty;

        public string? ResumeToken { get; set; }

        public bool FileSystemComplete { get; set; }

        public bool ExactNameConsumed { get; set; }

        public Queue<OpenCifsDirectoryEntry> Pending { get; } = new Queue<OpenCifsDirectoryEntry>();
    }
}
