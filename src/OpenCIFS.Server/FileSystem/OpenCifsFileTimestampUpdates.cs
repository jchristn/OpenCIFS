namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Timestamps the file system must advance to the current time as a side effect of a data operation.
    /// </summary>
    /// <remarks>
    /// The server decides which timestamps an operation updates, following [MS-FSA] 2.1.4.17 and the per-handle
    /// suspension a client requests with the value <c>-1</c> in FileBasicInformation ([MS-FSCC] 2.4.7). A file system
    /// must update exactly the timestamps named here and no others, so that suspended updates stay suspended.
    /// </remarks>
    [Flags]
    public enum OpenCifsFileTimestampUpdates
    {
        /// <summary>
        /// Do not change any timestamp.
        /// </summary>
        None = 0,

        /// <summary>
        /// Advance LastAccessTime.
        /// </summary>
        LastAccess = 0x1,

        /// <summary>
        /// Advance LastWriteTime.
        /// </summary>
        LastWrite = 0x2,

        /// <summary>
        /// Advance ChangeTime.
        /// </summary>
        Change = 0x4
    }
}
