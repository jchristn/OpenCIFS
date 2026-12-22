namespace OpenCIFS.Client.Tests.Shared
{
    /// <summary>
    /// What a <see cref="HostileServer" /> does after it sent (or withheld) a response.
    /// </summary>
    internal enum HostileServerAfterSend
    {
        /// <summary>
        /// Keep answering requests.
        /// </summary>
        Continue,

        /// <summary>
        /// Close the connection.
        /// </summary>
        Close,

        /// <summary>
        /// Stop answering but keep the connection open until the client closes it.
        /// </summary>
        Stall
    }
}
