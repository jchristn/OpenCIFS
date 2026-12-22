namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// What a durable reconnect CREATE carried besides the FileId: the context version and, for
    /// SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, its CreateGuid and flags ([MS-SMB2] 2.2.13.2.4, 2.2.13.2.12).
    /// </summary>
    internal sealed class OpenCifsServerDurableReconnectRequest
    {
        internal bool IsVersion2 { get; set; }

        internal Guid CreateGuid { get; set; } = Guid.Empty;

        internal bool PersistentRequested { get; set; }

        internal bool HasOtherDurableContext { get; set; }
    }
}
