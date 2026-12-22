namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Open.AppInstanceId with Open.ApplicationInstanceVersionHigh and Low ([MS-SMB2] 3.3.1.10), from the
    /// SMB2_CREATE_APP_INSTANCE_ID and SMB2_CREATE_APP_INSTANCE_VERSION create contexts.
    /// </summary>
    internal sealed class OpenCifsServerAppInstance
    {
        public Guid Id { get; set; }

        public bool HasVersion { get; set; }

        public ulong VersionHigh { get; set; }

        public ulong VersionLow { get; set; }
    }
}
