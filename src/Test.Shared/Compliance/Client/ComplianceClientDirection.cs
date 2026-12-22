namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// Which peer sent a captured frame.
    /// </summary>
    internal enum ComplianceClientDirection
    {
        /// <summary>From the client under test to the server.</summary>
        ClientToServer,

        /// <summary>From the server to the client under test.</summary>
        ServerToClient
    }
}
