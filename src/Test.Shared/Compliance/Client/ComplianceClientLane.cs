namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// The server and policy a client compliance capture ran against.
    /// </summary>
    internal enum ComplianceClientLane
    {
        /// <summary>The in-process OpenCIFS server with signing required and encryption off.</summary>
        InProcessSigned,

        /// <summary>The in-process OpenCIFS server requiring SMB 3.x encryption.</summary>
        InProcessEncrypted,

        /// <summary>Samba smbd in Docker with signing mandatory and encryption off.</summary>
        SambaSigned,

        /// <summary>Samba smbd in Docker requiring SMB 3.x encryption.</summary>
        SambaEncrypted
    }
}
