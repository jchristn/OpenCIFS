namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// How the OpenCIFS server (or client, for client entries) stands with a catalog entry.
    /// </summary>
    internal enum ComplianceSupport
    {
        /// <summary>Implemented; a compliance case must cover it in every applicable suite.</summary>
        Implemented,

        /// <summary>An optional feature the implementation declines with the status the spec names; a case must check that status.</summary>
        Declined,

        /// <summary>Optional and not implemented, with no observable status to check (for example a transport the server does not listen on).</summary>
        NotImplemented
    }
}
