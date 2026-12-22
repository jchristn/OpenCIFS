namespace OpenCIFS.Hardening.Tests.Shared
{
    /// <summary>
    /// What the server did after a mutated request and the ECHO probe that follows it.
    /// </summary>
    internal enum HardeningProbeOutcome
    {
        /// <summary>The probe was answered: the connection is usable.</summary>
        Answered,

        /// <summary>The server closed the connection.</summary>
        Disconnected,

        /// <summary>Neither within the probe timeout: a hang.</summary>
        TimedOut,

        /// <summary>The server sent a frame the harness could not parse.</summary>
        BadResponse
    }
}
