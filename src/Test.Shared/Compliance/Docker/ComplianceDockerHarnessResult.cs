namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// Exit code and the tail of the combined output of one conformance harness run.
    /// </summary>
    internal sealed class ComplianceDockerHarnessResult
    {
        internal ComplianceDockerHarnessResult(int exitCode, string tail)
        {
            ExitCode = exitCode;
            Tail = tail;
        }

        internal int ExitCode { get; }

        internal string Tail { get; }
    }
}
