namespace OpenCIFS.Security.Tests.Shared
{
    /// <summary>
    /// Exit code and combined output of an external process.
    /// </summary>
    internal sealed class SecurityProcessResult
    {
        /// <summary>
        /// Instantiate the result.
        /// </summary>
        /// <param name="exitCode">Exit code.</param>
        /// <param name="output">Combined standard output and standard error.</param>
        internal SecurityProcessResult(int exitCode, string output)
        {
            ExitCode = exitCode;
            Output = output;
        }

        /// <summary>
        /// Exit code.
        /// </summary>
        internal int ExitCode { get; }

        /// <summary>
        /// Combined standard output and standard error.
        /// </summary>
        internal string Output { get; }
    }
}
