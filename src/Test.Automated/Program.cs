namespace Test.Automated
{
    using System.Threading.Tasks;
    using OpenCIFS.Test.Shared;
    using Touchstone.Cli;

    /// <summary>
    /// Touchstone command-line runner that executes every OpenCIFS shared suite and
    /// reports the outcome through the process exit code (0 success, 1 failure, 2 canceled,
    /// 3 invalid arguments). Every Touchstone option is accepted, for example
    /// <c>--results &lt;path&gt;</c> for JSON results and <c>--html &lt;path&gt;</c> for an offline report.
    /// </summary>
    public static class Program
    {
        /// <summary>
        /// Execute the aggregate OpenCIFS Touchstone suites.
        /// </summary>
        /// <param name="args">Command-line arguments, parsed by <see cref="ConsoleRunner"/>.</param>
        /// <returns>Process exit code; zero when every selected case passed or was skipped.</returns>
        public static Task<int> Main(string[] args)
        {
            return ConsoleRunner.RunMainAsync(AllSuites.All, args);
        }
    }
}
