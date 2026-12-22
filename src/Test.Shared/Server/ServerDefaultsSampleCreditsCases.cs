namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Server;
    using Sample.OpenCifsServer;
    using Touchstone.Core;

    /// <summary>
    /// The sample host's --maximum-credits option: default 64, range 1 to 65535, carried into
    /// <see cref="OpenCifsServerOptions.MaximumCredits" />.
    /// </summary>
    internal static class ServerDefaultsSampleCreditsCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                new TestCaseDescriptor(
                    suiteId: "Server-Defaults",
                    caseId: "SampleMaximumCreditsOption",
                    displayName: "Sample --maximum-credits defaults to 64, accepts 1 to 65535, rejects values outside it, and sets OpenCifsServerOptions.MaximumCredits",
                    executeAsync: token =>
                    {
                        token.ThrowIfCancellationRequested();
                        string configurationPath = Path.Combine(Path.GetTempPath(), "opencifs-sample-credits.json");

                        SampleServerConfiguration defaults = new SampleServerConfiguration();
                        TestAssertions.Equal(64, defaults.MaximumCredits, "The default is 64.");
                        TestAssertions.Equal(64, defaults.ToServerOptions(configurationPath).MaximumCredits, "The default reaches the server options.");

                        int[] accepted = new int[] { 1, 8192, 65535 };

                        for (int index = 0; index < accepted.Length; index++)
                        {
                            SampleServerCommandLineOptions options = SampleServerCommandLineParser.Parse(new string[] { "--maximum-credits", accepted[index].ToString(System.Globalization.CultureInfo.InvariantCulture) });
                            TestAssertions.Equal(accepted[index], options.MaximumCredits, "--maximum-credits " + accepted[index] + " is parsed.");
                            SampleServerConfiguration effective = defaults.ApplyCommandLineOptions(options);
                            TestAssertions.Equal(accepted[index], effective.ToServerOptions(configurationPath).MaximumCredits, "--maximum-credits " + accepted[index] + " reaches the server options.");
                        }

                        string[] rejected = new string[] { "0", "-1", "65536", "lots" };

                        for (int index = 0; index < rejected.Length; index++)
                        {
                            bool threw = false;

                            try
                            {
                                SampleServerCommandLineParser.Parse(new string[] { "--maximum-credits", rejected[index] });
                            }
                            catch (ArgumentException)
                            {
                                threw = true;
                            }

                            TestAssertions.True(threw, "--maximum-credits " + rejected[index] + " is rejected.");
                        }

                        bool configurationRejected = false;

                        try
                        {
                            new SampleServerConfiguration { MaximumCredits = 70000 }.ToServerOptions(configurationPath);
                        }
                        catch (ArgumentOutOfRangeException)
                        {
                            configurationRejected = true;
                        }

                        TestAssertions.True(configurationRejected, "A configuration file MaximumCredits outside 1 to 65535 is rejected.");
                        return Task.CompletedTask;
                    }),
                new TestCaseDescriptor(
                    suiteId: "Server-Defaults",
                    caseId: "SampleAllowWriteThroughOption",
                    displayName: "Sample --allow-write-through-without-no-intermediate-buffering defaults to false and sets OpenCifsServerOptions.AllowWriteThroughWithoutNoIntermediateBuffering",
                    executeAsync: token =>
                    {
                        token.ThrowIfCancellationRequested();
                        string configurationPath = Path.Combine(Path.GetTempPath(), "opencifs-sample-write-through.json");
                        SampleServerConfiguration defaults = new SampleServerConfiguration();
                        TestAssertions.False(defaults.ToServerOptions(configurationPath).AllowWriteThroughWithoutNoIntermediateBuffering, "The default keeps the [MS-SMB2] 3.3.5.13 rejection.");

                        string[] values = new string[] { "true", "false" };

                        for (int index = 0; index < values.Length; index++)
                        {
                            SampleServerCommandLineOptions options = SampleServerCommandLineParser.Parse(new string[] { "--allow-write-through-without-no-intermediate-buffering", values[index] });
                            bool expected = values[index] == "true";
                            TestAssertions.Equal(expected, options.AllowWriteThroughWithoutNoIntermediateBuffering, "The option value " + values[index] + " is parsed.");
                            TestAssertions.Equal(expected, defaults.ApplyCommandLineOptions(options).ToServerOptions(configurationPath).AllowWriteThroughWithoutNoIntermediateBuffering, "The option value " + values[index] + " reaches the server options.");
                        }

                        return Task.CompletedTask;
                    }),
            };
        }
    }
}
