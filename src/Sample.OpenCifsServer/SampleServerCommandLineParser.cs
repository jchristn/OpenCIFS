namespace Sample.OpenCifsServer
{
    using System;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;

    /// <summary>
    /// Parses command-line arguments for the sample server utility.
    /// </summary>
    public static class SampleServerCommandLineParser
    {
        /// <summary>
        /// Parse command-line arguments.
        /// </summary>
        /// <param name="args">Raw command-line arguments.</param>
        /// <returns>Parsed options.</returns>
        public static SampleServerCommandLineOptions Parse(string[] args)
        {
            SampleServerCommandLineOptions options = new SampleServerCommandLineOptions();

            for (int index = 0; index < args.Length; index++)
            {
                string argument = args[index];

                switch (argument.ToLowerInvariant())
                {
                    case "--config":
                        options.ConfigurationPath = ReadValue(args, ref index, argument);
                        break;
                    case "--write-default-config":
                        options.WriteDefaultConfiguration = true;
                        break;
                    case "--print-config":
                        options.PrintConfiguration = true;
                        break;
                    case "--validate-config":
                        options.ValidateConfiguration = true;
                        break;
                    case "--server-name":
                        options.ServerName = ReadValue(args, ref index, argument);
                        break;
                    case "--bind-address":
                        options.BindAddress = ReadValue(args, ref index, argument);
                        break;
                    case "--bind-port":
                        options.BindPort = ParseInt32(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--share-name":
                        options.ShareName = ReadValue(args, ref index, argument);
                        break;
                    case "--share-path":
                        options.SharePath = ReadValue(args, ref index, argument);
                        break;
                    case "--share-storage":
                        options.ShareStorage = ParseShareStorage(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--minimum-dialect":
                        options.MinimumDialect = ParseDialect(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--maximum-dialect":
                        options.MaximumDialect = ParseDialect(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--require-signing":
                        options.RequireSigning = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--require-ntlmv2":
                        options.RequireNtlmV2 = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--allow-anonymous":
                        options.AllowAnonymous = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--allow-guest":
                        options.AllowGuest = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--map-unknown-users-to-guest":
                        options.MapUnknownUsersToGuest = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--read-only":
                        options.ReadOnly = ReadOptionalBoolean(args, ref index);
                        break;
                    case "--guest-access":
                        options.GuestAccess = ParseAccessLevel(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--anonymous-access":
                        options.AnonymousAccess = ParseAccessLevel(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--enable-smb1":
                        options.EnableSmb1 = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--require-encryption-for-smb3":
                        options.RequireEncryptionForSmb3 = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--allow-write-through-without-no-intermediate-buffering":
                        options.AllowWriteThroughWithoutNoIntermediateBuffering = ParseBoolean(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--maximum-credits":
                        options.MaximumCredits = ParseMaximumCredits(argument, ReadValue(args, ref index, argument));
                        break;
                    case "--account-username":
                        options.AccountUserName = ReadValue(args, ref index, argument);
                        break;
                    case "--account-domain":
                        options.AccountUserDomain = ReadValue(args, ref index, argument);
                        break;
                    case "--account-password":
                        options.AccountPassword = ReadValue(args, ref index, argument);
                        break;
                    default:
                        throw new ArgumentException("Unknown argument: " + argument + ".", nameof(args));
                }
            }

            ValidateModes(options);
            return options;
        }

        private static void ValidateModes(SampleServerCommandLineOptions options)
        {
            int modeCount = 0;

            if (options.WriteDefaultConfiguration)
            {
                modeCount++;
            }

            if (options.PrintConfiguration)
            {
                modeCount++;
            }

            if (options.ValidateConfiguration)
            {
                modeCount++;
            }

            if (modeCount > 1)
            {
                throw new ArgumentException("Specify at most one of --write-default-config, --print-config, or --validate-config.");
            }
        }

        private static string ReadValue(string[] args, ref int index, string argumentName)
        {
            if (index + 1 >= args.Length)
            {
                throw new ArgumentException("Missing value for " + argumentName + ".", nameof(args));
            }

            index++;
            return args[index];
        }

        private static bool ParseBoolean(string argumentName, string value)
        {
            if (!Boolean.TryParse(value, out bool parsedValue))
            {
                throw new ArgumentException("Invalid Boolean value for " + argumentName + ": " + value + ".");
            }

            return parsedValue;
        }

        private static bool ReadOptionalBoolean(string[] args, ref int index)
        {
            // A bare switch means true; an explicit true or false that follows it is consumed.
            if (index + 1 < args.Length && Boolean.TryParse(args[index + 1], out bool parsedValue))
            {
                index++;
                return parsedValue;
            }

            return true;
        }

        private static OpenCifsShareAccessLevel ParseAccessLevel(string argumentName, string value)
        {
            if (!Enum.TryParse(value.Replace("-", string.Empty, StringComparison.Ordinal), ignoreCase: true, out OpenCifsShareAccessLevel parsedValue) ||
                !Enum.IsDefined(parsedValue) ||
                Int32.TryParse(value, out _))
            {
                throw new ArgumentException("Invalid share access value for " + argumentName + ": " + value + ". Use none, read-only, or read-write.");
            }

            return parsedValue;
        }

        private static int ParseInt32(string argumentName, string value)
        {
            if (!Int32.TryParse(value, out int parsedValue))
            {
                throw new ArgumentException("Invalid integer value for " + argumentName + ": " + value + ".");
            }

            return parsedValue;
        }

        private static int ParseMaximumCredits(string argumentName, string value)
        {
            int parsedValue = ParseInt32(argumentName, value);

            if (parsedValue < SampleServerConfiguration.MinimumMaximumCredits || parsedValue > SampleServerConfiguration.MaximumMaximumCredits)
            {
                throw new ArgumentException(
                    "Invalid value for " + argumentName + ": " + value + ". Use " + SampleServerConfiguration.MinimumMaximumCredits + " to " + SampleServerConfiguration.MaximumMaximumCredits + ".");
            }

            return parsedValue;
        }

        private static SampleServerShareStorage ParseShareStorage(string argumentName, string value)
        {
            if (!Enum.TryParse(value.Replace("-", string.Empty, StringComparison.Ordinal), ignoreCase: true, out SampleServerShareStorage parsedValue) ||
                !Enum.IsDefined(parsedValue))
            {
                throw new ArgumentException("Invalid share storage value for " + argumentName + ": " + value + ". Use local-disk or in-memory.");
            }

            return parsedValue;
        }

        private static SmbDialect ParseDialect(string argumentName, string value)
        {
            if (!Enum.TryParse(value, ignoreCase: true, out SmbDialect parsedValue))
            {
                throw new ArgumentException("Invalid SMB dialect value for " + argumentName + ": " + value + ".");
            }

            return parsedValue;
        }
    }
}
