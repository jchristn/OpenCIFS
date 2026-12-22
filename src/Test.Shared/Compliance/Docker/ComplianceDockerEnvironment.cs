namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.Threading;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security.Tests.Shared;

    /// <summary>
    /// What the Docker conformance lanes need from the machine (Docker, privileged containers, pwsh, the smbtorture
    /// opt-in) and the reason a lane skips when something is missing. Every Docker object the lanes create is named
    /// <c>ocifs-comp-dock-*</c>, or <c>&lt;OPENCIFS_DOCKER_NAME_PREFIX&gt;-*</c> when that variable is set.
    /// </summary>
    internal static class ComplianceDockerEnvironment
    {
        internal const string DockerTag = "docker";

        internal const string DefaultNamePrefix = "ocifs-comp-dock";

        internal const string NamePrefixVariable = "OPENCIFS_DOCKER_NAME_PREFIX";

        /// <summary>
        /// Prefix of every Docker object the lanes create: <c>OPENCIFS_DOCKER_NAME_PREFIX</c> when set (lower case
        /// letters, digits and dashes), so concurrent runs on one Docker host keep apart, else <c>ocifs-comp-dock</c>.
        /// </summary>
        internal static string NamePrefix
        {
            get
            {
                string? value = Environment.GetEnvironmentVariable(NamePrefixVariable);

                if (string.IsNullOrEmpty(value))
                {
                    return DefaultNamePrefix;
                }

                for (int index = 0; index < value.Length; index++)
                {
                    char c = value[index];

                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                    {
                        throw new InvalidOperationException(NamePrefixVariable + " may hold only lower case letters, digits and dashes: " + value);
                    }
                }

                return value;
            }
        }

        internal const string SmbtortureEnableVariable = "OPENCIFS_SMBTORTURE_DOCKER";

        private static readonly Lazy<string?> _PwshSkipReason = new Lazy<string?>(ProbePwsh, LazyThreadSafetyMode.ExecutionAndPublication);

        /// <summary>
        /// Reason smbclient lanes skip, or <c>null</c>.
        /// </summary>
        internal static string? DockerSkipReason => SecurityDocker.DockerSkipReason ?? _PwshSkipReason.Value;

        /// <summary>
        /// Reason mount.cifs lanes skip before the kernel probe, or <c>null</c>.
        /// </summary>
        internal static string? PrivilegedSkipReason => SecurityDocker.PrivilegedSkipReason ?? _PwshSkipReason.Value;

        /// <summary>
        /// Reason smbtorture lanes skip, or <c>null</c>.
        /// </summary>
        internal static string? SmbtortureSkipReason
        {
            get
            {
                if (!string.Equals(Environment.GetEnvironmentVariable(SmbtortureEnableVariable), "1", StringComparison.Ordinal))
                {
                    return "Set " + SmbtortureEnableVariable + "=1 to run smbtorture per dialect in Docker (needs Docker and pwsh; builds two images and takes tens of minutes per dialect).";
                }

                return DockerSkipReason;
            }
        }

        /// <summary>
        /// Samba's protocol name for a dialect (client min/max protocol, expected-failures file suffix).
        /// </summary>
        internal static string SambaName(SmbDialect dialect)
        {
            switch (dialect)
            {
                case SmbDialect.Smb2002:
                    return "SMB2_02";
                case SmbDialect.Smb21:
                    return "SMB2_10";
                case SmbDialect.Smb30:
                    return "SMB3_00";
                case SmbDialect.Smb302:
                    return "SMB3_02";
                case SmbDialect.Smb311:
                    return "SMB3_11";
                default:
                    throw new ArgumentOutOfRangeException(nameof(dialect), "SMB1 has no conformance lane.");
            }
        }

        /// <summary>
        /// mount.cifs <c>vers=</c> value for a dialect.
        /// </summary>
        internal static string MountVersion(SmbDialect dialect)
        {
            switch (dialect)
            {
                case SmbDialect.Smb2002:
                    return "2.0";
                case SmbDialect.Smb21:
                    return "2.1";
                case SmbDialect.Smb30:
                    return "3.0";
                case SmbDialect.Smb302:
                    return "3.02";
                case SmbDialect.Smb311:
                    return "3.1.1";
                default:
                    throw new ArgumentOutOfRangeException(nameof(dialect), "SMB1 has no conformance lane.");
            }
        }

        internal static bool IsSmb3(SmbDialect dialect)
        {
            return dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302 || dialect == SmbDialect.Smb311;
        }

        private static string? ProbePwsh()
        {
            try
            {
                ProcessStartInfo startInfo = new ProcessStartInfo("pwsh")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                startInfo.ArgumentList.Add("-NoProfile");
                startInfo.ArgumentList.Add("-Command");
                startInfo.ArgumentList.Add("$PSVersionTable.PSVersion.Major");

                using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("pwsh did not start.");
                process.StandardOutput.ReadToEnd();
                process.StandardError.ReadToEnd();

                if (!process.WaitForExit(60000))
                {
                    process.Kill(entireProcessTree: true);
                    return "pwsh (PowerShell 7) did not answer within 60 seconds; the Docker conformance harnesses are PowerShell scripts.";
                }

                return process.ExitCode == 0 ? null : "pwsh (PowerShell 7) exited with " + process.ExitCode + "; the Docker conformance harnesses are PowerShell scripts.";
            }
            catch (Exception exception) when (exception is Win32Exception || exception is InvalidOperationException)
            {
                return "pwsh (PowerShell 7) is not installed; the Docker conformance harnesses are PowerShell scripts: " + exception.Message;
            }
        }
    }
}
