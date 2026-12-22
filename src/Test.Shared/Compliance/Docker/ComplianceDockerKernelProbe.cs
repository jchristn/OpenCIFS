namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using OpenCIFS.Security.Tests.Shared;

    /// <summary>
    /// Asks the Docker kernel, once per process, which mount.cifs dialect and option combinations it accepts. Each
    /// combination is mounted in a privileged container against 127.0.0.1 in the container's own network namespace,
    /// where nothing listens: "Connection refused" means the kernel accepted the options and tried to connect, any
    /// other failure means it refused them before sending SMB traffic, and the kernel log line says why.
    /// </summary>
    internal static class ComplianceDockerKernelProbe
    {
        private const string ProbeScript =
            "mkdir -p /mnt/p; " +
            "for lane in $LANES; do v=${lane%%:*}; o=${lane#*:}; opts=\"username=a,password=b,vers=$v\"; " +
            "if [ \"$o\" != plain ]; then opts=\"$opts,$o\"; fi; " +
            "out=$(mount -t cifs //127.0.0.1/share /mnt/p -o \"$opts\" 2>&1); " +
            "if [ $? -eq 0 ]; then umount /mnt/p; echo \"LANE $lane OK\"; " +
            "elif echo \"$out\" | grep -q 'Connection refused'; then echo \"LANE $lane OK\"; " +
            "else echo \"LANE $lane REFUSED $(uname -r)|$(dmesg 2>/dev/null | grep -E 'CIFS|cifs' | tail -n 1 | sed 's/^\\[[^]]*\\] *//')|$(echo $out | head -c 160)\"; fi; done";

        private static readonly Lazy<Dictionary<string, string>> _Refusals = new Lazy<Dictionary<string, string>>(Probe, LazyThreadSafetyMode.ExecutionAndPublication);

        /// <summary>
        /// Reason the kernel refuses <c>vers=<paramref name="mountVersion" /></c> with the variant's option
        /// (<c>plain</c>, <c>sign</c>, <c>seal</c>), or <c>null</c> when it accepts it.
        /// </summary>
        internal static string? RefusalReason(string mountVersion, string variant)
        {
            Dictionary<string, string> refusals = _Refusals.Value;

            if (refusals.TryGetValue("probe", out string? probeFailure))
            {
                return "The mount.cifs kernel probe container failed: " + probeFailure;
            }

            return refusals.TryGetValue(mountVersion + ":" + variant, out string? reason) ? reason : null;
        }

        private static Dictionary<string, string> Probe()
        {
            Dictionary<string, string> refusals = new Dictionary<string, string>(StringComparer.Ordinal);
            List<string> arguments = new List<string>
            {
                "run", "--rm", "--privileged", "--name", ComplianceDockerEnvironment.NamePrefix + "-kprobe-" + Guid.NewGuid().ToString("N").Substring(0, 8),
                "--label", SecurityDocker.RunLabel,
                "-e", "LANES=2.0:plain 2.0:sign 2.1:plain 2.1:sign 3.0:plain 3.0:sign 3.0:seal 3.02:plain 3.02:sign 3.02:seal 3.1.1:plain 3.1.1:sign 3.1.1:seal",
                "debian:bookworm-slim", "sh", "-c", ProbeScript
            };

            try
            {
                SecurityProcessResult result = SecurityDocker.RunAsync(arguments, TimeSpan.FromMinutes(3), CancellationToken.None).GetAwaiter().GetResult();

                foreach (string line in result.Output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string[] parts = line.Trim().Split(new[] { ' ' }, 4);

                    if (parts.Length == 4 && parts[0] == "LANE" && parts[2] == "REFUSED")
                    {
                        string[] detail = parts[3].Split('|');
                        string kernelMessage = detail.Length > 1 && detail[1].Trim().Length != 0 ? detail[1].Trim() : (detail.Length > 2 ? detail[2].Trim() : string.Empty);
                        string[] lane = parts[1].Split(':');
                        refusals[parts[1]] = "The Linux kernel " + detail[0].Trim() + " refuses mount.cifs vers=" + lane[0] + (lane.Length > 1 && lane[1] != "plain" ? "," + lane[1] : string.Empty) + " before any SMB traffic reaches the server: " + kernelMessage;
                    }
                }
            }
            catch (Exception exception) when (exception is TimeoutException || exception is InvalidOperationException || exception is System.ComponentModel.Win32Exception)
            {
                refusals["probe"] = exception.Message;
            }

            return refusals;
        }
    }
}
