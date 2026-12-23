namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Net.Sockets;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Drives one server with mutated requests over real connections and checks the [MS-SMB2] 3.3.5.2 outcome of
    /// each: the request fails with an error response or the connection is closed. After every mutated request an
    /// ECHO probe must be answered or the connection must be gone within <see cref="ProbeTimeout" />; the server must
    /// record no exception other than a protocol rejection, must send only parseable frames, and must not allocate
    /// more than <see cref="AllocationLimit" /> for one request. At the end every connection and every shared-state
    /// entry must be released, and threads and the managed heap must be back near where they started.
    /// </summary>
    internal sealed class HardeningWireFuzzer
    {
        internal static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(10);

        internal const long AllocationLimit = 64L * 1024L * 1024L;

        private readonly List<HardeningFinding> _Findings = new List<HardeningFinding>();
        private readonly HashSet<string> _Seen = new HashSet<string>(StringComparer.Ordinal);

        internal HardeningWireFuzzer(string target, HardeningServer server)
        {
            Target = target;
            Server = server;
        }

        internal string Target { get; }

        internal HardeningServer Server { get; }

        internal int Iterations { get; private set; }

        internal int Answered { get; private set; }

        internal int Disconnected { get; private set; }

        internal IReadOnlyList<HardeningFinding> Findings
        {
            get
            {
                return _Findings;
            }
        }

        /// <summary>
        /// Send one mutated frame payload on <paramref name="connection" />, then an ECHO probe (when
        /// <paramref name="probe" /> is set), and classify the outcome.
        /// </summary>
        internal async Task<HardeningProbeOutcome> SendAndProbeAsync(ComplianceConnection connection, byte[] payload, bool probe, int iteration, CancellationToken token)
        {
            long allocatedBefore = GC.GetTotalAllocatedBytes(false);
            HardeningProbeOutcome outcome;

            try
            {
                await connection.SendFrameAsync(payload, token).ConfigureAwait(false);
                outcome = probe ? await ProbeAsync(connection, token).ConfigureAwait(false) : await DrainOrDisconnectAsync(connection, token).ConfigureAwait(false);
            }
            catch (IOException)
            {
                outcome = HardeningProbeOutcome.Disconnected;
            }
            catch (SocketException)
            {
                outcome = HardeningProbeOutcome.Disconnected;
            }

            long allocated = GC.GetTotalAllocatedBytes(false) - allocatedBefore;
            Record(iteration, payload, outcome, allocated);
            return outcome;
        }

        internal void Record(int iteration, byte[] payload, HardeningProbeOutcome outcome, long allocated)
        {
            Iterations++;

            if (outcome == HardeningProbeOutcome.Answered)
            {
                Answered++;
            }
            else if (outcome == HardeningProbeOutcome.Disconnected)
            {
                Disconnected++;
            }
            else
            {
                Add(iteration, outcome == HardeningProbeOutcome.TimedOut ? "hang" : "bad-response", outcome == HardeningProbeOutcome.TimedOut ? "no answer to the ECHO probe and no disconnect within " + ProbeTimeout.TotalSeconds + " s" : "the server sent a frame that does not parse", payload);
            }

            if (allocated > AllocationLimit + (64L * payload.Length))
            {
                Add(iteration, "allocation", allocated.ToString(CultureInfo.InvariantCulture) + " bytes allocated while handling a " + payload.Length.ToString(CultureInfo.InvariantCulture) + "-byte frame", payload);
            }

            foreach (string unexpected in Server.DrainUnexpected())
            {
                Add(iteration, "exception", unexpected, payload);
            }
        }

        internal void Add(int iteration, string kind, string detail, byte[] payload)
        {
            if (_Seen.Add(kind + "|" + detail))
            {
                _Findings.Add(new HardeningFinding(Target, iteration, kind, detail, payload));
            }
        }

        /// <summary>
        /// Open a fuzzing connection that closes with a reset, retrying for a while when the host has no free port.
        /// </summary>
        internal static async Task<ComplianceConnection> ConnectAsync(int port, CancellationToken token)
        {
            Stopwatch watch = Stopwatch.StartNew();

            while (true)
            {
                try
                {
                    ComplianceConnection connection = await ComplianceConnection.ConnectAsync(port, token).ConfigureAwait(false);
                    connection.UseAbortiveClose();
                    return connection;
                }
                catch (SocketException) when (watch.Elapsed < TimeSpan.FromSeconds(60))
                {
                    await Task.Delay(100, token).ConfigureAwait(false);
                }
            }
        }

        /// <summary>
        /// Send an ECHO and read until its response arrives or the connection closes.
        /// </summary>
        internal static async Task<HardeningProbeOutcome> ProbeAsync(ComplianceConnection connection, CancellationToken token)
        {
            ulong probeId;

            try
            {
                probeId = await connection.SendAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditRequest = 16 }, token).ConfigureAwait(false);
            }
            catch (IOException)
            {
                return HardeningProbeOutcome.Disconnected;
            }
            catch (SocketException)
            {
                return HardeningProbeOutcome.Disconnected;
            }

            Stopwatch watch = Stopwatch.StartNew();

            while (true)
            {
                TimeSpan remaining = ProbeTimeout - watch.Elapsed;

                if (remaining <= TimeSpan.Zero)
                {
                    return HardeningProbeOutcome.TimedOut;
                }

                try
                {
                    ComplianceFrame? frame = await connection.TryReceiveFrameAsync(token, remaining).ConfigureAwait(false);

                    if (frame == null)
                    {
                        return HardeningProbeOutcome.Disconnected;
                    }

                    foreach (ComplianceMessage message in frame.Messages)
                    {
                        bool interim = message.Status == NtStatus.Pending && message.Header.IsAsync;

                        if (message.Header.MessageId == probeId && !interim)
                        {
                            return HardeningProbeOutcome.Answered;
                        }
                    }
                }
                catch (TimeoutException)
                {
                    return HardeningProbeOutcome.TimedOut;
                }
                catch (IOException)
                {
                    return HardeningProbeOutcome.Disconnected;
                }
                catch (SocketException)
                {
                    return HardeningProbeOutcome.Disconnected;
                }
                catch (ComplianceWireException exception) when (exception.Message.Contains("closed the connection", StringComparison.Ordinal))
                {
                    return HardeningProbeOutcome.Disconnected;
                }
                catch (ComplianceWireException)
                {
                    return HardeningProbeOutcome.BadResponse;
                }
                catch (ProtocolEncodingException)
                {
                    return HardeningProbeOutcome.BadResponse;
                }
                catch (ProtocolValidationException)
                {
                    return HardeningProbeOutcome.BadResponse;
                }
            }
        }

        /// <summary>
        /// Read whatever the server sends until it closes the connection or has been quiet for a short while; used
        /// before negotiation, where an ECHO probe would itself be a protocol violation.
        /// </summary>
        internal static async Task<HardeningProbeOutcome> DrainOrDisconnectAsync(ComplianceConnection connection, CancellationToken token)
        {
            try
            {
                ComplianceFrame? frame = await connection.TryReceiveFrameAsync(token, ProbeTimeout).ConfigureAwait(false);
                return frame == null ? HardeningProbeOutcome.Disconnected : HardeningProbeOutcome.Answered;
            }
            catch (TimeoutException)
            {
                return HardeningProbeOutcome.TimedOut;
            }
            catch (IOException)
            {
                return HardeningProbeOutcome.Disconnected;
            }
            catch (SocketException)
            {
                return HardeningProbeOutcome.Disconnected;
            }
            catch (ComplianceWireException exception) when (exception.Message.Contains("closed the connection", StringComparison.Ordinal))
            {
                return HardeningProbeOutcome.Disconnected;
            }
            catch (ComplianceWireException)
            {
                return HardeningProbeOutcome.BadResponse;
            }
            catch (ProtocolEncodingException)
            {
                return HardeningProbeOutcome.BadResponse;
            }
        }

        /// <summary>
        /// Fail with every finding, or with a summary line that the caller can log.
        /// </summary>
        internal string ThrowIfFindings()
        {
            string summary = Target + ": " + Iterations.ToString(CultureInfo.InvariantCulture) + " mutated frames, " + Answered.ToString(CultureInfo.InvariantCulture) + " answered, " + Disconnected.ToString(CultureInfo.InvariantCulture) + " disconnected";

            if (_Findings.Count == 0)
            {
                return summary;
            }

            StringBuilder builder = new StringBuilder();
            builder.Append(summary).Append("; ").Append(_Findings.Count.ToString(CultureInfo.InvariantCulture)).Append(" distinct findings:");

            for (int index = 0; index < Math.Min(8, _Findings.Count); index++)
            {
                builder.AppendLine().Append(_Findings[index]);
            }

            throw new InvalidOperationException(builder.ToString());
        }
    }
}
