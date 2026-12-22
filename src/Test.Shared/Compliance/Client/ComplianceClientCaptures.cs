namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Runs <see cref="ComplianceClientWorkload" /> once per dialect and lane through a recording proxy and caches the
    /// decoded traffic, so every wire check of that dialect and lane inspects the same run. Thread-safe.
    /// </summary>
    internal static class ComplianceClientCaptures
    {
        private static readonly TimeSpan CaptureTimeout = TimeSpan.FromMinutes(3);
        private static readonly Dictionary<string, Task<ComplianceClientCapture>> _Captures = new Dictionary<string, Task<ComplianceClientCapture>>(StringComparer.Ordinal);
        private static readonly object _Lock = new object();

        internal static Task<ComplianceClientCapture> GetAsync(SmbDialect dialect, ComplianceClientLane lane)
        {
            string key = dialect + "/" + lane;

            lock (_Lock)
            {
                if (!_Captures.TryGetValue(key, out Task<ComplianceClientCapture>? capture))
                {
                    capture = Task.Run(() => RunAsync(dialect, lane));
                    _Captures[key] = capture;
                }

                return capture;
            }
        }

        private static async Task<ComplianceClientCapture> RunAsync(SmbDialect dialect, ComplianceClientLane lane)
        {
            using CancellationTokenSource timeout = new CancellationTokenSource(CaptureTimeout);
            CancellationToken token = timeout.Token;
            bool encrypted = lane == ComplianceClientLane.InProcessEncrypted || lane == ComplianceClientLane.SambaEncrypted;

            if (lane == ComplianceClientLane.InProcessSigned || lane == ComplianceClientLane.InProcessEncrypted)
            {
                await using ComplianceServer server = await ComplianceServer.StartAsync(
                    options =>
                    {
                        options.RequireSigning = !encrypted;
                        options.RequireEncryptionForSmb3 = encrypted;
                    },
                    token).ConfigureAwait(false);

                try
                {
                    return await CaptureAsync(dialect, lane, "127.0.0.1", server.Port, ComplianceServer.ShareName, encrypted, token).ConfigureAwait(false);
                }
                catch (Exception exception) when (!(exception is OperationCanceledException))
                {
                    throw new ComplianceWireException("The " + lane + " capture failed: " + exception.GetType().Name + ": " + exception.Message + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics, exception);
                }
            }

            await using ComplianceClientSambaPeer samba = await ComplianceClientSambaPeer.StartAsync(dialect, encrypted, token).ConfigureAwait(false);

            try
            {
                return await CaptureAsync(dialect, lane, "127.0.0.1", samba.Port, ComplianceClientSambaPeer.ShareName, encrypted, token).ConfigureAwait(false);
            }
            catch (Exception exception) when (!(exception is OperationCanceledException))
            {
                string logs = await samba.LogsAsync(CancellationToken.None).ConfigureAwait(false);
                throw new ComplianceWireException("The " + lane + " capture failed: " + exception.GetType().Name + ": " + exception.Message + Environment.NewLine + "smbd:" + Environment.NewLine + logs, exception);
            }
        }

        private static async Task<ComplianceClientCapture> CaptureAsync(SmbDialect dialect, ComplianceClientLane lane, string host, int port, string shareName, bool encrypted, CancellationToken token)
        {
            await using ComplianceClientProxy proxy = ComplianceClientProxy.Start(host, port);
            OpenCifsClientOptions options = ComplianceClientSupport.PinnedOptions(dialect, proxy.Port, requireSigning: true, preferEncryption: encrypted);
            SmbDialect? negotiated;
            SmbCipherAlgorithmId? cipher;
            SigningAlgorithmId? signing;
            bool sessionEncrypted;
            bool signingRequired;
            bool validated;

            await using (OpenCifsClientConnection client = await ComplianceClientSupport.ConnectAsync(options, token).ConfigureAwait(false))
            {
                negotiated = client.Session.NegotiatedDialect;
                cipher = client.Session.NegotiatedCipher;
                signing = client.Session.NegotiatedSigningAlgorithm;
                sessionEncrypted = client.Session.IsSessionEncryptionRequired;
                signingRequired = client.Session.IsSigningRequired;
                await ComplianceClientWorkload.RunAsync(client, dialect, shareName, token).ConfigureAwait(false);
                validated = client.Session.IsSecureNegotiateValidated;
                await client.DisconnectAsync(token).ConfigureAwait(false);
            }

            // Let the last frames cross the proxy before decoding.
            await Task.Delay(100, token).ConfigureAwait(false);
            List<ComplianceClientWireMessage> messages = proxy.Decode(ComplianceServer.Password);
            return new ComplianceClientCapture(dialect, lane, messages)
            {
                NegotiatedDialect = negotiated,
                NegotiatedCipher = cipher,
                NegotiatedSigningAlgorithm = signing,
                SessionEncrypted = sessionEncrypted,
                SigningRequired = signingRequired,
                SecureNegotiateValidated = validated
            };
        }
    }
}
