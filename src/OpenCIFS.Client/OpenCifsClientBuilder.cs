namespace OpenCIFS.Client
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Builder for the primary OpenCIFS client happy-path surface.
    /// </summary>
    public sealed class OpenCifsClientBuilder
    {
        /// <summary>
        /// Set the remote host name or address.
        /// </summary>
        /// <param name="serverName">Remote host name or address.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithServer(string serverName)
        {
            if (string.IsNullOrWhiteSpace(serverName))
            {
                throw new ArgumentNullException(nameof(serverName), "ServerName cannot be null or whitespace.");
            }

            _ServerName = serverName;
            return this;
        }

        /// <summary>
        /// Set the remote host name or address and direct-TCP port.
        /// </summary>
        /// <param name="serverName">Remote host name or address.</param>
        /// <param name="serverPort">Remote direct-TCP port.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithServer(string serverName, int serverPort)
        {
            return WithServer(serverName).WithPort(serverPort);
        }

        /// <summary>
        /// Set the remote direct-TCP port.
        /// </summary>
        /// <param name="serverPort">Remote direct-TCP port.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithPort(int serverPort)
        {
            _ServerPort = Math.Clamp(serverPort, 1, 65535);
            return this;
        }

        /// <summary>
        /// Set the supported dialect range.
        /// </summary>
        /// <param name="minimumDialect">Minimum negotiated dialect.</param>
        /// <param name="maximumDialect">Maximum negotiated dialect.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithDialectRange(SmbDialect minimumDialect, SmbDialect maximumDialect)
        {
            _MinimumDialect = minimumDialect;
            _MaximumDialect = maximumDialect;
            return this;
        }

        /// <summary>
        /// Set whether signing is required.
        /// </summary>
        /// <param name="requireSigning">Whether signing is required.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithSigningRequired(bool requireSigning = true)
        {
            _RequireSigning = requireSigning;
            return this;
        }

        /// <summary>
        /// Set whether encryption should be preferred when supported.
        /// </summary>
        /// <param name="preferEncryption">Whether encryption should be preferred.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithPreferredEncryption(bool preferEncryption = true)
        {
            _PreferEncryption = preferEncryption;
            return this;
        }

        /// <summary>
        /// Set the connection timeout in milliseconds.
        /// </summary>
        /// <param name="connectTimeoutMs">Connection timeout in milliseconds.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithConnectTimeoutMs(int connectTimeoutMs)
        {
            _ConnectTimeoutMs = Math.Clamp(connectTimeoutMs, 1000, 300000);
            return this;
        }

        /// <summary>
        /// Set the upper bound on the graceful TREE_DISCONNECT and LOGOFF exchange when the client is disposed or
        /// disconnected (see <see cref="OpenCifsClientOptions.DisconnectTimeoutMs"/>).
        /// </summary>
        /// <param name="disconnectTimeoutMs">Disconnect timeout in milliseconds. Default <c>5000</c>, clamped to 100 through 300000.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithDisconnectTimeoutMs(int disconnectTimeoutMs)
        {
            _DisconnectTimeoutMs = Math.Clamp(disconnectTimeoutMs, 100, 300000);
            return this;
        }

        /// <summary>
        /// Set the request expiration ([MS-SMB2] 3.2.6.1; see <see cref="OpenCifsClientOptions.RequestTimeoutMs"/>).
        /// </summary>
        /// <param name="requestTimeoutMs">Request timeout in milliseconds. Default <c>60000</c>; <c>0</c> or less turns expiration off; otherwise clamped to 1000 through 86400000.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithRequestTimeoutMs(int requestTimeoutMs)
        {
            _RequestTimeoutMs = requestTimeoutMs <= 0 ? 0 : Math.Clamp(requestTimeoutMs, 1000, 86400000);
            return this;
        }

        /// <summary>
        /// Set the optional DFS site name for bounded DFS referral requests.
        /// </summary>
        /// <param name="dfsSiteName">DFS site name, or an empty string to omit it.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithDfsSiteName(string? dfsSiteName)
        {
            _DfsSiteName = dfsSiteName ?? string.Empty;
            return this;
        }

        /// <summary>
        /// Set the bounded DFS referral cache capacity.
        /// </summary>
        /// <param name="dfsReferralCacheCapacity">Maximum referral entries to retain.</param>
        /// <returns>The current builder.</returns>
        public OpenCifsClientBuilder WithDfsReferralCacheCapacity(int dfsReferralCacheCapacity)
        {
            _DfsReferralCacheCapacity = Math.Clamp(dfsReferralCacheCapacity, 1, 65535);
            return this;
        }

        /// <summary>
        /// Build immutable validated client settings.
        /// </summary>
        /// <returns>Immutable validated client settings.</returns>
        public OpenCifsClientSettings BuildSettings()
        {
            return new OpenCifsClientSettings(
                _ServerName,
                _ServerPort,
                _MinimumDialect,
                _MaximumDialect,
                _RequireSigning,
                _PreferEncryption,
                _ConnectTimeoutMs,
                _DfsSiteName,
                _DfsReferralCacheCapacity,
                _DisconnectTimeoutMs,
                _RequestTimeoutMs);
        }

        /// <summary>
        /// Build the primary OpenCIFS client surface.
        /// </summary>
        /// <returns>The configured OpenCIFS client.</returns>
        public OpenCifsClient Build()
        {
            return new OpenCifsClient(BuildSettings());
        }

        private string _ServerName = "127.0.0.1";
        private int _ServerPort = 445;
        private SmbDialect _MinimumDialect = SmbDialect.Smb2002;
        private SmbDialect _MaximumDialect = SmbDialect.Smb311;
        private bool _RequireSigning = true;
        private bool _PreferEncryption = true;
        private int _ConnectTimeoutMs = 30000;
        private string _DfsSiteName = string.Empty;
        private int _DfsReferralCacheCapacity = 128;
        private int _DisconnectTimeoutMs = 5000;
        private int _RequestTimeoutMs = 60000;
    }
}
