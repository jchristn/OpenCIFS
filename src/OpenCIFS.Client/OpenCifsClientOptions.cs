namespace OpenCIFS.Client
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Client bootstrap options for OpenCIFS.
    /// </summary>
    public sealed class OpenCifsClientOptions
    {
        /// <summary>
        /// Remote host name or address.
        /// Default value: <c>127.0.0.1</c>.
        /// </summary>
        public string ServerName
        {
            get
            {
                return _ServerName;
            }
            set
            {
                if (String.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(ServerName), "ServerName cannot be null or whitespace.");
                }

                _ServerName = value;
            }
        }

        /// <summary>
        /// Remote TCP port.
        /// Default value: <c>445</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65535</c>.
        /// </summary>
        public int ServerPort
        {
            get
            {
                return _ServerPort;
            }
            set
            {
                _ServerPort = Math.Clamp(value, 1, 65535);
            }
        }

        /// <summary>
        /// Minimum negotiated dialect.
        /// Default value: <see cref="SmbDialect.Smb2002" />.
        /// </summary>
        public SmbDialect MinimumDialect { get; set; } = SmbDialect.Smb2002;

        /// <summary>
        /// Maximum negotiated dialect.
        /// Default value: <see cref="SmbDialect.Smb311" />.
        /// </summary>
        public SmbDialect MaximumDialect { get; set; } = SmbDialect.Smb311;

        /// <summary>
        /// Whether signing should be required.
        /// Default value: <c>true</c>.
        /// </summary>
        public bool RequireSigning { get; set; } = true;

        /// <summary>
        /// Whether encryption should be preferred when the dialect supports it.
        /// Default value: <c>true</c>.
        /// </summary>
        public bool PreferEncryption { get; set; } = true;

        /// <summary>
        /// Connection timeout in milliseconds.
        /// Default value: <c>30000</c>.
        /// Minimum value: <c>1000</c>.
        /// Maximum value: <c>300000</c>.
        /// </summary>
        public int ConnectTimeoutMs
        {
            get
            {
                return _ConnectTimeoutMs;
            }
            set
            {
                _ConnectTimeoutMs = Math.Clamp(value, 1000, 300000);
            }
        }

        /// <summary>
        /// Upper bound in milliseconds on the graceful end of a session ([MS-SMB2] 3.2.4.22 TREE_DISCONNECT and 3.2.4.23
        /// LOGOFF) during <c>DisposeAsync</c>, <c>Dispose</c> and <c>DisconnectAsync</c>, including the wait for an
        /// operation still running on the connection. When the server does not answer in time (it is gone, the session
        /// expired, or a response is lost) the client stops waiting, closes the transport and completes; as the Request
        /// Expiration Timer of [MS-SMB2] 3.2.6.1 allows, the unanswered request is treated as failed.
        /// Default value: <c>5000</c>.
        /// Minimum value: <c>100</c>.
        /// Maximum value: <c>300000</c>.
        /// </summary>
        public int DisconnectTimeoutMs
        {
            get
            {
                return _DisconnectTimeoutMs;
            }
            set
            {
                _DisconnectTimeoutMs = Math.Clamp(value, 100, 300000);
            }
        }

        /// <summary>
        /// Optional DFS site name to include in bounded DFS_GET_REFERRALS_EX requests.
        /// Default value: an empty string.
        /// </summary>
        public string DfsSiteName { get; set; } = string.Empty;

        /// <summary>
        /// Maximum number of DFS referral entries retained in the bounded in-memory cache.
        /// Default value: <c>128</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65535</c>.
        /// </summary>
        public int DfsReferralCacheCapacity
        {
            get
            {
                return _DfsReferralCacheCapacity;
            }
            set
            {
                _DfsReferralCacheCapacity = Math.Clamp(value, 1, 65535);
            }
        }

        /// <summary>
        /// Validate option combinations.
        /// </summary>
        /// <exception cref="ArgumentException">Thrown when the configured dialect range is invalid.</exception>
        public void Validate()
        {
            if (MaximumDialect < MinimumDialect)
            {
                throw new ArgumentException("MaximumDialect must be greater than or equal to MinimumDialect.", nameof(MaximumDialect));
            }
        }

        private string _ServerName = "127.0.0.1";
        private int _ServerPort = 445;
        private int _ConnectTimeoutMs = 30000;
        private int _DisconnectTimeoutMs = 5000;
        private int _DfsReferralCacheCapacity = 128;
    }
}
