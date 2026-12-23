namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// Server bootstrap options for OpenCIFS.
    /// </summary>
    public sealed class OpenCifsServerOptions
    {
        /// <summary>
        /// Server display name.
        /// Default value: <c>OpenCIFS</c>.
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
        /// Local bind address.
        /// Default value: <c>127.0.0.1</c>.
        /// </summary>
        public string BindAddress
        {
            get
            {
                return _BindAddress;
            }
            set
            {
                if (String.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(BindAddress), "BindAddress cannot be null or whitespace.");
                }

                _BindAddress = value;
            }
        }

        /// <summary>
        /// Local bind port.
        /// Default value: <c>4450</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65535</c>.
        /// </summary>
        public int BindPort
        {
            get
            {
                return _BindPort;
            }
            set
            {
                _BindPort = Math.Clamp(value, 1, 65535);
            }
        }

        /// <summary>
        /// Legacy fallback share name exposed when no explicit share registrations are provided.
        /// Default value: <c>share</c>.
        /// </summary>
        public string ShareName
        {
            get
            {
                return _ShareName;
            }
            set
            {
                if (String.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(ShareName), "ShareName cannot be null or whitespace.");
                }

                _ShareName = value;
            }
        }

        /// <summary>
        /// Legacy fallback filesystem path used when no explicit share registrations are provided.
        /// Default value: <c>SampleShare</c>.
        /// </summary>
        public string SharePath
        {
            get
            {
                return _SharePath;
            }
            set
            {
                if (String.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(SharePath), "SharePath cannot be null or whitespace.");
                }

                _SharePath = value;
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
        /// Whether message signing is required.
        /// Default value: <c>true</c>.
        /// </summary>
        public bool RequireSigning { get; set; } = true;

        /// <summary>
        /// Authentication mechanism accepted for SMB session setup.
        /// Default value: <see cref="OpenCifsAuthenticationMechanism.Ntlm" />.
        /// </summary>
        public OpenCifsAuthenticationMechanism AuthenticationMechanism
        {
            get
            {
                return _AuthenticationMechanism;
            }
            set
            {
                if (!Enum.IsDefined(typeof(OpenCifsAuthenticationMechanism), value))
                {
                    throw new ArgumentOutOfRangeException(nameof(AuthenticationMechanism), "The authentication mechanism is not recognized.");
                }

                _AuthenticationMechanism = value;
            }
        }

        /// <summary>
        /// Whether NTLMv2 is required.
        /// OpenCIFS implements only NTLMv2: NTLMv1, NTLM2 session security, and LM responses are always refused with
        /// <c>STATUS_LOGON_FAILURE</c>, so this value must remain <c>true</c>; <see cref="Validate" /> rejects <c>false</c>.
        /// Default value: <c>true</c>.
        /// </summary>
        public bool RequireNtlmV2 { get; set; } = true;

        /// <summary>
        /// Whether anonymous (null session) NTLM authentication is accepted ([MS-NLMP] 3.2.5.1.2: empty user name, empty
        /// <c>NtChallengeResponse</c>, and an empty or <c>Z(1)</c> <c>LmChallengeResponse</c>).
        /// An accepted anonymous session carries <c>SMB2_SESSION_FLAG_IS_NULL</c>, has no session key, and so can neither
        /// sign nor encrypt. Anonymous sessions are therefore refused with <c>STATUS_ACCESS_DENIED</c> while
        /// <see cref="RequireSigning" /> is <c>true</c>, while <see cref="RequireEncryptionForSmb3" /> is <c>true</c> and
        /// the connection negotiated an SMB 3.x dialect, or when the client's SESSION_SETUP request sets
        /// <c>SMB2_NEGOTIATE_SIGNING_REQUIRED</c> ([MS-SMB2] 3.3.5.5.3 steps 5, 10, and 11).
        /// Default value: <c>false</c>.
        /// </summary>
        public bool AllowAnonymous { get; set; } = false;

        /// <summary>
        /// Whether guest sessions are accepted. A session becomes a guest session when the client authenticates as
        /// <see cref="GuestUserName" /> (with any password), or, when <see cref="MapUnknownUsersToGuest" /> is <c>true</c>,
        /// as a user that no credential resolver knows. A guest session carries <c>SMB2_SESSION_FLAG_IS_GUEST</c>, has no
        /// session key, and so can neither sign nor encrypt; it is refused with <c>STATUS_ACCESS_DENIED</c> under the same
        /// signing and encryption conditions as <see cref="AllowAnonymous" />.
        /// Default value: <c>false</c>.
        /// </summary>
        public bool AllowGuest { get; set; } = false;

        /// <summary>
        /// User name that selects a guest session when <see cref="AllowGuest" /> is <c>true</c>. Compared case-insensitively;
        /// the domain is ignored.
        /// Default value: <c>Guest</c>.
        /// </summary>
        public string GuestUserName
        {
            get
            {
                return _GuestUserName;
            }
            set
            {
                if (String.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(GuestUserName), "GuestUserName cannot be null or whitespace.");
                }

                _GuestUserName = value;
            }
        }

        /// <summary>
        /// Whether a user that no credential resolver knows is given a guest session instead of <c>STATUS_LOGON_FAILURE</c>
        /// (the behavior Samba calls <c>map to guest = bad user</c>). Has no effect unless <see cref="AllowGuest" /> is
        /// <c>true</c>. A known user with a wrong password is always refused.
        /// Default value: <c>false</c>.
        /// </summary>
        public bool MapUnknownUsersToGuest { get; set; } = false;

        /// <summary>
        /// Optional host credential store consulted for NTLM authentication after the accounts registered with
        /// <see cref="OpenCifsServerHost.RegisterAccount(OpenCifsServerAccount)" /> or the builder decline a user.
        /// The resolver returns the NT one-way function value, so the library never needs a plaintext password.
        /// Default value: <c>null</c>.
        /// </summary>
        public IOpenCifsCredentialResolver? CredentialResolver { get; set; }

        /// <summary>
        /// Host acceptor that enables Kerberos session setup (SPNEGO with Kerberos V5, [MS-SMB2] 3.3.5.5, [MS-KILE]). It
        /// supplies service keys and maps client principals to session identities; the server validates tickets and
        /// authenticators itself. When set, the server offers the Kerberos OIDs (1.2.840.48018.1.2.2 and
        /// 1.2.840.113554.1.2.2) beside NTLM in its NEGOTIATE response and accepts a Kerberos AP-REQ in SESSION_SETUP;
        /// with <see cref="AuthenticationMechanism" /> set to <see cref="OpenCifsAuthenticationMechanism.Kerberos" />
        /// it offers and accepts Kerberos only. See <see cref="OpenCifsKerberosKeytabAcceptor" /> and
        /// docs/smb311-and-authentication.md.
        /// Default value: <c>null</c> (Kerberos is not offered).
        /// </summary>
        public IOpenCifsKerberosAcceptor? KerberosAcceptor { get; set; }

        /// <summary>
        /// Largest difference allowed between the server clock and an authenticator's client time, and the slack applied
        /// to ticket start and end times (RFC 4120 section 3.2.3, KRB_AP_ERR_SKEW). Replayed authenticators are detected
        /// within this window.
        /// Default value: 5 minutes. Minimum: 1 second. Maximum: 1 day.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when outside the range.</exception>
        public TimeSpan KerberosMaximumClockSkew
        {
            get
            {
                return _KerberosMaximumClockSkew;
            }
            set
            {
                if (value < TimeSpan.FromSeconds(1) || value > TimeSpan.FromDays(1))
                {
                    throw new ArgumentOutOfRangeException(nameof(KerberosMaximumClockSkew), "KerberosMaximumClockSkew must be between 1 second and 1 day.");
                }

                _KerberosMaximumClockSkew = value;
            }
        }

        /// <summary>
        /// Cache of accepted Kerberos authenticators used to refuse replays (RFC 4120 section 3.2.3). Servers behind a
        /// load balancer that accept the same service principal should share one implementation.
        /// Default value: a new <see cref="OpenCifsKerberosInMemoryReplayCache" /> per options instance.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to <c>null</c>.</exception>
        public IOpenCifsKerberosReplayCache KerberosReplayCache
        {
            get
            {
                return _KerberosReplayCache;
            }
            set
            {
                _KerberosReplayCache = value ?? throw new ArgumentNullException(nameof(KerberosReplayCache), "KerberosReplayCache cannot be null.");
            }
        }

        /// <summary>
        /// Kerberos encryption types accepted for tickets and session keys: aes256-cts-hmac-sha1-96 and
        /// aes128-cts-hmac-sha1-96 (RFC 3962), and aes256-cts-hmac-sha384-192 and aes128-cts-hmac-sha256-128 (RFC 8009).
        /// A ticket of another type fails with <c>SEC_E_NO_CREDENTIALS</c>. DES, triple DES, and RC4-HMAC are not
        /// implemented and cannot be listed.
        /// Default value: all four AES types.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to <c>null</c>.</exception>
        /// <exception cref="ArgumentException">Thrown when empty, duplicated, or containing a type that is not implemented.</exception>
        public IReadOnlyList<KerberosEncryptionType> KerberosEncryptionTypes
        {
            get
            {
                return _KerberosEncryptionTypes;
            }
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException(nameof(KerberosEncryptionTypes), "KerberosEncryptionTypes cannot be null.");
                }

                KerberosEncryptionType[] copy = new KerberosEncryptionType[value.Count];

                for (int index = 0; index < value.Count; index++)
                {
                    KerberosEncryptionType type = value[index];

                    if (!KerberosCryptography.IsSupported(type))
                    {
                        throw new ArgumentException("KerberosEncryptionTypes contains " + type + ", which is not implemented.", nameof(KerberosEncryptionTypes));
                    }

                    if (Array.IndexOf(copy, type, 0, index) >= 0)
                    {
                        throw new ArgumentException("KerberosEncryptionTypes cannot contain duplicates.", nameof(KerberosEncryptionTypes));
                    }

                    copy[index] = type;
                }

                if (copy.Length == 0)
                {
                    throw new ArgumentException("KerberosEncryptionTypes cannot be empty.", nameof(KerberosEncryptionTypes));
                }

                _KerberosEncryptionTypes = copy;
            }
        }

        /// <summary>
        /// Share authorization for disk shares that do not name their own (<see cref="OpenCifsServerShare.Authorizer" />,
        /// <see cref="OpenCifsServerShareBuilder.WithAuthorizer(IOpenCifsShareAuthorizer?)" />), including the implicit
        /// share of <see cref="ShareName" /> and <see cref="SharePath" />. It decides at every TREE_CONNECT whether the
        /// session may connect and with which <c>MaximalAccess</c> ([MS-SMB2] 3.3.5.7); CREATE and every later command
        /// are checked against that mask ([MS-SMB2] 3.3.5.9). IPC$ is not subject to it.
        /// Default value: <see cref="OpenCifsShareAccessPolicy.Default" /> (authenticated users read-write, guest
        /// sessions read-only, anonymous sessions denied).
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to <c>null</c>.</exception>
        public IOpenCifsShareAuthorizer ShareAuthorizer
        {
            get
            {
                return _ShareAuthorizer;
            }
            set
            {
                _ShareAuthorizer = value ?? throw new ArgumentNullException(nameof(ShareAuthorizer), "ShareAuthorizer cannot be null; use OpenCifsShareAccessPolicy.Default.");
            }
        }

        /// <summary>
        /// Whether SMB 3.x sessions should require encryption.
        /// For SMB 3.0 and 3.0.2 the client must advertise <c>SMB2_GLOBAL_CAP_ENCRYPTION</c>; for SMB 3.1.1 the
        /// negotiated cipher must be non-zero. Otherwise SESSION_SETUP fails with <c>STATUS_ACCESS_DENIED</c>
        /// ([MS-SMB2] 3.3.5.5).
        /// Default value: <c>true</c>.
        /// </summary>
        public bool RequireEncryptionForSmb3 { get; set; } = true;

        /// <summary>
        /// Whether a WRITE with <c>SMB2_WRITEFLAG_WRITE_THROUGH</c> is accepted on an open created without
        /// <c>FILE_NO_INTERMEDIATE_BUFFERING</c>. [MS-SMB2] 3.3.5.13 fails such a write with
        /// <c>STATUS_INVALID_PARAMETER</c> on SMB 2.1 and later; setting this to <c>true</c> accepts it and flushes the
        /// write to storage, for clients that set the flag on ordinary opens.
        /// Default value: <c>false</c>.
        /// </summary>
        public bool AllowWriteThroughWithoutNoIntermediateBuffering { get; set; }

        /// <summary>
        /// Whether the server supports directory leasing ([MS-SMB2] 3.3.5.4, 3.3.5.9.8, 3.3.5.9.11). When <c>true</c>,
        /// <c>SMB2_GLOBAL_CAP_DIRECTORY_LEASING</c> is advertised on SMB 3.0, 3.0.2 and 3.1.1 connections whose client
        /// sets it, and a lease requested on a directory open of such a connection is granted read caching, or read
        /// and handle caching (write caching is never granted on a directory, [MS-FSA] 2.1.5.17). The lease is broken
        /// to none when an entry of the directory is created, deleted, renamed into or out of it, or has its
        /// attributes, size or times changed, unless the change is made through an open whose parent lease key is the
        /// directory lease's key ([MS-FSA] 2.1.4.12 with PARENT_OBJECT, 2.1.4.12.2). A host that changes a directory
        /// outside SMB breaks its leases with <see cref="OpenCifsServerSharedState.BreakDirectoryCachingAsync" />.
        /// Every instance sharing one <see cref="SharedStateStore" /> must use the same value.
        /// Default value: <c>true</c>.
        /// </summary>
        public bool EnableDirectoryLeasing { get; set; } = true;

        /// <summary>
        /// Whether SMB1 is enabled.
        /// Default value: <c>false</c>.
        /// </summary>
        public bool EnableSmb1 { get; set; } = false;

        /// <summary>
        /// SMB 3.1.1 encryption ciphers in server preference order ([MS-SMB2] 3.3.5.4). The server selects the first
        /// entry the client also offers in its <c>SMB2_ENCRYPTION_CAPABILITIES</c> context, and answers with cipher
        /// <c>0</c> when there is no common cipher.
        /// Default value: AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM. Must be non-empty and free of duplicates.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to <c>null</c>.</exception>
        /// <exception cref="ArgumentException">Thrown when empty, duplicated, or containing an unknown cipher.</exception>
        public IReadOnlyList<SmbCipherAlgorithmId> EncryptionCiphers
        {
            get
            {
                return _EncryptionCiphers;
            }
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException(nameof(EncryptionCiphers), "EncryptionCiphers cannot be null.");
                }

                SmbCipherAlgorithmId[] copy = new SmbCipherAlgorithmId[value.Count];

                for (int index = 0; index < value.Count; index++)
                {
                    SmbCipherAlgorithmId cipher = value[index];

                    if (cipher != SmbCipherAlgorithmId.Aes128Ccm &&
                        cipher != SmbCipherAlgorithmId.Aes128Gcm &&
                        cipher != SmbCipherAlgorithmId.Aes256Ccm &&
                        cipher != SmbCipherAlgorithmId.Aes256Gcm)
                    {
                        throw new ArgumentException("EncryptionCiphers contains an unknown cipher identifier.", nameof(EncryptionCiphers));
                    }

                    if (Array.IndexOf(copy, cipher, 0, index) >= 0)
                    {
                        throw new ArgumentException("EncryptionCiphers cannot contain duplicates.", nameof(EncryptionCiphers));
                    }

                    copy[index] = cipher;
                }

                if (copy.Length == 0)
                {
                    throw new ArgumentException("EncryptionCiphers cannot be empty.", nameof(EncryptionCiphers));
                }

                _EncryptionCiphers = copy;
            }
        }

        /// <summary>
        /// SMB 3.1.1 signing algorithms in server preference order ([MS-SMB2] 3.3.5.4). The server selects the first
        /// entry the client also offers in its <c>SMB2_SIGNING_CAPABILITIES</c> context, and falls back to AES-CMAC when
        /// there is no common algorithm or the client sends no signing context.
        /// Default value: AES-GMAC, AES-CMAC, HMAC-SHA256. Must be non-empty and free of duplicates.
        /// </summary>
        /// <exception cref="ArgumentNullException">Thrown when set to <c>null</c>.</exception>
        /// <exception cref="ArgumentException">Thrown when empty, duplicated, or containing an unknown algorithm.</exception>
        public IReadOnlyList<SigningAlgorithmId> SigningAlgorithms
        {
            get
            {
                return _SigningAlgorithms;
            }
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException(nameof(SigningAlgorithms), "SigningAlgorithms cannot be null.");
                }

                SigningAlgorithmId[] copy = new SigningAlgorithmId[value.Count];

                for (int index = 0; index < value.Count; index++)
                {
                    SigningAlgorithmId algorithm = value[index];

                    if (algorithm != SigningAlgorithmId.HmacSha256 &&
                        algorithm != SigningAlgorithmId.AesCmac &&
                        algorithm != SigningAlgorithmId.AesGmac)
                    {
                        throw new ArgumentException("SigningAlgorithms contains an unknown signing algorithm identifier.", nameof(SigningAlgorithms));
                    }

                    if (Array.IndexOf(copy, algorithm, 0, index) >= 0)
                    {
                        throw new ArgumentException("SigningAlgorithms cannot contain duplicates.", nameof(SigningAlgorithms));
                    }

                    copy[index] = algorithm;
                }

                if (copy.Length == 0)
                {
                    throw new ArgumentException("SigningAlgorithms cannot be empty.", nameof(SigningAlgorithms));
                }

                _SigningAlgorithms = copy;
            }
        }

        /// <summary>
        /// Maximum SMB2 credits that may be granted to a client on a single connection.
        /// Default value: <c>64</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65535</c>.
        /// </summary>
        public int MaximumCredits
        {
            get
            {
                return _MaximumCredits;
            }
            set
            {
                _MaximumCredits = Math.Clamp(value, 1, UInt16.MaxValue);
            }
        }

        /// <summary>
        /// Most connections the direct-TCP listener serves at once. A connection accepted beyond it is closed at once,
        /// before anything is read from it.
        /// Default value: <c>1024</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>1,000,000</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumConnections
        {
            get
            {
                return _MaximumConnections;
            }
            set
            {
                if (value < 1 || value > 1_000_000)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumConnections), "MaximumConnections must be between 1 and 1,000,000.");
                }

                _MaximumConnections = value;
            }
        }

        /// <summary>
        /// Most sessions one connection may hold, counting those still being set up. A SESSION_SETUP that would create
        /// another fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.5); reauthentication and channel binding
        /// create no session and are not counted.
        /// Default value: <c>64</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65,535</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumSessionsPerConnection
        {
            get
            {
                return _MaximumSessionsPerConnection;
            }
            set
            {
                if (value < 1 || value > 65_535)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumSessionsPerConnection), "MaximumSessionsPerConnection must be between 1 and 65,535.");
                }

                _MaximumSessionsPerConnection = value;
            }
        }

        /// <summary>
        /// Most tree connects one session may hold. A TREE_CONNECT beyond it fails with STATUS_INSUFFICIENT_RESOURCES
        /// ([MS-SMB2] 3.3.5.7).
        /// Default value: <c>1024</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65,535</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumTreeConnectsPerSession
        {
            get
            {
                return _MaximumTreeConnectsPerSession;
            }
            set
            {
                if (value < 1 || value > 65_535)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumTreeConnectsPerSession), "MaximumTreeConnectsPerSession must be between 1 and 65,535.");
                }

                _MaximumTreeConnectsPerSession = value;
            }
        }

        /// <summary>
        /// Most opens one session may hold across its tree connects. A CREATE beyond it fails with
        /// STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.9).
        /// Default value: <c>16384</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>1,000,000</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumOpensPerSession
        {
            get
            {
                return _MaximumOpensPerSession;
            }
            set
            {
                if (value < 1 || value > 1_000_000)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumOpensPerSession), "MaximumOpensPerSession must be between 1 and 1,000,000.");
                }

                _MaximumOpensPerSession = value;
            }
        }

        /// <summary>
        /// Most opens one tree connect may hold. A CREATE beyond it fails with STATUS_INSUFFICIENT_RESOURCES
        /// ([MS-SMB2] 3.3.5.9).
        /// Default value: <c>16384</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>1,000,000</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumOpensPerTreeConnect
        {
            get
            {
                return _MaximumOpensPerTreeConnect;
            }
            set
            {
                if (value < 1 || value > 1_000_000)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumOpensPerTreeConnect), "MaximumOpensPerTreeConnect must be between 1 and 1,000,000.");
                }

                _MaximumOpensPerTreeConnect = value;
            }
        }

        /// <summary>
        /// Most asynchronous operations one connection may have outstanding: requests that were sent an interim
        /// STATUS_PENDING response and pending CHANGE_NOTIFY requests ([MS-SMB2] 3.3.4.2; Windows Server's blocking
        /// operation credit defaults to 512). Beyond it a CHANGE_NOTIFY or a blocking byte-range lock fails with
        /// STATUS_INSUFFICIENT_RESOURCES, and a wait for an oplock or lease break acknowledgment runs without an interim
        /// response, so it holds the client's credits until it ends.
        /// Default value: <c>512</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65,535</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumAsyncOperationsPerConnection
        {
            get
            {
                return _MaximumAsyncOperationsPerConnection;
            }
            set
            {
                if (value < 1 || value > 65_535)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumAsyncOperationsPerConnection), "MaximumAsyncOperationsPerConnection must be between 1 and 65,535.");
                }

                _MaximumAsyncOperationsPerConnection = value;
            }
        }

        /// <summary>
        /// Most byte-range locks one open may hold. A LOCK request that would take the open past it fails with
        /// STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.14) and takes none of its locks.
        /// Default value: <c>65536</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>1,000,000</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumLocksPerOpen
        {
            get
            {
                return _MaximumLocksPerOpen;
            }
            set
            {
                if (value < 1 || value > 1_000_000)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumLocksPerOpen), "MaximumLocksPerOpen must be between 1 and 1,000,000.");
                }

                _MaximumLocksPerOpen = value;
            }
        }

        /// <summary>
        /// Most chunks one FSCTL_SRV_COPYCHUNK or FSCTL_SRV_COPYCHUNK_WRITE request may carry: the server's
        /// ServerSideCopyMaxNumberofChunks ([MS-SMB2] 3.3.1.5). A request with more fails with STATUS_INVALID_PARAMETER
        /// and the limits in its response ([MS-SMB2] 3.3.5.15.6.2).
        /// Default value: <c>256</c>, as Windows uses ([MS-SMB2] note 223).
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65,535</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int ServerSideCopyMaximumChunkCount
        {
            get
            {
                return _ServerSideCopyMaximumChunkCount;
            }
            set
            {
                if (value < 1 || value > 65_535)
                {
                    throw new ArgumentOutOfRangeException(nameof(ServerSideCopyMaximumChunkCount), "ServerSideCopyMaximumChunkCount must be between 1 and 65,535.");
                }

                _ServerSideCopyMaximumChunkCount = value;
            }
        }

        /// <summary>
        /// Most bytes one chunk of a server-side copy may name: the server's ServerSideCopyMaxChunkSize ([MS-SMB2]
        /// 3.3.1.5). The server reads a whole chunk into memory before it writes it, so this also bounds the buffer one
        /// copy request holds.
        /// Default value: <c>1,048,576</c> (1 MiB), as Windows uses ([MS-SMB2] note 224).
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>16,777,216</c> (16 MiB).
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int ServerSideCopyMaximumChunkSize
        {
            get
            {
                return _ServerSideCopyMaximumChunkSize;
            }
            set
            {
                if (value < 1 || value > 16_777_216)
                {
                    throw new ArgumentOutOfRangeException(nameof(ServerSideCopyMaximumChunkSize), "ServerSideCopyMaximumChunkSize must be between 1 and 16,777,216.");
                }

                _ServerSideCopyMaximumChunkSize = value;
            }
        }

        /// <summary>
        /// Most bytes one server-side copy request may copy across all of its chunks: the server's
        /// ServerSideCopyMaxDataSize ([MS-SMB2] 3.3.1.5).
        /// Default value: <c>16,777,216</c> (16 MiB), as Windows uses ([MS-SMB2] note 225).
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>1,073,741,824</c> (1 GiB).
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int ServerSideCopyMaximumDataSize
        {
            get
            {
                return _ServerSideCopyMaximumDataSize;
            }
            set
            {
                if (value < 1 || value > 1_073_741_824)
                {
                    throw new ArgumentOutOfRangeException(nameof(ServerSideCopyMaximumDataSize), "ServerSideCopyMaximumDataSize must be between 1 and 1,073,741,824.");
                }

                _ServerSideCopyMaximumDataSize = value;
            }
        }

        /// <summary>
        /// Most requests one compounded message may chain ([MS-SMB2] 3.3.5.2.7). A message with more disconnects the
        /// connection before any of them is processed. A CANCEL consumes no credit, so without this bound one frame
        /// could chain thousands of them.
        /// Default value: <c>256</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65,535</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int MaximumCompoundRequests
        {
            get
            {
                return _MaximumCompoundRequests;
            }
            set
            {
                if (value < 1 || value > 65_535)
                {
                    throw new ArgumentOutOfRangeException(nameof(MaximumCompoundRequests), "MaximumCompoundRequests must be between 1 and 65,535.");
                }

                _MaximumCompoundRequests = value;
            }
        }

        /// <summary>
        /// Longest time a direct-TCP frame may take to arrive once its first byte has been received. A client that
        /// starts a frame and then sends the rest too slowly, or never, is disconnected instead of holding the connection
        /// and its buffer open. The time between frames is not limited by this setting.
        /// Default value: 60 seconds.
        /// Minimum value: 100 milliseconds.
        /// Maximum value: 1 day, or <see cref="System.Threading.Timeout.InfiniteTimeSpan" /> for no limit.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public TimeSpan FrameReceiveTimeout
        {
            get
            {
                return _FrameReceiveTimeout;
            }
            set
            {
                if (value != System.Threading.Timeout.InfiniteTimeSpan && (value < TimeSpan.FromMilliseconds(100) || value > TimeSpan.FromDays(1)))
                {
                    throw new ArgumentOutOfRangeException(nameof(FrameReceiveTimeout), "FrameReceiveTimeout must be between 100 milliseconds and 1 day, or infinite.");
                }

                _FrameReceiveTimeout = value;
            }
        }

        /// <summary>
        /// Longest time a connection may stay open without completing a SESSION_SETUP: a connection that has no
        /// authenticated session this long after it was accepted is disconnected. Once a session has been established
        /// the connection is not timed again.
        /// Default value: 2 minutes.
        /// Minimum value: 100 milliseconds.
        /// Maximum value: 1 day, or <see cref="System.Threading.Timeout.InfiniteTimeSpan" /> for no limit.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public TimeSpan UnauthenticatedConnectionTimeout
        {
            get
            {
                return _UnauthenticatedConnectionTimeout;
            }
            set
            {
                if (value != System.Threading.Timeout.InfiniteTimeSpan && (value < TimeSpan.FromMilliseconds(100) || value > TimeSpan.FromDays(1)))
                {
                    throw new ArgumentOutOfRangeException(nameof(UnauthenticatedConnectionTimeout), "UnauthenticatedConnectionTimeout must be between 100 milliseconds and 1 day, or infinite.");
                }

                _UnauthenticatedConnectionTimeout = value;
            }
        }

        /// <summary>
        /// Most directory entries the server asks a share's file system for in one
        /// <see cref="IOpenCifsFileSystem.EnumerateDirectoryAsync" /> call while answering QUERY_DIRECTORY.
        /// Default value: <c>256</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>65536</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public int DirectoryEnumerationPageSize
        {
            get
            {
                return _DirectoryEnumerationPageSize;
            }
            set
            {
                if (value < 1 || value > 65536)
                {
                    throw new ArgumentOutOfRangeException(nameof(DirectoryEnumerationPageSize), "DirectoryEnumerationPageSize must be between 1 and 65536.");
                }

                _DirectoryEnumerationPageSize = value;
            }
        }

        /// <summary>
        /// Store that holds share modes, delete-pending state, byte-range locks, oplocks, and leases
        /// (<see cref="IOpenCifsSharedStateStore" />). Give several server instances the same store to make their opens
        /// conflict with each other (see docs/clustering.md).
        /// Default value: <c>null</c>, which gives every server instance its own <see cref="OpenCifsInMemorySharedStateStore" />.
        /// </summary>
        public IOpenCifsSharedStateStore? SharedStateStore { get; set; }

        /// <summary>
        /// Identifier of this server instance in <see cref="SharedStateStore" />. It must be unique among the instances
        /// sharing a store; it is part of every open identifier the instance records.
        /// Default value: <c>null</c>, which gives every server instance a new random identifier.
        /// Maximum length: 128 characters.
        /// </summary>
        /// <exception cref="ArgumentException">Thrown when the value is empty, whitespace, longer than 128 characters, or contains a colon.</exception>
        public string? InstanceId
        {
            get
            {
                return _InstanceId;
            }
            set
            {
                if (value != null && (String.IsNullOrWhiteSpace(value) || value.Length > 128 || value.IndexOf(':') >= 0))
                {
                    throw new ArgumentException("InstanceId must be 1 to 128 characters, not whitespace, and contain no colon.", nameof(InstanceId));
                }

                _InstanceId = value;
            }
        }

        /// <summary>
        /// How long this instance's registration in <see cref="SharedStateStore" /> lasts without renewal. The server
        /// renews it every third of this interval while it runs; when an instance stops renewing (it failed), the store
        /// releases its opens, locks, and leases once the lease lapses.
        /// Default value: 30 seconds.
        /// Minimum value: 100 milliseconds.
        /// Maximum value: 1 hour.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public TimeSpan InstanceLeaseDuration
        {
            get
            {
                return _InstanceLeaseDuration;
            }
            set
            {
                if (value < TimeSpan.FromMilliseconds(100) || value > TimeSpan.FromHours(1))
                {
                    throw new ArgumentOutOfRangeException(nameof(InstanceLeaseDuration), "InstanceLeaseDuration must be between 100 milliseconds and 1 hour.");
                }

                _InstanceLeaseDuration = value;
            }
        }

        /// <summary>
        /// How long the server waits for a client to acknowledge an oplock or lease break before it lowers the caching
        /// to none on its own ([MS-SMB2] 3.3.2.1, 3.3.2.5). An operation that waits for a break waits at most this long.
        /// It must be shorter than the client request expiration time ([MS-SMB2] 3.2.6.1).
        /// Default value: 35 seconds (the Windows value, [MS-SMB2] notes 218 and 221).
        /// Minimum value: 10 milliseconds.
        /// Maximum value: 10 minutes.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public TimeSpan BreakAcknowledgmentTimeout
        {
            get
            {
                return _BreakAcknowledgmentTimeout;
            }
            set
            {
                if (value < TimeSpan.FromMilliseconds(10) || value > TimeSpan.FromMinutes(10))
                {
                    throw new ArgumentOutOfRangeException(nameof(BreakAcknowledgmentTimeout), "BreakAcknowledgmentTimeout must be between 10 milliseconds and 10 minutes.");
                }

                _BreakAcknowledgmentTimeout = value;
            }
        }

        /// <summary>
        /// Optional request-callback surface for application-controlled operations.
        /// Default value: <c>null</c>.
        /// </summary>
        public OpenCifsServerRequestCallbacks? RequestCallbacks { get; set; }

        /// <summary>
        /// Optional diagnostic sink for server-host trace messages.
        /// Default value: <c>null</c>.
        /// </summary>
        public Action<string>? DiagnosticLogger { get; set; }

        /// <summary>
        /// Validate option combinations.
        /// </summary>
        /// <exception cref="ArgumentException">Thrown when the configured dialect range is invalid or <see cref="RequireNtlmV2" /> is <c>false</c>.</exception>
        public void Validate()
        {
            if (MaximumDialect < MinimumDialect)
            {
                throw new ArgumentException("MaximumDialect must be greater than or equal to MinimumDialect.", nameof(MaximumDialect));
            }

            if (!EnableSmb1 && MinimumDialect == SmbDialect.Cifs10)
            {
                throw new ArgumentException("MinimumDialect cannot be SMB1/CIFS when EnableSmb1 is false.", nameof(MinimumDialect));
            }

            if (!RequireNtlmV2)
            {
                throw new ArgumentException("RequireNtlmV2 cannot be false: NTLMv1 and LM authentication are not supported.", nameof(RequireNtlmV2));
            }

            if (AuthenticationMechanism == OpenCifsAuthenticationMechanism.Kerberos && KerberosAcceptor == null)
            {
                throw new ArgumentException("AuthenticationMechanism Kerberos needs a KerberosAcceptor.", nameof(KerberosAcceptor));
            }
        }

        private string _ServerName = "OpenCIFS";
        private string _BindAddress = "127.0.0.1";
        private int _BindPort = 4450;
        private int _MaximumCredits = 64;
        private int _DirectoryEnumerationPageSize = 256;
        private int _MaximumConnections = 1024;
        private int _MaximumSessionsPerConnection = 64;
        private int _MaximumTreeConnectsPerSession = 1024;
        private int _MaximumOpensPerSession = 16384;
        private int _MaximumOpensPerTreeConnect = 16384;
        private int _MaximumAsyncOperationsPerConnection = 512;
        private int _MaximumLocksPerOpen = 65536;
        private int _MaximumCompoundRequests = 256;
        private int _ServerSideCopyMaximumChunkCount = 256;
        private int _ServerSideCopyMaximumChunkSize = 1_048_576;
        private int _ServerSideCopyMaximumDataSize = 16_777_216;
        private TimeSpan _FrameReceiveTimeout = TimeSpan.FromSeconds(60);
        private TimeSpan _UnauthenticatedConnectionTimeout = TimeSpan.FromMinutes(2);
        private string? _InstanceId;
        private TimeSpan _InstanceLeaseDuration = TimeSpan.FromSeconds(30);
        private TimeSpan _BreakAcknowledgmentTimeout = TimeSpan.FromSeconds(35);
        private string _ShareName = "share";
        private string _SharePath = "SampleShare";
        private OpenCifsAuthenticationMechanism _AuthenticationMechanism = OpenCifsAuthenticationMechanism.Ntlm;
        private string _GuestUserName = "Guest";
        private TimeSpan _KerberosMaximumClockSkew = TimeSpan.FromMinutes(5);
        private IOpenCifsKerberosReplayCache _KerberosReplayCache = new OpenCifsKerberosInMemoryReplayCache();
        private KerberosEncryptionType[] _KerberosEncryptionTypes = new KerberosEncryptionType[]
        {
            KerberosEncryptionType.Aes256CtsHmacSha196,
            KerberosEncryptionType.Aes128CtsHmacSha196,
            KerberosEncryptionType.Aes256CtsHmacSha384192,
            KerberosEncryptionType.Aes128CtsHmacSha256128
        };
        private IOpenCifsShareAuthorizer _ShareAuthorizer = OpenCifsShareAccessPolicy.Default;
        private SmbCipherAlgorithmId[] _EncryptionCiphers = new SmbCipherAlgorithmId[]
        {
            SmbCipherAlgorithmId.Aes128Gcm,
            SmbCipherAlgorithmId.Aes128Ccm,
            SmbCipherAlgorithmId.Aes256Gcm,
            SmbCipherAlgorithmId.Aes256Ccm
        };

        private SigningAlgorithmId[] _SigningAlgorithms = new SigningAlgorithmId[]
        {
            SigningAlgorithmId.AesGmac,
            SigningAlgorithmId.AesCmac,
            SigningAlgorithmId.HmacSha256
        };
    }
}
