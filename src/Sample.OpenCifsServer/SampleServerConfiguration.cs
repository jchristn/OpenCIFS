namespace Sample.OpenCifsServer
{
    using System;
    using System.IO;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;

    /// <summary>
    /// Configuration model for the executable sample server host.
    /// </summary>
    public sealed class SampleServerConfiguration
    {
        /// <summary>
        /// Server display name.
        /// </summary>
        public string ServerName { get; set; } = "OpenCIFS";

        /// <summary>
        /// Local bind address.
        /// </summary>
        public string BindAddress { get; set; } = "127.0.0.1";

        /// <summary>
        /// Local bind port.
        /// </summary>
        public int BindPort { get; set; } = 4450;

        /// <summary>
        /// Share name exposed by the sample host.
        /// </summary>
        public string ShareName { get; set; } = "share";

        /// <summary>
        /// Filesystem path for the sample share.
        /// </summary>
        public string SharePath { get; set; } = "SampleShare";

        /// <summary>
        /// Where the share content is kept. Default <see cref="SampleServerShareStorage.LocalDisk" />.
        /// </summary>
        public SampleServerShareStorage ShareStorage { get; set; } = SampleServerShareStorage.LocalDisk;

        /// <summary>
        /// Minimum negotiated dialect.
        /// </summary>
        public SmbDialect MinimumDialect { get; set; } = SmbDialect.Smb2002;

        /// <summary>
        /// Maximum negotiated dialect.
        /// </summary>
        public SmbDialect MaximumDialect { get; set; } = SmbDialect.Smb311;

        /// <summary>
        /// Whether signing is required.
        /// </summary>
        public bool RequireSigning { get; set; } = true;

        /// <summary>
        /// Authentication mechanism accepted for SMB session setup.
        /// </summary>
        public OpenCifsAuthenticationMechanism AuthenticationMechanism { get; set; } = OpenCifsAuthenticationMechanism.Ntlm;

        /// <summary>
        /// Whether NTLMv2 is required.
        /// </summary>
        public bool RequireNtlmV2 { get; set; } = true;

        /// <summary>
        /// Whether anonymous access is allowed.
        /// </summary>
        public bool AllowAnonymous { get; set; } = false;

        /// <summary>
        /// Whether guest sessions are accepted (<see cref="OpenCifsServerOptions.AllowGuest" />). Default false.
        /// </summary>
        public bool AllowGuest { get; set; } = false;

        /// <summary>
        /// Whether an unknown user gets a guest session instead of STATUS_LOGON_FAILURE
        /// (<see cref="OpenCifsServerOptions.MapUnknownUsersToGuest" />). Has no effect unless <see cref="AllowGuest" />
        /// is true. Default false.
        /// </summary>
        public bool MapUnknownUsersToGuest { get; set; } = false;

        /// <summary>
        /// Whether the share is read-only for everyone ([MS-SMB2] 3.3.5.7 MaximalAccess 0x001200A9). Default false.
        /// </summary>
        public bool ReadOnly { get; set; } = false;

        /// <summary>
        /// Share access of guest sessions: None, ReadOnly, or ReadWrite. Default ReadOnly. Limited to ReadOnly when
        /// <see cref="ReadOnly" /> is true.
        /// </summary>
        public OpenCifsShareAccessLevel GuestAccess { get; set; } = OpenCifsShareAccessLevel.ReadOnly;

        /// <summary>
        /// Share access of anonymous sessions: None, ReadOnly, or ReadWrite. Default None. Limited to ReadOnly when
        /// <see cref="ReadOnly" /> is true.
        /// </summary>
        public OpenCifsShareAccessLevel AnonymousAccess { get; set; } = OpenCifsShareAccessLevel.None;

        /// <summary>
        /// Whether SMB1 is enabled.
        /// </summary>
        public bool EnableSmb1 { get; set; } = false;

        /// <summary>
        /// Whether SMB 3.x sessions require encryption when the dialect supports it.
        /// </summary>
        public bool RequireEncryptionForSmb3 { get; set; } = true;

        /// <summary>
        /// Smallest accepted <see cref="MaximumCredits" />.
        /// </summary>
        public const int MinimumMaximumCredits = 1;

        /// <summary>
        /// Largest accepted <see cref="MaximumCredits" />.
        /// </summary>
        public const int MaximumMaximumCredits = 65535;

        /// <summary>
        /// Most SMB2 credits granted to a client on one connection ([MS-SMB2] 3.3.1.2). Default 64, range 1 to 65535.
        /// </summary>
        public int MaximumCredits { get; set; } = 64;

        /// <summary>
        /// Interop opt-out: accept SMB2_WRITEFLAG_WRITE_THROUGH on an open without FILE_NO_INTERMEDIATE_BUFFERING
        /// (and flush it) instead of failing it with STATUS_INVALID_PARAMETER as [MS-SMB2] 3.3.5.13 requires. Default
        /// false.
        /// </summary>
        public bool AllowWriteThroughWithoutNoIntermediateBuffering { get; set; } = false;

        /// <summary>
        /// Test account user name.
        /// </summary>
        public string AccountUserName { get; set; } = "alice";

        /// <summary>
        /// Test account domain.
        /// </summary>
        public string AccountUserDomain { get; set; } = "WORKGROUP";

        /// <summary>
        /// Test account password.
        /// </summary>
        public string AccountPassword { get; set; } = "Password123!";

        /// <summary>
        /// Apply command-line overrides to this configuration and return the effective configuration.
        /// </summary>
        /// <param name="options">Parsed command-line overrides.</param>
        /// <returns>Effective configuration.</returns>
        public SampleServerConfiguration ApplyCommandLineOptions(SampleServerCommandLineOptions options)
        {
            return new SampleServerConfiguration
            {
                ServerName = options.ServerName ?? ServerName,
                BindAddress = options.BindAddress ?? BindAddress,
                BindPort = options.BindPort ?? BindPort,
                ShareName = options.ShareName ?? ShareName,
                SharePath = options.SharePath ?? SharePath,
                ShareStorage = options.ShareStorage ?? ShareStorage,
                MinimumDialect = options.MinimumDialect ?? MinimumDialect,
                MaximumDialect = options.MaximumDialect ?? MaximumDialect,
                RequireSigning = options.RequireSigning ?? RequireSigning,
                AuthenticationMechanism = AuthenticationMechanism,
                RequireNtlmV2 = options.RequireNtlmV2 ?? RequireNtlmV2,
                AllowAnonymous = options.AllowAnonymous ?? AllowAnonymous,
                AllowGuest = options.AllowGuest ?? AllowGuest,
                MapUnknownUsersToGuest = options.MapUnknownUsersToGuest ?? MapUnknownUsersToGuest,
                ReadOnly = options.ReadOnly ?? ReadOnly,
                GuestAccess = options.GuestAccess ?? GuestAccess,
                AnonymousAccess = options.AnonymousAccess ?? AnonymousAccess,
                EnableSmb1 = options.EnableSmb1 ?? EnableSmb1,
                RequireEncryptionForSmb3 = options.RequireEncryptionForSmb3 ?? RequireEncryptionForSmb3,
                MaximumCredits = options.MaximumCredits ?? MaximumCredits,
                AllowWriteThroughWithoutNoIntermediateBuffering = options.AllowWriteThroughWithoutNoIntermediateBuffering ?? AllowWriteThroughWithoutNoIntermediateBuffering,
                AccountUserName = options.AccountUserName ?? AccountUserName,
                AccountUserDomain = options.AccountUserDomain ?? AccountUserDomain,
                AccountPassword = options.AccountPassword ?? AccountPassword
            };
        }

        /// <summary>
        /// Convert the sample configuration into server options.
        /// </summary>
        /// <param name="configurationPath">Resolved configuration file path.</param>
        /// <returns>Server options for the sample host.</returns>
        public OpenCifsServerOptions ToServerOptions(string configurationPath)
        {
            string configurationDirectory = Path.GetDirectoryName(Path.GetFullPath(configurationPath)) ?? Environment.CurrentDirectory;
            string resolvedSharePath = SharePath;

            if (!Path.IsPathRooted(resolvedSharePath))
            {
                resolvedSharePath = Path.GetFullPath(Path.Combine(configurationDirectory, resolvedSharePath));
            }

            OpenCifsServerOptions options = new OpenCifsServerOptions
            {
                ServerName = ServerName,
                BindAddress = BindAddress,
                BindPort = BindPort,
                ShareName = ShareName,
                SharePath = resolvedSharePath,
                MinimumDialect = MinimumDialect,
                MaximumDialect = MaximumDialect,
                RequireSigning = RequireSigning,
                AuthenticationMechanism = AuthenticationMechanism,
                RequireNtlmV2 = RequireNtlmV2,
                AllowAnonymous = AllowAnonymous,
                AllowGuest = AllowGuest,
                MapUnknownUsersToGuest = MapUnknownUsersToGuest,
                EnableSmb1 = EnableSmb1,
                RequireEncryptionForSmb3 = RequireEncryptionForSmb3,
                AllowWriteThroughWithoutNoIntermediateBuffering = AllowWriteThroughWithoutNoIntermediateBuffering,
                ShareAuthorizer = CreateShareAuthorizer()
            };

            if (MaximumCredits < MinimumMaximumCredits || MaximumCredits > MaximumMaximumCredits)
            {
                throw new ArgumentOutOfRangeException(nameof(MaximumCredits), "MaximumCredits must be between " + MinimumMaximumCredits + " and " + MaximumMaximumCredits + ".");
            }

            options.MaximumCredits = MaximumCredits;
            options.Validate();
            return options;
        }

        /// <summary>
        /// The share policy the sample serves its share with: authenticated users read-write (read-only with
        /// <see cref="ReadOnly" />), guests <see cref="GuestAccess" />, anonymous sessions <see cref="AnonymousAccess" />.
        /// </summary>
        /// <returns>The share access policy.</returns>
        public OpenCifsShareAccessPolicy CreateShareAuthorizer()
        {
            OpenCifsShareAccessLevel authenticated = ReadOnly ? OpenCifsShareAccessLevel.ReadOnly : OpenCifsShareAccessLevel.ReadWrite;
            return new OpenCifsShareAccessPolicy(authenticated, Limit(GuestAccess, authenticated), Limit(AnonymousAccess, authenticated));
        }

        private static OpenCifsShareAccessLevel Limit(OpenCifsShareAccessLevel level, OpenCifsShareAccessLevel ceiling)
        {
            return level > ceiling ? ceiling : level;
        }

        /// <summary>
        /// Convert the sample account fields into a registered server account.
        /// </summary>
        /// <returns>Server account.</returns>
        public OpenCifsServerAccount ToServerAccount()
        {
            return new OpenCifsServerAccount
            {
                UserName = AccountUserName,
                UserDomain = AccountUserDomain,
                Password = AccountPassword
            };
        }
    }
}
