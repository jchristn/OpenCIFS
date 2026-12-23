namespace OpenCIFS.Server
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// The built-in <see cref="IOpenCifsShareAuthorizer" />: one access level for authenticated users, one for guest
    /// sessions, and one for anonymous (null) sessions.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see cref="Default" /> (read-write for authenticated users, read-only for guests, no access for anonymous
    /// sessions) is what a share gets when neither the share nor <see cref="OpenCifsServerOptions.ShareAuthorizer" />
    /// names another authorizer. Guest and anonymous sessions exist only when the host enables them
    /// (<see cref="OpenCifsServerOptions.AllowGuest" />, <see cref="OpenCifsServerOptions.AllowAnonymous" />); even then
    /// they get no write access unless a policy grants it. Anonymous sessions are kept off disk shares, as Windows does
    /// (the Everyone group excludes Anonymous Logon), and can still use IPC$ for share enumeration.
    /// </para>
    /// <para>Instances are immutable and thread safe.</para>
    /// </remarks>
    public sealed class OpenCifsShareAccessPolicy : IOpenCifsShareAuthorizer
    {
        /// <summary>
        /// Initialize a policy.
        /// </summary>
        /// <param name="authenticatedAccess">Access of sessions that authenticated as a known user.</param>
        /// <param name="guestAccess">Access of guest sessions (<c>SMB2_SESSION_FLAG_IS_GUEST</c>).</param>
        /// <param name="anonymousAccess">Access of anonymous sessions (<c>SMB2_SESSION_FLAG_IS_NULL</c>).</param>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when a level is not a defined <see cref="OpenCifsShareAccessLevel" />.</exception>
        public OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel authenticatedAccess, OpenCifsShareAccessLevel guestAccess, OpenCifsShareAccessLevel anonymousAccess)
        {
            AuthenticatedAccess = Validate(authenticatedAccess, nameof(authenticatedAccess));
            GuestAccess = Validate(guestAccess, nameof(guestAccess));
            AnonymousAccess = Validate(anonymousAccess, nameof(anonymousAccess));
        }

        /// <summary>
        /// The default policy: authenticated users read-write, guests read-only, anonymous sessions denied.
        /// </summary>
        public static OpenCifsShareAccessPolicy Default { get; } = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadWrite, OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.None);

        /// <summary>
        /// A read-write share: the same as <see cref="Default" />. Guests stay read-only; grant them write access with
        /// <see cref="OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel, OpenCifsShareAccessLevel, OpenCifsShareAccessLevel)" />.
        /// </summary>
        public static OpenCifsShareAccessPolicy ReadWrite { get; } = Default;

        /// <summary>
        /// A read-only share: authenticated users and guests read-only, anonymous sessions denied.
        /// </summary>
        public static OpenCifsShareAccessPolicy ReadOnly { get; } = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.None);

        /// <summary>
        /// Authenticated users only: read-write for them, guest and anonymous sessions denied.
        /// </summary>
        public static OpenCifsShareAccessPolicy DenyGuestAndAnonymous { get; } = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadWrite, OpenCifsShareAccessLevel.None, OpenCifsShareAccessLevel.None);

        /// <summary>
        /// Authenticated users only, read-only: guest and anonymous sessions denied.
        /// </summary>
        public static OpenCifsShareAccessPolicy ReadOnlyDenyGuestAndAnonymous { get; } = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.None, OpenCifsShareAccessLevel.None);

        /// <summary>
        /// Access of sessions that authenticated as a known user.
        /// </summary>
        public OpenCifsShareAccessLevel AuthenticatedAccess { get; }

        /// <summary>
        /// Access of guest sessions.
        /// </summary>
        public OpenCifsShareAccessLevel GuestAccess { get; }

        /// <summary>
        /// Access of anonymous sessions.
        /// </summary>
        public OpenCifsShareAccessLevel AnonymousAccess { get; }

        /// <summary>
        /// The level that applies to <paramref name="identity" />: <see cref="AnonymousAccess" /> for an anonymous
        /// session, <see cref="GuestAccess" /> for a guest session, <see cref="AuthenticatedAccess" /> otherwise.
        /// </summary>
        /// <param name="identity">Session identity.</param>
        /// <returns>The access level.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="identity" /> is null.</exception>
        public OpenCifsShareAccessLevel GetAccessLevel(OpenCifsServerSessionIdentity identity)
        {
            ArgumentNullException.ThrowIfNull(identity);

            if (identity.IsAnonymous)
            {
                return AnonymousAccess;
            }

            return identity.IsGuest ? GuestAccess : AuthenticatedAccess;
        }

        /// <inheritdoc />
        public ValueTask<OpenCifsShareAuthorizationResult> AuthorizeAsync(OpenCifsShareAuthorizationRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            cancellationToken.ThrowIfCancellationRequested();

            switch (GetAccessLevel(request.Identity))
            {
                case OpenCifsShareAccessLevel.ReadWrite:
                    return new ValueTask<OpenCifsShareAuthorizationResult>(OpenCifsShareAuthorizationResult.ReadWrite);
                case OpenCifsShareAccessLevel.ReadOnly:
                    return new ValueTask<OpenCifsShareAuthorizationResult>(OpenCifsShareAuthorizationResult.ReadOnly);
                default:
                    return new ValueTask<OpenCifsShareAuthorizationResult>(OpenCifsShareAuthorizationResult.Denied);
            }
        }

        private static OpenCifsShareAccessLevel Validate(OpenCifsShareAccessLevel level, string parameterName)
        {
            if (level != OpenCifsShareAccessLevel.None && level != OpenCifsShareAccessLevel.ReadOnly && level != OpenCifsShareAccessLevel.ReadWrite)
            {
                throw new ArgumentOutOfRangeException(parameterName, "The access level must be None, ReadOnly or ReadWrite.");
            }

            return level;
        }
    }
}
