namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// The SMB session identity of an authenticated Kerberos client, returned by
    /// <see cref="IOpenCifsKerberosAcceptor.MapPrincipalAsync" />. It becomes the session's
    /// <see cref="OpenCifsServerSessionIdentity" />.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsKerberosPrincipalMapping
    {
        /// <summary>
        /// Initialize a mapping.
        /// </summary>
        /// <param name="userName">User name of the session. Not empty.</param>
        /// <param name="userDomain">Domain of the session; may be empty.</param>
        /// <param name="principal">Host-defined principal, copied to <see cref="OpenCifsServerSessionIdentity.Principal" />;
        /// may be <c>null</c>.</param>
        /// <exception cref="ArgumentNullException"><paramref name="userName" /> is null or empty, or
        /// <paramref name="userDomain" /> is null.</exception>
        public OpenCifsKerberosPrincipalMapping(string userName, string userDomain, string? principal)
        {
            if (string.IsNullOrEmpty(userName))
            {
                throw new ArgumentNullException(nameof(userName), "UserName cannot be null or empty.");
            }

            UserName = userName;
            UserDomain = userDomain ?? throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            Principal = principal;
        }

        /// <summary>
        /// User name of the session.
        /// </summary>
        public string UserName { get; }

        /// <summary>
        /// Domain of the session.
        /// </summary>
        public string UserDomain { get; }

        /// <summary>
        /// Host-defined principal, or <c>null</c>.
        /// </summary>
        public string? Principal { get; }

        /// <summary>
        /// The default mapping: the client name components joined with <c>/</c> as user name, the client realm as domain,
        /// and <c>name@REALM</c> as principal.
        /// </summary>
        /// <param name="context">Principal context.</param>
        /// <returns>Mapping.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="context" /> is null.</exception>
        public static OpenCifsKerberosPrincipalMapping CreateDefault(OpenCifsKerberosPrincipalContext context)
        {
            ArgumentNullException.ThrowIfNull(context);
            return new OpenCifsKerberosPrincipalMapping(context.ClientName.ToString(), context.ClientRealm, context.ClientPrincipal);
        }
    }
}
