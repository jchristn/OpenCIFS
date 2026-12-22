namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Identity fields from an NTLM AUTHENTICATE message passed to an <see cref="IOpenCifsCredentialResolver" />.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsServerCredentialRequest
    {
        /// <summary>
        /// Initialize a credential request.
        /// </summary>
        /// <param name="userName">User name as sent by the client. Never empty.</param>
        /// <param name="userDomain">Domain as sent by the client; may be empty.</param>
        /// <param name="workstation">Client workstation name as sent by the client; may be empty.</param>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null or <paramref name="userName" /> is empty.</exception>
        public OpenCifsServerCredentialRequest(string userName, string userDomain, string workstation)
        {
            if (String.IsNullOrEmpty(userName))
            {
                throw new ArgumentNullException(nameof(userName), "UserName cannot be null or empty.");
            }

            UserName = userName;
            UserDomain = userDomain ?? throw new ArgumentNullException(nameof(userDomain), "UserDomain cannot be null.");
            Workstation = workstation ?? throw new ArgumentNullException(nameof(workstation), "Workstation cannot be null.");
        }

        /// <summary>
        /// User name exactly as carried in the AUTHENTICATE message. NTOWFv2 upper-cases it, so a resolver should match
        /// it case-insensitively.
        /// </summary>
        public string UserName { get; }

        /// <summary>
        /// Domain exactly as carried in the AUTHENTICATE message; may be empty.
        /// </summary>
        public string UserDomain { get; }

        /// <summary>
        /// Client workstation name from the AUTHENTICATE message; may be empty.
        /// </summary>
        public string Workstation { get; }
    }
}
