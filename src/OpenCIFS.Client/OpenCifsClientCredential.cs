namespace OpenCIFS.Client
{
    using System;
    using OpenCIFS.Security;

    /// <summary>
    /// Client credential material for the current in-memory session-setup slice.
    /// </summary>
    public sealed class OpenCifsClientCredential
    {
        /// <summary>
        /// User name.
        /// </summary>
        public string UserName
        {
            get
            {
                return _UserName;
            }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(UserName), "UserName cannot be null or whitespace.");
                }

                _UserName = value;
            }
        }

        /// <summary>
        /// Optional user domain.
        /// </summary>
        public string UserDomain
        {
            get
            {
                return _UserDomain;
            }
            set
            {
                _UserDomain = value ?? throw new ArgumentNullException(nameof(UserDomain), "UserDomain cannot be null.");
            }
        }

        /// <summary>
        /// Clear-text password used to produce the NTLMv2 response set. Not used for Kerberos.
        /// </summary>
        public string Password
        {
            get
            {
                return _Password;
            }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentNullException(nameof(Password), "Password cannot be null or whitespace.");
                }

                _Password = value;
            }
        }

        /// <summary>
        /// Authentication mechanism requested for session setup.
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
        /// Kerberos service ticket for <see cref="OpenCifsAuthenticationMechanism.Kerberos" /> session setup: a ticket
        /// for the server's service principal (normally <c>cifs/host@REALM</c>) with its session key, as read from a
        /// credential cache with <see cref="KerberosCredentialCache" />. The client builds the AP-REQ from it and does not
        /// contact a KDC; <see cref="Password" /> is not used. The credential is reused for reauthentication, so a host
        /// that renews tickets replaces it before the ticket ends.
        /// Default value: <c>null</c>.
        /// </summary>
        public KerberosCredential? KerberosCredential { get; set; }

        private string _UserName = string.Empty;
        private string _UserDomain = string.Empty;
        private string _Password = string.Empty;
        private OpenCifsAuthenticationMechanism _AuthenticationMechanism = OpenCifsAuthenticationMechanism.Ntlm;
    }
}
