namespace OpenCIFS.Security
{
    using System.Collections.Generic;

    /// <summary>
    /// A Kerberos PrincipalName (RFC 4120 section 5.2.2): a name type and one or more components.
    /// </summary>
    /// <remarks>Immutable and thread safe.</remarks>
    public sealed class KerberosPrincipalName
    {
        /// <summary>
        /// NT-PRINCIPAL (1): a user or host principal.
        /// </summary>
        public const int NamePrincipal = 1;

        /// <summary>
        /// NT-SRV-INST (2): a service and instance, for example <c>cifs/host.example.test</c>.
        /// </summary>
        public const int NameServiceInstance = 2;

        /// <summary>
        /// NT-SRV-HST (3): a service with a host name as instance.
        /// </summary>
        public const int NameServiceHost = 3;

        /// <summary>
        /// Initialize a principal name.
        /// </summary>
        /// <param name="nameType">Name type (RFC 4120 section 6.2).</param>
        /// <param name="components">Name components; at least one, none null. Copied.</param>
        /// <exception cref="ArgumentNullException"><paramref name="components" /> or a component is null.</exception>
        /// <exception cref="ArgumentException"><paramref name="components" /> is empty.</exception>
        public KerberosPrincipalName(int nameType, IReadOnlyList<string> components)
        {
            ArgumentNullException.ThrowIfNull(components);

            if (components.Count == 0)
            {
                throw new ArgumentException("A principal name has at least one component.", nameof(components));
            }

            string[] copy = new string[components.Count];

            for (int index = 0; index < copy.Length; index++)
            {
                copy[index] = components[index] ?? throw new ArgumentNullException(nameof(components), "A principal name component cannot be null.");
            }

            NameType = nameType;
            _Components = copy;
        }

        /// <summary>
        /// Name type (RFC 4120 section 6.2).
        /// </summary>
        public int NameType { get; }

        /// <summary>
        /// Name components, in order.
        /// </summary>
        public IReadOnlyList<string> Components => _Components;

        /// <summary>
        /// Parse <c>a/b/c</c> into a principal name. A realm suffix (<c>@REALM</c>) is not accepted here.
        /// </summary>
        /// <param name="name">Slash-separated components.</param>
        /// <param name="nameType">Name type; default <see cref="NamePrincipal" />.</param>
        /// <returns>Principal name.</returns>
        /// <exception cref="ArgumentException"><paramref name="name" /> is empty or holds <c>@</c>.</exception>
        public static KerberosPrincipalName Parse(string name, int nameType = NamePrincipal)
        {
            if (string.IsNullOrEmpty(name))
            {
                throw new ArgumentException("Name cannot be null or empty.", nameof(name));
            }

            if (name.IndexOf('@', StringComparison.Ordinal) >= 0)
            {
                throw new ArgumentException("Name holds a realm; pass the realm separately.", nameof(name));
            }

            return new KerberosPrincipalName(nameType, name.Split('/'));
        }

        /// <summary>
        /// Whether the components equal another principal's (the name type is not compared, RFC 4120 section 6.2).
        /// </summary>
        /// <param name="other">Other principal.</param>
        /// <param name="comparison">String comparison; default ordinal.</param>
        /// <returns><c>true</c> when every component matches.</returns>
        public bool ComponentsEqual(KerberosPrincipalName? other, StringComparison comparison = StringComparison.Ordinal)
        {
            if (other == null || other._Components.Length != _Components.Length)
            {
                return false;
            }

            for (int index = 0; index < _Components.Length; index++)
            {
                if (!string.Equals(_Components[index], other._Components[index], comparison))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// The components joined with <c>/</c>.
        /// </summary>
        /// <returns>Display string.</returns>
        public override string ToString()
        {
            return string.Join("/", _Components);
        }

        private readonly string[] _Components;
    }
}
