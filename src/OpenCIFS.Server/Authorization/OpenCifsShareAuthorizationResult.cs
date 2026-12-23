namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// The decision of an <see cref="IOpenCifsShareAuthorizer" />: deny the tree connect, or grant it with an access mask.
    /// </summary>
    /// <remarks>Instances are immutable and thread safe.</remarks>
    public sealed class OpenCifsShareAuthorizationResult
    {
        private OpenCifsShareAuthorizationResult(bool isGranted, uint maximalAccess)
        {
            IsGranted = isGranted;
            MaximalAccess = maximalAccess;
        }

        /// <summary>
        /// A denial: the TREE_CONNECT fails with <c>STATUS_ACCESS_DENIED</c> ([MS-SMB2] 3.3.5.7).
        /// </summary>
        public static OpenCifsShareAuthorizationResult Denied { get; } = new OpenCifsShareAuthorizationResult(false, 0);

        /// <summary>
        /// A grant of <see cref="OpenCifsShareAccessMask.FullAccess" />.
        /// </summary>
        public static OpenCifsShareAuthorizationResult ReadWrite { get; } = new OpenCifsShareAuthorizationResult(true, OpenCifsShareAccessMask.FullAccess);

        /// <summary>
        /// A grant of <see cref="OpenCifsShareAccessMask.ReadOnly" />.
        /// </summary>
        public static OpenCifsShareAuthorizationResult ReadOnly { get; } = new OpenCifsShareAuthorizationResult(true, OpenCifsShareAccessMask.ReadOnly);

        /// <summary>
        /// Whether the tree connect is allowed.
        /// </summary>
        public bool IsGranted { get; }

        /// <summary>
        /// The access mask granted on the share ([MS-SMB2] 2.2.13.1.1 bits), returned as the TREE_CONNECT response's
        /// <c>MaximalAccess</c>. Zero when <see cref="IsGranted" /> is <c>false</c>. Never contains generic bits,
        /// <c>MAXIMUM_ALLOWED</c>, or <c>ACCESS_SYSTEM_SECURITY</c>.
        /// </summary>
        public uint MaximalAccess { get; }

        /// <summary>
        /// Grant the tree connect with <paramref name="maximalAccess" />. Generic bits are mapped to the specific rights
        /// they stand for ([MS-SMB2] 2.2.13.1.1), and the result is limited to <see cref="OpenCifsShareAccessMask.FullAccess" />.
        /// </summary>
        /// <param name="maximalAccess">Access mask. Minimum: one specific right after mapping.</param>
        /// <returns>The grant.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="maximalAccess" /> grants no right of <see cref="OpenCifsShareAccessMask.FullAccess" />.</exception>
        public static OpenCifsShareAuthorizationResult Grant(uint maximalAccess)
        {
            uint mapped = OpenCifsShareAccessMask.MapGenericRights(maximalAccess) & OpenCifsShareAccessMask.FullAccess;

            if (mapped == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(maximalAccess), "A grant must include at least one right of FILE_ALL_ACCESS; use Denied to refuse the tree connect.");
            }

            return new OpenCifsShareAuthorizationResult(true, mapped);
        }
    }
}
