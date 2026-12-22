namespace OpenCIFS.Protocol
{
    /// <summary>
    /// Shared policy for the highest currently implemented SMB dialect surface.
    /// </summary>
    internal static class SmbImplementationDialectPolicy
    {
        /// <summary>
        /// Get the highest implemented dialect.
        /// </summary>
        /// <returns>Highest implemented dialect.</returns>
        internal static SmbDialect GetMaximumImplementedDialect()
        {
            return SmbDialect.Smb311;
        }
    }
}
