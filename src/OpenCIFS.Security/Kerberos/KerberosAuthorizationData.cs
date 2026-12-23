namespace OpenCIFS.Security
{
    /// <summary>
    /// One AuthorizationData element (RFC 4120 section 5.2.6): an ad-type and opaque ad-data, for example a Windows
    /// PAC (ad-type 128) inside AD-IF-RELEVANT (1).
    /// </summary>
    public sealed class KerberosAuthorizationData
    {
        /// <summary>
        /// Initialize an element.
        /// </summary>
        /// <param name="type">ad-type.</param>
        /// <param name="data">ad-data; copied.</param>
        /// <exception cref="ArgumentNullException"><paramref name="data" /> is null.</exception>
        public KerberosAuthorizationData(int type, byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);
            Type = type;
            Data = (byte[])data.Clone();
        }

        /// <summary>
        /// ad-type.
        /// </summary>
        public int Type { get; }

        /// <summary>
        /// ad-data.
        /// </summary>
        public byte[] Data { get; }
    }
}
