namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// Conversions of 32-bit length and offset fields read from the wire to <see cref="int" />, failing with
    /// <see cref="ProtocolEncodingException" /> rather than <see cref="OverflowException" />, so a request whose
    /// field is larger than any buffer is reported as malformed ([MS-SMB2] 3.3.5.2.6).
    /// </summary>
    internal static class ProtocolLength
    {
        /// <summary>
        /// Convert a wire length or offset to <see cref="int" />.
        /// </summary>
        /// <param name="value">Field value.</param>
        /// <param name="message">Message of the exception when the value exceeds <see cref="int.MaxValue" />.</param>
        /// <returns>The value.</returns>
        /// <exception cref="ProtocolEncodingException">Thrown when the value exceeds <see cref="int.MaxValue" />.</exception>
        internal static int ToInt32(uint value, string message)
        {
            if (value > int.MaxValue)
            {
                throw new ProtocolEncodingException(message);
            }

            return (int)value;
        }
    }
}
