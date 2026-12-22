namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;

    /// <summary>
    /// Raised by the compliance wire harness when a peer sends something it cannot frame or parse, or closes early.
    /// </summary>
    internal sealed class ComplianceWireException : Exception
    {
        internal ComplianceWireException(string message)
            : base(message)
        {
        }

        internal ComplianceWireException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
