namespace OpenCIFS.Security.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Result of sending one NEGOTIATE request through the server dispatch path.
    /// </summary>
    internal sealed class SecurityNegotiateOutcome
    {
        /// <summary>
        /// Instantiate the outcome.
        /// </summary>
        /// <param name="status">Response header status.</param>
        /// <param name="response">Parsed negotiate response, or <c>null</c> for an error response.</param>
        internal SecurityNegotiateOutcome(NtStatus status, Smb2NegotiateResponse? response)
        {
            Status = status;
            Response = response;
        }

        /// <summary>
        /// Response header status.
        /// </summary>
        internal NtStatus Status { get; }

        /// <summary>
        /// Parsed negotiate response, or <c>null</c> for an error response.
        /// </summary>
        internal Smb2NegotiateResponse? Response { get; }
    }
}
