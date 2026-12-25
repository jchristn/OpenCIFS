namespace OpenCIFS.Security.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Result of one SESSION_SETUP leg sent through the server dispatch path.
    /// </summary>
    internal sealed class KerberosSessionSetupLeg
    {
        internal KerberosSessionSetupLeg(NtStatus status, ulong sessionId, Smb2SessionSetupResponse? response)
        {
            Status = status;
            SessionId = sessionId;
            Response = response;
        }

        internal NtStatus Status { get; }

        internal ulong SessionId { get; }

        internal Smb2SessionSetupResponse? Response { get; }
    }
}
