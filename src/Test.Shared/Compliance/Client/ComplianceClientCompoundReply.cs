namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// One response of a scripted compound response frame (see <see cref="ComplianceClientScriptSteps.SendCompoundAsync" />):
    /// the request it answers, its status and body, the credits it grants, and the AsyncId of an asynchronous response.
    /// </summary>
    internal sealed class ComplianceClientCompoundReply
    {
        internal ComplianceClientCompoundReply(ComplianceClientWireMessage request, uint status, byte[] body, ushort credits = 1, ulong? asyncId = null)
        {
            Request = request;
            Status = status;
            Body = body;
            Credits = credits;
            AsyncId = asyncId;
        }

        internal ComplianceClientWireMessage Request { get; }

        internal uint Status { get; }

        internal byte[] Body { get; }

        internal ushort Credits { get; }

        internal ulong? AsyncId { get; }
    }
}
