namespace OpenCIFS.Server
{
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Host-supplied credential store consulted during NTLM session setup.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Given the user name and domain carried in the NTLM AUTHENTICATE message, the resolver returns the NT one-way
    /// function value for that user (the MD4 hash of the UTF-16LE password, the input to NTOWFv2 in [MS-NLMP] 3.3.2),
    /// or <c>null</c> to decline. The library computes and verifies the NTLMv2 proof itself, so the host never hands
    /// over a plaintext password.
    /// </para>
    /// <para>
    /// The server treats a declined user and a wrong password identically: both fail with <c>STATUS_LOGON_FAILURE</c>,
    /// and the verification work done for an unknown user is the same as for a known one, so a client cannot tell
    /// whether the user exists.
    /// </para>
    /// <para>
    /// Implementations must be thread safe: the direct-TCP server calls the resolver from many connections at once,
    /// outside its state lock. Exceptions thrown by the resolver fail the session setup with
    /// <c>STATUS_LOGON_FAILURE</c> and are reported to the host's diagnostic logger.
    /// </para>
    /// </remarks>
    public interface IOpenCifsCredentialResolver
    {
        /// <summary>
        /// Resolve the NT one-way function value for a user.
        /// </summary>
        /// <param name="request">User name, domain, and workstation from the AUTHENTICATE message. Never <c>null</c>.</param>
        /// <param name="cancellationToken">Cancellation token; signalled when the connection or server stops.</param>
        /// <returns>The credential, or <c>null</c> to decline the user.</returns>
        ValueTask<OpenCifsServerCredential?> ResolveAsync(OpenCifsServerCredentialRequest request, CancellationToken cancellationToken = default);
    }
}
