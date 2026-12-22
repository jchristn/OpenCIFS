namespace OpenCIFS.Server
{
    /// <summary>
    /// Outcome of a credential lookup made before the state lock is taken.
    /// </summary>
    internal sealed class OpenCifsServerCredentialLookup
    {
        internal OpenCifsServerCredentialLookup(OpenCifsServerCredential? credential, bool failed)
        {
            Credential = credential;
            Failed = failed;
        }

        internal OpenCifsServerCredential? Credential { get; }

        internal bool Failed { get; }
    }
}
