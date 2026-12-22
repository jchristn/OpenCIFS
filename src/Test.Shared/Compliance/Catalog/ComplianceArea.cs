namespace OpenCIFS.Compliance.Tests.Shared
{
    /// <summary>
    /// The kind of requirement a catalog entry records.
    /// </summary>
    internal enum ComplianceArea
    {
        /// <summary>An SMB2 command ([MS-SMB2] 2.2, 3.3.5).</summary>
        Command,

        /// <summary>A status a command returns for a condition the spec names.</summary>
        Status,

        /// <summary>A protocol feature: credits, compounding, signing, encryption, leases, durable handles and so on.</summary>
        Feature,

        /// <summary>An FSCTL or IOCTL code ([MS-SMB2] 2.2.31, 3.3.5.15).</summary>
        Fsctl,

        /// <summary>A QUERY_INFO or SET_INFO information class ([MS-FSCC] 2.4, 2.5).</summary>
        InformationClass,

        /// <summary>A request or response structure's encoding ([MS-SMB2] 2.2).</summary>
        Encoding,

        /// <summary>The transport ([MS-SMB2] 2.1, RFC 1002).</summary>
        Transport,

        /// <summary>NTLM and SPNEGO authentication ([MS-NLMP], [MS-SPNG]).</summary>
        Authentication,

        /// <summary>Client behavior against a server.</summary>
        Client
    }
}
