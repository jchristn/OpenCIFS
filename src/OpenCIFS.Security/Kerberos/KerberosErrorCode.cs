namespace OpenCIFS.Security
{
    /// <summary>
    /// Kerberos protocol error codes (RFC 4120 section 7.5.9) that the OpenCIFS acceptor reports.
    /// </summary>
    public enum KerberosErrorCode
    {
        /// <summary>
        /// No error.
        /// </summary>
        None = 0,

        /// <summary>
        /// KDC_ERR_ETYPE_NOSUPP (14): the encryption type is not supported.
        /// </summary>
        EncryptionTypeNotSupported = 14,

        /// <summary>
        /// KRB_AP_ERR_BAD_INTEGRITY (31): integrity check on a decrypted field failed.
        /// </summary>
        BadIntegrity = 31,

        /// <summary>
        /// KRB_AP_ERR_TKT_EXPIRED (32): the ticket has expired.
        /// </summary>
        TicketExpired = 32,

        /// <summary>
        /// KRB_AP_ERR_TKT_NYV (33): the ticket is not yet valid.
        /// </summary>
        TicketNotYetValid = 33,

        /// <summary>
        /// KRB_AP_ERR_REPEAT (34): the request is a replay.
        /// </summary>
        Replay = 34,

        /// <summary>
        /// KRB_AP_ERR_NOT_US (35): the ticket is not for this server.
        /// </summary>
        NotUs = 35,

        /// <summary>
        /// KRB_AP_ERR_BADMATCH (36): the ticket and authenticator do not match.
        /// </summary>
        BadMatch = 36,

        /// <summary>
        /// KRB_AP_ERR_SKEW (37): the clock skew is too great.
        /// </summary>
        Skew = 37,

        /// <summary>
        /// KRB_AP_ERR_BADVERSION (39): the protocol version is not 5.
        /// </summary>
        BadVersion = 39,

        /// <summary>
        /// KRB_AP_ERR_MSG_TYPE (40): the message type is not the one expected.
        /// </summary>
        MessageType = 40,

        /// <summary>
        /// KRB_AP_ERR_MODIFIED (41): the message stream was modified (the ticket did not decrypt).
        /// </summary>
        Modified = 41,

        /// <summary>
        /// KRB_AP_ERR_BADKEYVER (44): the service key version is not available.
        /// </summary>
        BadKeyVersion = 44,

        /// <summary>
        /// KRB_AP_ERR_NOKEY (45): no service key is available.
        /// </summary>
        NoKey = 45,

        /// <summary>
        /// KRB_AP_ERR_METHOD (48): an alternative authentication method (user-to-user) is required.
        /// </summary>
        Method = 48,

        /// <summary>
        /// KRB_AP_ERR_INAPP_CKSUM (50): the authenticator checksum is not a GSS-API checksum.
        /// </summary>
        InappropriateChecksum = 50,

        /// <summary>
        /// KRB_ERR_GENERIC (60): another failure, for example an authenticator or ticket that does not decode.
        /// </summary>
        Generic = 60
    }
}
