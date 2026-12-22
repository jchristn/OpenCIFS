namespace OpenCIFS.Protocol
{
    /// <summary>
    /// Validates SMB2 CHANGE_NOTIFY requests.
    /// </summary>
    public static class Smb2ChangeNotifyRequestValidator
    {
        /// <summary>
        /// Validate a CHANGE_NOTIFY request.
        /// </summary>
        /// <param name="request">Request to validate.</param>
        public static void Validate(Smb2ChangeNotifyRequest request)
        {
            if (request == null)
            {
                throw new ProtocolValidationException("The SMB2 CHANGE_NOTIFY request cannot be null.", nameof(request));
            }

            if ((request.Flags & ~Smb2ChangeNotifyFlags.WatchTree) != 0)
            {
                throw new ProtocolValidationException("The SMB2 CHANGE_NOTIFY request contains flags that are not supported in the current slice.", nameof(request));
            }

            if (request.PersistentFileId == 0 && request.VolatileFileId == 0)
            {
                throw new ProtocolValidationException("The SMB2 CHANGE_NOTIFY request must identify a directory handle.", nameof(request));
            }

            // [MS-SMB2] 3.3.5.19: CompletionFilter bits outside FILE_NOTIFY_CHANGE_FILE_NAME through
            // FILE_NOTIFY_CHANGE_STREAM_WRITE are ignored; the request is processed with the valid ones.
        }
    }
}
