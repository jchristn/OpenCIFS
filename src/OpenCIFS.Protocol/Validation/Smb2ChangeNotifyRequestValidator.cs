namespace OpenCIFS.Protocol
{
    /// <summary>
    /// Validates SMB2 CHANGE_NOTIFY requests.
    /// </summary>
    public static class Smb2ChangeNotifyRequestValidator
    {
        // [MS-SMB2] 2.2.35: CompletionFilter is any combination of FILE_NOTIFY_CHANGE_FILE_NAME (0x1) through
        // FILE_NOTIFY_CHANGE_STREAM_WRITE (0x800). Bits the server cannot report are accepted and never fire.
        private const FileNotifyChangeFilter SupportedCompletionFilters = (FileNotifyChangeFilter)0x00000FFF;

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

            if ((request.CompletionFilter & ~SupportedCompletionFilters) != 0)
            {
                throw new ProtocolValidationException("The SMB2 CHANGE_NOTIFY request contains completion-filter bits that are not supported in the current slice.", nameof(request));
            }
        }
    }
}
