namespace OpenCIFS.Client
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Decodes the information buffers of QUERY_INFO and QUERY_DIRECTORY responses for the client facade. A buffer
    /// that does not conform to [MS-FSCC] fails the operation with <see cref="OpenCifsClientProtocolException" />
    /// ([MS-SMB2] 3.2.5.1.7: "fail the corresponding application request with an error indicating that an invalid
    /// network response was received") instead of surfacing the codec's exception.
    /// </summary>
    internal static class OpenCifsClientInformationDecoder
    {
        internal static FileAllInformation AllInformation(byte[] buffer)
        {
            try
            {
                return FileAllInformation.ReadFrom(buffer);
            }
            catch (Exception exception) when (IsDecodeFailure(exception))
            {
                throw Invalid("FILE_ALL_INFORMATION", exception);
            }
        }

        internal static FileStandardInformation StandardInformation(byte[] buffer)
        {
            try
            {
                return FileStandardInformation.ReadFrom(buffer);
            }
            catch (Exception exception) when (IsDecodeFailure(exception))
            {
                throw Invalid("FILE_STANDARD_INFORMATION", exception);
            }
        }

        internal static FileNetworkOpenInformation NetworkOpenInformation(byte[] buffer)
        {
            try
            {
                return FileNetworkOpenInformation.ReadFrom(buffer);
            }
            catch (Exception exception) when (IsDecodeFailure(exception))
            {
                throw Invalid("FILE_NETWORK_OPEN_INFORMATION", exception);
            }
        }

        internal static FileNameInformation NameInformation(byte[] buffer)
        {
            try
            {
                return FileNameInformation.ReadFrom(buffer);
            }
            catch (Exception exception) when (IsDecodeFailure(exception))
            {
                throw Invalid("FILE_NAME_INFORMATION", exception);
            }
        }

        internal static FileFullDirectoryInformationEntry[] FullDirectoryEntries(byte[] buffer)
        {
            try
            {
                return FileFullDirectoryInformationEntry.DecodeEntries(buffer);
            }
            catch (Exception exception) when (IsDecodeFailure(exception))
            {
                throw Invalid("FILE_FULL_DIR_INFORMATION", exception);
            }
        }

        private static bool IsDecodeFailure(Exception exception)
        {
            return exception is ProtocolEncodingException ||
                exception is ArgumentException ||
                exception is IndexOutOfRangeException ||
                exception is OverflowException;
        }

        private static OpenCifsClientProtocolException Invalid(string structure, Exception cause)
        {
            return new OpenCifsClientProtocolException("The server returned a malformed " + structure + " buffer: " + cause.Message, cause);
        }
    }
}
