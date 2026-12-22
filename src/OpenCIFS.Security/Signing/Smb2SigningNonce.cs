namespace OpenCIFS.Security
{
    using System;

    /// <summary>
    /// Helpers that build the SMB 3.1.1 AES-GMAC signing nonce per [MS-SMB2] section 3.1.4.1.
    /// </summary>
    /// <remarks>
    /// The nonce is twelve bytes: the eight-byte little-endian <c>MessageId</c> followed by a four-byte little-endian
    /// value whose least significant bit is the sender role (zero for a client, one for a server) and whose next bit is
    /// set when the message is an SMB2 CANCEL request. The remaining thirty bits are zero. This type is thread safe.
    /// </remarks>
    public static class Smb2SigningNonce
    {
        /// <summary>
        /// AES-GMAC signing nonce length in bytes.
        /// </summary>
        public const int Smb311SigningNonceLength = 12;

        private const byte ServerRoleBit = 0x01;
        private const byte CancelBit = 0x02;

        /// <summary>
        /// Build the twelve-byte SMB 3.1.1 AES-GMAC signing nonce.
        /// </summary>
        /// <param name="messageId">SMB2 header <c>MessageId</c>.</param>
        /// <param name="isServerToClient"><c>true</c> when the server is the sender of the message (responses and server notifications), <c>false</c> for client-originated requests.</param>
        /// <param name="isCancel"><c>true</c> when the message is an SMB2 CANCEL request. Default: <c>false</c>.</param>
        /// <returns>Twelve-byte nonce.</returns>
        public static byte[] BuildSmb311GmacNonce(ulong messageId, bool isServerToClient, bool isCancel = false)
        {
            byte[] nonce = new byte[Smb311SigningNonceLength];
            nonce[0] = (byte)(messageId & 0xFF);
            nonce[1] = (byte)((messageId >> 8) & 0xFF);
            nonce[2] = (byte)((messageId >> 16) & 0xFF);
            nonce[3] = (byte)((messageId >> 24) & 0xFF);
            nonce[4] = (byte)((messageId >> 32) & 0xFF);
            nonce[5] = (byte)((messageId >> 40) & 0xFF);
            nonce[6] = (byte)((messageId >> 48) & 0xFF);
            nonce[7] = (byte)((messageId >> 56) & 0xFF);
            byte roleAndCancel = 0;

            if (isServerToClient)
            {
                roleAndCancel |= ServerRoleBit;
            }

            if (isCancel)
            {
                roleAndCancel |= CancelBit;
            }

            nonce[8] = roleAndCancel;
            nonce[9] = 0;
            nonce[10] = 0;
            nonce[11] = 0;
            return nonce;
        }
    }
}
