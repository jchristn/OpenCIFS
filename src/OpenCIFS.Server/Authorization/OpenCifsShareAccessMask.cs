namespace OpenCIFS.Server
{
    /// <summary>
    /// Access masks for share authorization ([MS-SMB2] 2.2.13.1.1, 2.2.13.1.2).
    /// </summary>
    public static class OpenCifsShareAccessMask
    {
        /// <summary>
        /// <c>FILE_READ_DATA</c> (files) and <c>FILE_LIST_DIRECTORY</c> (directories).
        /// </summary>
        public const uint FileReadData = 0x00000001U;

        /// <summary>
        /// <c>FILE_WRITE_DATA</c> (files) and <c>FILE_ADD_FILE</c> (directories).
        /// </summary>
        public const uint FileWriteData = 0x00000002U;

        /// <summary>
        /// <c>FILE_APPEND_DATA</c> (files) and <c>FILE_ADD_SUBDIRECTORY</c> (directories).
        /// </summary>
        public const uint FileAppendData = 0x00000004U;

        /// <summary>
        /// <c>FILE_READ_EA</c>.
        /// </summary>
        public const uint FileReadEa = 0x00000008U;

        /// <summary>
        /// <c>FILE_WRITE_EA</c>.
        /// </summary>
        public const uint FileWriteEa = 0x00000010U;

        /// <summary>
        /// <c>FILE_EXECUTE</c> (files) and <c>FILE_TRAVERSE</c> (directories).
        /// </summary>
        public const uint FileExecute = 0x00000020U;

        /// <summary>
        /// <c>FILE_DELETE_CHILD</c>.
        /// </summary>
        public const uint FileDeleteChild = 0x00000040U;

        /// <summary>
        /// <c>FILE_READ_ATTRIBUTES</c>.
        /// </summary>
        public const uint FileReadAttributes = 0x00000080U;

        /// <summary>
        /// <c>FILE_WRITE_ATTRIBUTES</c>.
        /// </summary>
        public const uint FileWriteAttributes = 0x00000100U;

        /// <summary>
        /// <c>DELETE</c>.
        /// </summary>
        public const uint Delete = 0x00010000U;

        /// <summary>
        /// <c>READ_CONTROL</c>.
        /// </summary>
        public const uint ReadControl = 0x00020000U;

        /// <summary>
        /// <c>WRITE_DAC</c>.
        /// </summary>
        public const uint WriteDac = 0x00040000U;

        /// <summary>
        /// <c>WRITE_OWNER</c>.
        /// </summary>
        public const uint WriteOwner = 0x00080000U;

        /// <summary>
        /// <c>SYNCHRONIZE</c>.
        /// </summary>
        public const uint Synchronize = 0x00100000U;

        /// <summary>
        /// <c>ACCESS_SYSTEM_SECURITY</c>.
        /// </summary>
        public const uint AccessSystemSecurity = 0x01000000U;

        /// <summary>
        /// <c>MAXIMUM_ALLOWED</c>.
        /// </summary>
        public const uint MaximumAllowed = 0x02000000U;

        /// <summary>
        /// <c>GENERIC_ALL</c>.
        /// </summary>
        public const uint GenericAll = 0x10000000U;

        /// <summary>
        /// <c>GENERIC_EXECUTE</c>.
        /// </summary>
        public const uint GenericExecute = 0x20000000U;

        /// <summary>
        /// <c>GENERIC_WRITE</c>.
        /// </summary>
        public const uint GenericWrite = 0x40000000U;

        /// <summary>
        /// <c>GENERIC_READ</c>.
        /// </summary>
        public const uint GenericRead = 0x80000000U;

        /// <summary>
        /// <c>FILE_ALL_ACCESS</c> (<c>0x001F01FF</c>): every specific and standard right. The <c>MaximalAccess</c> of a
        /// read-write share.
        /// </summary>
        public const uint FullAccess = 0x001F01FFU;

        /// <summary>
        /// The rights that change a file, a directory, or its security: <c>FILE_WRITE_DATA</c>,
        /// <c>FILE_APPEND_DATA</c>, <c>FILE_WRITE_EA</c>, <c>FILE_DELETE_CHILD</c>, <c>FILE_WRITE_ATTRIBUTES</c>,
        /// <c>DELETE</c>, <c>WRITE_DAC</c>, and <c>WRITE_OWNER</c> (<c>0x000D0156</c>).
        /// </summary>
        public const uint WriteRights = FileWriteData | FileAppendData | FileWriteEa | FileDeleteChild | FileWriteAttributes | Delete | WriteDac | WriteOwner;

        /// <summary>
        /// <see cref="FullAccess" /> without <see cref="WriteRights" /> (<c>0x001200A9</c>): read data and list
        /// directories, read attributes and extended attributes, execute and traverse, read the security descriptor, and
        /// synchronize. The <c>MaximalAccess</c> of a read-only share, and what a Windows share with the Read
        /// permission returns.
        /// </summary>
        public const uint ReadOnly = FullAccess & ~WriteRights;

        /// <summary>
        /// <c>FILE_GENERIC_READ</c>: the rights <c>GENERIC_READ</c> stands for.
        /// </summary>
        public const uint FileGenericRead = FileReadData | FileReadAttributes | FileReadEa | Synchronize | ReadControl;

        /// <summary>
        /// <c>FILE_GENERIC_WRITE</c>: the rights <c>GENERIC_WRITE</c> stands for.
        /// </summary>
        public const uint FileGenericWrite = FileWriteData | FileAppendData | FileWriteAttributes | FileWriteEa | Synchronize | ReadControl;

        /// <summary>
        /// <c>FILE_GENERIC_EXECUTE</c>: the rights <c>GENERIC_EXECUTE</c> stands for.
        /// </summary>
        public const uint FileGenericExecute = FileReadAttributes | FileExecute | Synchronize | ReadControl;

        /// <summary>
        /// Replace the generic bits of <paramref name="accessMask" /> with the specific rights they stand for
        /// ([MS-SMB2] 2.2.13.1.1: <c>GENERIC_ALL</c> is every right except <c>MAXIMUM_ALLOWED</c> and
        /// <c>ACCESS_SYSTEM_SECURITY</c>). Other bits are kept as they are.
        /// </summary>
        /// <param name="accessMask">Access mask.</param>
        /// <returns>The mask without generic bits.</returns>
        public static uint MapGenericRights(uint accessMask)
        {
            uint mapped = accessMask & ~(GenericAll | GenericExecute | GenericWrite | GenericRead);

            if ((accessMask & GenericRead) != 0)
            {
                mapped |= FileGenericRead;
            }

            if ((accessMask & GenericWrite) != 0)
            {
                mapped |= FileGenericWrite;
            }

            if ((accessMask & GenericExecute) != 0)
            {
                mapped |= FileGenericExecute;
            }

            if ((accessMask & GenericAll) != 0)
            {
                mapped |= FullAccess;
            }

            return mapped;
        }

        /// <summary>
        /// Whether <paramref name="maximalAccess" /> lets nothing be changed: it holds none of
        /// <see cref="WriteRights" />. Such a tree connect reports <c>FILE_READ_ONLY_VOLUME</c> in
        /// FileFsAttributeInformation.
        /// </summary>
        /// <param name="maximalAccess">A tree connect's maximal access.</param>
        /// <returns><c>true</c> when the mask holds no write right.</returns>
        public static bool IsReadOnly(uint maximalAccess)
        {
            return (MapGenericRights(maximalAccess) & WriteRights) == 0;
        }
    }
}
