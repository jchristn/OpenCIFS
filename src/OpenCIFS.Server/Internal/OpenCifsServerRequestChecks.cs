namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Field checks the server applies to CREATE, QUERY_INFO and SET_INFO requests. Unlike the protocol validators,
    /// which a client uses to refuse to send a request, these return the status [MS-SMB2] and [MS-FSA] specify, so
    /// a well-formed request the server does not accept is answered rather than treated as a protocol error.
    /// </summary>
    internal static class OpenCifsServerRequestChecks
    {
        private const uint DeleteAccess = 0x00010000U;
        private const uint ValidShareAccessMask = 0x00000007U;
        private const uint ReservedCreateOptionsMask = 0xFF000000U;
        private const uint UnsupportedCreateOptionsMask = 0x00102080U;
        private const uint InvalidFileAttributesMask = 0xFFFF8048U;
        private const uint InvalidDesiredAccessMask = 0x0CE0FE00U;

        // [MS-SMB2] 2.2.37, 2.2.39: AdditionalInformation flags of SMB2_0_INFO_SECURITY.
        private const uint OwnerSecurityInformation = 0x00000001U;
        private const uint GroupSecurityInformation = 0x00000002U;
        private const uint DaclSecurityInformation = 0x00000004U;
        private const uint SaclSecurityInformation = 0x00000008U;
        private const uint LabelSecurityInformation = 0x00000010U;
        private const uint AttributeSecurityInformation = 0x00000020U;
        private const uint ScopeSecurityInformation = 0x00000040U;
        private const uint BackupSecurityInformation = 0x00010000U;

        internal static NtStatus CheckCreate(Smb2CreateRequest request, bool isDurableReconnect = false)
        {
            // [MS-SMB2] 3.3.5.9.7, 3.3.5.9.12: a durable reconnect does no "Path Name Validation" or "Open Execution",
            // so the request fields those phases check (ImpersonationLevel, DesiredAccess, CreateOptions and the
            // rest) are not checked; the reconnect checks decide the result.
            if (isDurableReconnect)
            {
                return NtStatus.Success;
            }

            // [MS-SMB2] 3.3.5.9: an impersonation level outside the defined range.
            if (!Enum.IsDefined(typeof(Smb2ImpersonationLevel), request.ImpersonationLevel))
            {
                return NtStatus.BadImpersonationLevel;
            }

            if (!Enum.IsDefined(typeof(Smb2OplockLevel), request.RequestedOplockLevel) ||
                !Enum.IsDefined(typeof(Smb2CreateDisposition), request.CreateDisposition) ||
                (request.ShareAccess & ~ValidShareAccessMask) != 0)
            {
                return NtStatus.InvalidParameter;
            }

            // [MS-SMB2] 2.2.13, 3.3.5.9: reserved CreateOptions bits are STATUS_INVALID_PARAMETER.
            if (((uint)request.CreateOptions & ReservedCreateOptionsMask) != 0)
            {
                return NtStatus.InvalidParameter;
            }

            // [MS-FSA] 2.1.5.1: an empty or reserved desired access is STATUS_ACCESS_DENIED. Windows applies this before
            // the FileAttributes check below (smbtorture smb2.create.gentest), so it does too.
            if (request.DesiredAccess == 0 || (request.DesiredAccess & InvalidDesiredAccessMask) != 0)
            {
                return NtStatus.AccessDenied;
            }

            // [MS-SMB2] 2.2.13: FileAttributes bits that are not valid for a file (FILE_ATTRIBUTE_VOLUME,
            // FILE_ATTRIBUTE_DEVICE, 0x8000 and above) are STATUS_INVALID_PARAMETER.
            if (((uint)request.FileAttributes & InvalidFileAttributesMask) != 0)
            {
                return NtStatus.InvalidParameter;
            }

            // [MS-SMB2] 3.3.5.9: FILE_RESERVE_OPFILTER, FILE_OPEN_BY_FILE_ID and FILE_CREATE_TREE_CONNECTION are not
            // supported by this server, as on Windows.
            if (((uint)request.CreateOptions & UnsupportedCreateOptionsMask) != 0)
            {
                return NtStatus.NotSupported;
            }

            bool directoryFile = (request.CreateOptions & Smb2CreateOptions.DirectoryFile) != 0;

            // [MS-FSA] 2.1.5.1: FILE_DIRECTORY_FILE with FILE_NON_DIRECTORY_FILE, and FILE_DIRECTORY_FILE with a
            // disposition other than FILE_CREATE, FILE_OPEN or FILE_OPEN_IF, are STATUS_INVALID_PARAMETER.
            if (directoryFile && (request.CreateOptions & Smb2CreateOptions.NonDirectoryFile) != 0)
            {
                return NtStatus.InvalidParameter;
            }

            if (directoryFile &&
                request.CreateDisposition != Smb2CreateDisposition.Create &&
                request.CreateDisposition != Smb2CreateDisposition.Open &&
                request.CreateDisposition != Smb2CreateDisposition.OpenIf)
            {
                return NtStatus.InvalidParameter;
            }

            // [MS-SMB2] 3.3.5.9: a name that begins with a path separator.
            if (request.Name.Length != 0 && (request.Name[0] == '\\' || request.Name[0] == '/'))
            {
                return NtStatus.InvalidParameter;
            }

            if (request.Name.Length == 0)
            {
                // An empty name opens the share root, an existing directory ([MS-FSA] 2.1.5.1.2).
                if ((request.CreateOptions & Smb2CreateOptions.NonDirectoryFile) != 0)
                {
                    return NtStatus.FileIsADirectory;
                }

                // [MS-FSA] 2.1.5.1.2: the root directory cannot be created, overwritten or superseded.
                if (request.CreateDisposition != Smb2CreateDisposition.Open && request.CreateDisposition != Smb2CreateDisposition.OpenIf)
                {
                    return NtStatus.AccessDenied;
                }
            }

            // [MS-FSA] 2.1.5.1: "If CreateOptions.FILE_DELETE_ON_CLOSE && !DesiredAccess.DELETE".
            if ((request.CreateOptions & Smb2CreateOptions.DeleteOnClose) != 0 &&
                (request.DesiredAccess & DeleteAccess) == 0)
            {
                return NtStatus.InvalidParameter;
            }

            try
            {
                Smb2CreateRequestValidator.ValidateCreateContexts(request);
            }
            catch (ProtocolValidationException)
            {
                // [MS-SMB2] 3.3.5.9: malformed or duplicated create contexts.
                return NtStatus.InvalidParameter;
            }

            return NtStatus.Success;
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.14: querying the owner, group, label or DACL needs READ_CONTROL, and the SACL
        /// ACCESS_SYSTEM_SECURITY. Unknown AdditionalInformation bits are ignored ([MS-SMB2] 3.3.5.20.3).
        /// </summary>
        internal static bool CanQuerySecurity(uint grantedAccess, uint additionalInformation)
        {
            if ((additionalInformation & (OwnerSecurityInformation | GroupSecurityInformation | DaclSecurityInformation | LabelSecurityInformation)) != 0 &&
                (grantedAccess & OpenCifsShareAccessMask.ReadControl) == 0)
            {
                return false;
            }

            return (additionalInformation & SaclSecurityInformation) == 0 || (grantedAccess & OpenCifsShareAccessMask.AccessSystemSecurity) != 0;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.21.3 steps 1 to 6: the SACL and SCOPE need ACCESS_SYSTEM_SECURITY, the DACL and
        /// ATTRIBUTE need WRITE_DAC, the owner, group and label need WRITE_OWNER when the object store supports
        /// security (step 3), and BACKUP needs all three. Unknown bits are ignored.
        /// </summary>
        internal static bool CanSetSecurity(uint grantedAccess, uint additionalInformation, bool storeSupportsSecurity)
        {
            if ((additionalInformation & (SaclSecurityInformation | ScopeSecurityInformation)) != 0 && (grantedAccess & OpenCifsShareAccessMask.AccessSystemSecurity) == 0)
            {
                return false;
            }

            if ((additionalInformation & (DaclSecurityInformation | AttributeSecurityInformation)) != 0 && (grantedAccess & OpenCifsShareAccessMask.WriteDac) == 0)
            {
                return false;
            }

            if (storeSupportsSecurity && (additionalInformation & (OwnerSecurityInformation | GroupSecurityInformation | LabelSecurityInformation)) != 0 && (grantedAccess & OpenCifsShareAccessMask.WriteOwner) == 0)
            {
                return false;
            }

            const uint backupAccess = OpenCifsShareAccessMask.WriteDac | OpenCifsShareAccessMask.WriteOwner | OpenCifsShareAccessMask.AccessSystemSecurity;
            return (additionalInformation & BackupSecurityInformation) == 0 || (grantedAccess & backupAccess) == backupAccess;
        }

        internal static NtStatus CheckInfoType(Smb2InfoType infoType)
        {
            switch (infoType)
            {
                case Smb2InfoType.File:
                case Smb2InfoType.FileSystem:
                case Smb2InfoType.Security:
                    return NtStatus.Success;
                case Smb2InfoType.Quota:
                    // [MS-SMB2] 3.3.5.20.4, 3.3.5.21.4: "If the object store does not support quotas, the server MUST
                    // fail the request with STATUS_NOT_SUPPORTED." The storage seam keeps no quotas. SMB2_0_INFO_SECURITY
                    // is handled before this check (OpenCifsServerHost.Security.cs).
                    return NtStatus.NotSupported;
                default:
                    // [MS-SMB2] 3.3.5.20, 3.3.5.21: an InfoType that is not valid.
                    return NtStatus.InvalidParameter;
            }
        }

        internal static bool IsQueryableFileInformationClass(byte informationClass)
        {
            // [MS-FSCC] 2.4: the classes a QUERY_INFO can name.
            switch (informationClass)
            {
                case 0x04: // FileBasicInformation
                case 0x05: // FileStandardInformation
                case 0x06: // FileInternalInformation
                case 0x07: // FileEaInformation
                case 0x08: // FileAccessInformation
                case 0x09: // FileNameInformation
                case 0x0E: // FilePositionInformation
                case 0x0F: // FileFullEaInformation
                case 0x10: // FileModeInformation
                case 0x11: // FileAlignmentInformation
                case 0x12: // FileAllInformation
                case 0x15: // FileAlternateNameInformation
                case 0x16: // FileStreamInformation
                case 0x17: // FilePipeInformation
                case 0x18: // FilePipeLocalInformation
                case 0x19: // FilePipeRemoteInformation
                case 0x1C: // FileCompressionInformation
                case 0x22: // FileNetworkOpenInformation
                case 0x23: // FileAttributeTagInformation
                case 0x30: // FileNormalizedNameInformation
                case 0x3B: // FileIdInformation
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.20.1: the classes [MS-FSCC] 2.4 documents with Query in the Uses column that 2.2.37 does not
        /// list for QUERY_INFO (the directory enumeration classes, which QUERY_DIRECTORY uses, and
        /// FileQuotaInformation). They SHOULD be failed with STATUS_NOT_SUPPORTED.
        /// </summary>
        internal static bool IsDocumentedUnlistedQueryFileInformationClass(byte informationClass)
        {
            switch (informationClass)
            {
                case 0x01: // FileDirectoryInformation
                case 0x02: // FileFullDirectoryInformation
                case 0x03: // FileBothDirectoryInformation
                case 0x0C: // FileNamesInformation
                case 0x20: // FileQuotaInformation
                case 0x25: // FileIdBothDirectoryInformation
                case 0x26: // FileIdFullDirectoryInformation
                case 0x3C: // FileIdExtdDirectoryInformation
                case 0x4E: // FileId64ExtdDirectoryInformation
                case 0x4F: // FileId64ExtdBothDirectoryInformation
                case 0x50: // FileIdAllExtdDirectoryInformation
                case 0x51: // FileIdAllExtdBothDirectoryInformation
                    return true;
                default:
                    return false;
            }
        }

        internal static bool IsQueryableFileSystemInformationClass(byte informationClass)
        {
            // [MS-FSCC] 2.5: FileFsLabelInformation (2) can only be set.
            switch (informationClass)
            {
                case 0x01:
                case 0x03:
                case 0x04:
                case 0x05:
                case 0x06:
                case 0x07:
                case 0x08:
                case 0x0B:
                    return true;
                default:
                    return false;
            }
        }

        internal static int GetQueryFixedLength(Smb2InfoType infoType, byte informationClass, int encodedLength)
        {
            // [MS-FSA] 2.1.5.12, 2.1.5.13: a buffer smaller than the fixed part of the class is
            // STATUS_INFO_LENGTH_MISMATCH; a variable-length class that does not fit whole is returned truncated with
            // STATUS_BUFFER_OVERFLOW.
            if (infoType == Smb2InfoType.File)
            {
                switch (informationClass)
                {
                    // The minimums are the structure sizes including the first name character and alignment, as
                    // Windows reports them.
                    case 0x09:
                    case 0x15:
                    case 0x30:
                        return Math.Min(encodedLength, 8);
                    case 0x12:
                        return Math.Min(encodedLength, 104);
                    case 0x16:
                        return Math.Min(encodedLength, 32);
                    default:
                        return encodedLength;
                }
            }

            switch (informationClass)
            {
                case 0x01:
                    return Math.Min(encodedLength, 24);
                case 0x05:
                    return Math.Min(encodedLength, 16);
                default:
                    return encodedLength;
            }
        }
    }
}
