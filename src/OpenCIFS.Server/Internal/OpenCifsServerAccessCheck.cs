namespace OpenCIFS.Server
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// Share-level access checks of CREATE ([MS-SMB2] 3.3.5.9) against TreeConnect.MaximalAccess, and the
    /// computation of Open.GrantedAccess.
    /// </summary>
    internal static class OpenCifsServerAccessCheck
    {
        /// <summary>
        /// [MS-FSA] 2.1.5.1.2.1: the rights MAXIMUM_ALLOWED loses on a read-only file.
        /// </summary>
        internal const uint ReadOnlyFileClearedAccess = OpenCifsShareAccessMask.FileWriteData | OpenCifsShareAccessMask.FileAppendData | OpenCifsShareAccessMask.FileDeleteChild;

        /// <summary>
        /// The bits of a DesiredAccess that are not checked against the share: MAXIMUM_ALLOWED (resolved to the share's
        /// access instead), ACCESS_SYSTEM_SECURITY ([MS-SMB2] 3.3.5.9 clears it before the share check and copies it to
        /// Open.GrantedAccess), and SYNCHRONIZE (servers SHOULD ignore it, [MS-SMB2] 2.2.13.1.1).
        /// </summary>
        private const uint UncheckedAccess = OpenCifsShareAccessMask.MaximumAllowed | OpenCifsShareAccessMask.AccessSystemSecurity | OpenCifsShareAccessMask.Synchronize;

        /// <summary>
        /// The access the request names explicitly: generic rights mapped, MAXIMUM_ALLOWED left out.
        /// </summary>
        internal static uint GetExplicitAccess(uint desiredAccess)
        {
            return OpenCifsShareAccessMask.MapGenericRights(desiredAccess) & ~OpenCifsShareAccessMask.MaximumAllowed;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9 "Open Execution": the DesiredAccess, with generic rights mapped, must be within
        /// TreeConnect.MaximalAccess; a MAXIMUM_ALLOWED request needs some access on the share
        /// ([MS-SMB2] 2.2.13.1.1). Otherwise STATUS_ACCESS_DENIED.
        /// </summary>
        internal static NtStatus CheckDesiredAccess(uint desiredAccess, uint maximalAccess)
        {
            uint requested = GetExplicitAccess(desiredAccess) & ~UncheckedAccess;

            if ((requested & ~maximalAccess) != 0)
            {
                return NtStatus.AccessDenied;
            }

            if ((desiredAccess & OpenCifsShareAccessMask.MaximumAllowed) != 0 && (maximalAccess & ~OpenCifsShareAccessMask.Synchronize) == 0)
            {
                return NtStatus.AccessDenied;
            }

            return NtStatus.Success;
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: creating a file needs FILE_ADD_FILE, and a directory FILE_ADD_SUBDIRECTORY,
        /// on the parent; overwriting needs FILE_WRITE_DATA and superseding DELETE on the file. Those rights are checked
        /// against the share's file security (TreeConnect.MaximalAccess), which covers every file of the share, and
        /// are not added to the open's granted access.
        /// </summary>
        internal static NtStatus CheckDispositionAccess(Smb2CreateDisposition disposition, bool exists, bool isDirectory, uint maximalAccess)
        {
            uint required;

            if (!exists)
            {
                if (disposition == Smb2CreateDisposition.Open || disposition == Smb2CreateDisposition.Overwrite)
                {
                    return NtStatus.Success;
                }

                required = isDirectory ? OpenCifsShareAccessMask.FileAppendData : OpenCifsShareAccessMask.FileWriteData;
            }
            else if (disposition == Smb2CreateDisposition.Supersede)
            {
                required = OpenCifsShareAccessMask.Delete;
            }
            else if (disposition == Smb2CreateDisposition.Overwrite || disposition == Smb2CreateDisposition.OverwriteIf)
            {
                required = OpenCifsShareAccessMask.FileWriteData;
            }
            else
            {
                return NtStatus.Success;
            }

            return (maximalAccess & required) == required ? NtStatus.Success : NtStatus.AccessDenied;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9 "Successful Open Initialization": Open.GrantedAccess is the requested access with generic
        /// rights mapped; MAXIMUM_ALLOWED adds every right of TreeConnect.MaximalAccess (less the write rights
        /// [MS-FSA] 2.1.5.1.2.1 removes from a read-only file); ACCESS_SYSTEM_SECURITY is kept when requested. The
        /// FILE_READ_DATA that FILE_EXECUTE brings is not added to the mask: READ accepts FILE_EXECUTE instead
        /// ([MS-SMB2] 3.3.5.12), so FileAccessInformation reports the access as granted, as Windows does
        /// (smbtorture smb2.getinfo.granted).
        /// </summary>
        internal static uint ComputeGrantedAccess(uint desiredAccess, uint maximalAccess, bool isReadOnlyFile)
        {
            uint granted = GetExplicitAccess(desiredAccess);

            if ((desiredAccess & OpenCifsShareAccessMask.MaximumAllowed) != 0)
            {
                uint maximum = maximalAccess & OpenCifsShareAccessMask.FullAccess;

                if (isReadOnlyFile)
                {
                    maximum &= ~ReadOnlyFileClearedAccess;
                }

                granted |= maximum;
            }

            return granted;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9.5: the maximal access the user has on an object: the share's access, less the write rights
        /// [MS-FSA] 2.1.5.1.2.1 removes from a read-only file.
        /// </summary>
        internal static uint GetObjectMaximalAccess(uint maximalAccess, bool isReadOnlyFile)
        {
            uint access = maximalAccess & OpenCifsShareAccessMask.FullAccess;
            return isReadOnlyFile ? access & ~ReadOnlyFileClearedAccess : access;
        }
    }
}
