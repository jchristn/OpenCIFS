namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// SECURITY_INFORMATION flags ([MS-DTYP] 2.4.7) carried in the AdditionalInformation field of an SMB2 QUERY_INFO
    /// or SET_INFO request with InfoType SMB2_0_INFO_SECURITY ([MS-SMB2] 2.2.37, 2.2.39). They select the parts of a
    /// security descriptor that are read or written.
    /// </summary>
    [Flags]
    public enum SecurityInformationFlags : uint
    {
        /// <summary>
        /// No part.
        /// </summary>
        None = 0x00000000,

        /// <summary>
        /// The owner SID. <c>OWNER_SECURITY_INFORMATION</c>.
        /// </summary>
        Owner = 0x00000001,

        /// <summary>
        /// The primary group SID. <c>GROUP_SECURITY_INFORMATION</c>.
        /// </summary>
        Group = 0x00000002,

        /// <summary>
        /// The discretionary ACL. <c>DACL_SECURITY_INFORMATION</c>.
        /// </summary>
        Dacl = 0x00000004,

        /// <summary>
        /// The system ACL, without mandatory label ACEs. <c>SACL_SECURITY_INFORMATION</c>.
        /// </summary>
        Sacl = 0x00000008,

        /// <summary>
        /// The mandatory label ACEs of the system ACL. <c>LABEL_SECURITY_INFORMATION</c>.
        /// </summary>
        Label = 0x00000010,

        /// <summary>
        /// The resource attribute ACEs of the system ACL. <c>ATTRIBUTE_SECURITY_INFORMATION</c>.
        /// </summary>
        Attribute = 0x00000020,

        /// <summary>
        /// The central access policy ACEs of the system ACL. <c>SCOPE_SECURITY_INFORMATION</c>.
        /// </summary>
        Scope = 0x00000040,

        /// <summary>
        /// Every part, for a backup or restore. <c>BACKUP_SECURITY_INFORMATION</c>.
        /// </summary>
        Backup = 0x00010000,

        /// <summary>
        /// Every flag [MS-SMB2] 2.2.37 and 2.2.39 specify. A server ignores any other bit ([MS-SMB2] 3.3.5.20.3,
        /// 3.3.5.21.3).
        /// </summary>
        AllSpecified = Owner | Group | Dacl | Sacl | Label | Attribute | Scope | Backup
    }
}
