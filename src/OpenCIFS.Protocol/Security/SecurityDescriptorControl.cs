namespace OpenCIFS.Protocol
{
    using System;

    /// <summary>
    /// Control flags of a SECURITY_DESCRIPTOR ([MS-DTYP] 2.4.6).
    /// </summary>
    [Flags]
    public enum SecurityDescriptorControl : ushort
    {
        /// <summary>
        /// No flag.
        /// </summary>
        None = 0x0000,

        /// <summary>
        /// Owner Defaulted (OD): the owner was set by a default mechanism.
        /// </summary>
        OwnerDefaulted = 0x0001,

        /// <summary>
        /// Group Defaulted (GD): the group was set by a default mechanism.
        /// </summary>
        GroupDefaulted = 0x0002,

        /// <summary>
        /// DACL Present (DP). With no DACL offset the DACL is NULL, which grants every access.
        /// </summary>
        DaclPresent = 0x0004,

        /// <summary>
        /// DACL Defaulted (DD).
        /// </summary>
        DaclDefaulted = 0x0008,

        /// <summary>
        /// SACL Present (SP).
        /// </summary>
        SaclPresent = 0x0010,

        /// <summary>
        /// SACL Defaulted (SD).
        /// </summary>
        SaclDefaulted = 0x0020,

        /// <summary>
        /// DACL Trusted (DT).
        /// </summary>
        DaclTrusted = 0x0040,

        /// <summary>
        /// Server Security (SS).
        /// </summary>
        ServerSecurity = 0x0080,

        /// <summary>
        /// DACL Computed Inheritance Required (DC).
        /// </summary>
        DaclAutoInheritRequired = 0x0100,

        /// <summary>
        /// SACL Computed Inheritance Required (SC).
        /// </summary>
        SaclAutoInheritRequired = 0x0200,

        /// <summary>
        /// DACL Auto-Inherited (DI).
        /// </summary>
        DaclAutoInherited = 0x0400,

        /// <summary>
        /// SACL Auto-Inherited (SI).
        /// </summary>
        SaclAutoInherited = 0x0800,

        /// <summary>
        /// DACL Protected (PD).
        /// </summary>
        DaclProtected = 0x1000,

        /// <summary>
        /// SACL Protected (PS).
        /// </summary>
        SaclProtected = 0x2000,

        /// <summary>
        /// Resource Manager Control Valid (RM).
        /// </summary>
        ResourceManagerControlValid = 0x4000,

        /// <summary>
        /// Self-Relative (SR): the descriptor is one contiguous buffer with offsets to its parts.
        /// </summary>
        SelfRelative = 0x8000
    }
}
