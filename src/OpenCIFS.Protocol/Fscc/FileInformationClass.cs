namespace OpenCIFS.Protocol
{
    /// <summary>
    /// FSCC file information classes used by query and set info paths.
    /// </summary>
    public enum FileInformationClass : byte
    {
        /// <summary>
        /// Directory information.
        /// </summary>
        DirectoryInformation = 0x01,

        /// <summary>
        /// Full directory information.
        /// </summary>
        FullDirectoryInformation = 0x02,

        /// <summary>
        /// Both directory information.
        /// </summary>
        BothDirectoryInformation = 0x03,

        /// <summary>
        /// Basic information.
        /// </summary>
        BasicInformation = 0x04,

        /// <summary>
        /// Standard information.
        /// </summary>
        StandardInformation = 0x05,

        /// <summary>
        /// Internal information.
        /// </summary>
        InternalInformation = 0x06,

        /// <summary>
        /// Extended attribute information.
        /// </summary>
        EaInformation = 0x07,

        /// <summary>
        /// Access information.
        /// </summary>
        AccessInformation = 0x08,

        /// <summary>
        /// File position information ([MS-FSCC] 2.4.35).
        /// </summary>
        PositionInformation = 0x0E,

        /// <summary>
        /// File mode information ([MS-FSCC] 2.4.31).
        /// </summary>
        ModeInformation = 0x10,

        /// <summary>
        /// File alignment information ([MS-FSCC] 2.4.3).
        /// </summary>
        AlignmentInformation = 0x11,

        /// <summary>
        /// File alternate (8.3) name information ([MS-FSCC] 2.4.5).
        /// </summary>
        AlternateNameInformation = 0x15,

        /// <summary>
        /// Name information.
        /// </summary>
        NameInformation = 0x09,

        /// <summary>
        /// Rename information.
        /// </summary>
        RenameInformation = 0x0A,

        /// <summary>
        /// Disposition information.
        /// </summary>
        DispositionInformation = 0x0D,

        /// <summary>
        /// FileNamesInformation ([MS-FSCC] 2.4.33).
        /// </summary>
        NamesInformation = 0x0C,

        /// <summary>
        /// FileAttributeTagInformation ([MS-FSCC] 2.4.6).
        /// </summary>
        AttributeTagInformation = 0x23,

        /// <summary>
        /// FileIdExtdDirectoryInformation ([MS-FSCC] 2.4.24).
        /// </summary>
        IdExtdDirectoryInformation = 0x3C,

        /// <summary>
        /// FileDispositionInformationEx ([MS-FSCC] 2.4.12).
        /// </summary>
        DispositionInformationEx = 0x40,

        /// <summary>
        /// FileId64ExtdDirectoryInformation ([MS-FSCC] 2.4.20).
        /// </summary>
        Id64ExtdDirectoryInformation = 0x4E,

        /// <summary>
        /// FileId64ExtdBothDirectoryInformation ([MS-FSCC] 2.4.19).
        /// </summary>
        Id64ExtdBothDirectoryInformation = 0x4F,

        /// <summary>
        /// FileIdAllExtdDirectoryInformation ([MS-FSCC] 2.4.22).
        /// </summary>
        IdAllExtdDirectoryInformation = 0x50,

        /// <summary>
        /// FileIdAllExtdBothDirectoryInformation ([MS-FSCC] 2.4.21).
        /// </summary>
        IdAllExtdBothDirectoryInformation = 0x51,

        /// <summary>
        /// Allocation information.
        /// </summary>
        AllocationInformation = 0x13,

        /// <summary>
        /// End-of-file information.
        /// </summary>
        EndOfFileInformation = 0x14,

        /// <summary>
        /// All information.
        /// </summary>
        AllInformation = 0x12,

        /// <summary>
        /// Stream information.
        /// </summary>
        StreamInformation = 0x16,

        /// <summary>
        /// File compression information ([MS-FSCC] 2.4.9).
        /// </summary>
        CompressionInformation = 0x1C,

        /// <summary>
        /// Network open information.
        /// </summary>
        NetworkOpenInformation = 0x22,

        /// <summary>
        /// ID both directory information.
        /// </summary>
        IdBothDirectoryInformation = 0x25,

        /// <summary>
        /// ID full directory information.
        /// </summary>
        IdFullDirectoryInformation = 0x26,

        /// <summary>
        /// Normalized name information.
        /// </summary>
        NormalizedNameInformation = 0x30
    }
}
