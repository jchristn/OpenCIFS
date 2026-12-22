namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Volume facts the server reports for FileFsVolumeInformation, FileFsSizeInformation,
    /// FileFsFullSizeInformation, and FileFsSectorSizeInformation ([MS-FSCC] 2.5).
    /// </summary>
    public sealed class OpenCifsFileSystemVolumeInformation
    {
        /// <summary>
        /// Volume label. Default: empty, in which case the server reports the share name.
        /// </summary>
        public string VolumeLabel
        {
            get
            {
                return _VolumeLabel;
            }
            set
            {
                _VolumeLabel = value ?? string.Empty;
            }
        }

        /// <summary>
        /// Volume serial number. Default: <c>0</c>.
        /// </summary>
        public uint VolumeSerialNumber { get; set; }

        /// <summary>
        /// Volume creation time in UTC. Default: 1601-01-01 (FILETIME zero).
        /// </summary>
        public DateTime VolumeCreationTimeUtc { get; set; } = DateTime.FromFileTimeUtc(0);

        /// <summary>
        /// Bytes per sector. Default: <c>512</c>. Minimum: <c>1</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is zero.</exception>
        public uint BytesPerSector
        {
            get
            {
                return _BytesPerSector;
            }
            set
            {
                if (value == 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(BytesPerSector), "BytesPerSector must be at least 1.");
                }

                _BytesPerSector = value;
            }
        }

        /// <summary>
        /// Sectors per allocation unit (cluster). Default: <c>8</c>. Minimum: <c>1</c>.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is zero.</exception>
        public uint SectorsPerAllocationUnit
        {
            get
            {
                return _SectorsPerAllocationUnit;
            }
            set
            {
                if (value == 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(SectorsPerAllocationUnit), "SectorsPerAllocationUnit must be at least 1.");
                }

                _SectorsPerAllocationUnit = value;
            }
        }

        /// <summary>
        /// Total allocation units on the volume. Default: <c>0</c>.
        /// </summary>
        public ulong TotalAllocationUnits { get; set; }

        /// <summary>
        /// Allocation units available to the caller. Default: <c>0</c>.
        /// </summary>
        public ulong CallerAvailableAllocationUnits { get; set; }

        /// <summary>
        /// Allocation units available on the volume regardless of quota. Default: <c>0</c>.
        /// </summary>
        public ulong ActualAvailableAllocationUnits { get; set; }

        private string _VolumeLabel = string.Empty;
        private uint _BytesPerSector = 512;
        private uint _SectorsPerAllocationUnit = 8;
    }
}
