namespace OpenCIFS.Server
{
    using System;

    /// <summary>
    /// Identifies a file in an <see cref="IOpenCifsSharedStateStore" />: the volume the file lives on and the stable file
    /// identifier the storage seam reports (<see cref="OpenCifsFileInformation.FileId" />). The key never contains a
    /// path, so a rename does not change it.
    /// </summary>
    /// <remarks>
    /// Instances are immutable and safe to share between threads. Two keys are equal when both the volume identifier
    /// (compared ordinally) and the file identifier are equal.
    /// </remarks>
    public sealed class OpenCifsSharedFileKey : IEquatable<OpenCifsSharedFileKey>
    {
        /// <summary>
        /// Maximum length of <see cref="VolumeId" />, in characters.
        /// </summary>
        public const int MaximumVolumeIdLength = 256;

        /// <summary>
        /// Initialize a file key.
        /// </summary>
        /// <param name="volumeId">Volume identifier: the same string on every server instance that serves the volume. 1 to 256 characters.</param>
        /// <param name="fileId">Stable 64-bit file identifier from the storage seam.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="volumeId" /> is null or whitespace.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="volumeId" /> is longer than <see cref="MaximumVolumeIdLength" />.</exception>
        public OpenCifsSharedFileKey(string volumeId, ulong fileId)
        {
            if (string.IsNullOrWhiteSpace(volumeId))
            {
                throw new ArgumentNullException(nameof(volumeId), "VolumeId cannot be null or whitespace.");
            }

            if (volumeId.Length > MaximumVolumeIdLength)
            {
                throw new ArgumentOutOfRangeException(nameof(volumeId), "VolumeId cannot be longer than " + MaximumVolumeIdLength + " characters.");
            }

            VolumeId = volumeId;
            FileId = fileId;
        }

        /// <summary>
        /// Volume identifier. Never null or empty.
        /// </summary>
        public string VolumeId { get; }

        /// <summary>
        /// Stable file identifier from the storage seam.
        /// </summary>
        public ulong FileId { get; }

        /// <summary>
        /// Compare with another key.
        /// </summary>
        /// <param name="other">Other key, or null.</param>
        /// <returns><c>true</c> when both identify the same file.</returns>
        public bool Equals(OpenCifsSharedFileKey? other)
        {
            return other != null && other.FileId == FileId && string.Equals(other.VolumeId, VolumeId, StringComparison.Ordinal);
        }

        /// <summary>
        /// Compare with another object.
        /// </summary>
        /// <param name="obj">Other object, or null.</param>
        /// <returns><c>true</c> when <paramref name="obj" /> is an equal key.</returns>
        public override bool Equals(object? obj)
        {
            return Equals(obj as OpenCifsSharedFileKey);
        }

        /// <summary>
        /// Hash code consistent with <see cref="Equals(OpenCifsSharedFileKey)" />.
        /// </summary>
        /// <returns>Hash code.</returns>
        public override int GetHashCode()
        {
            return HashCode.Combine(StringComparer.Ordinal.GetHashCode(VolumeId), FileId);
        }

        /// <summary>
        /// Render the key as <c>volume:fileId</c> (hexadecimal file identifier).
        /// </summary>
        /// <returns>Text form.</returns>
        public override string ToString()
        {
            return VolumeId + ":" + FileId.ToString("X16", System.Globalization.CultureInfo.InvariantCulture);
        }
    }
}
