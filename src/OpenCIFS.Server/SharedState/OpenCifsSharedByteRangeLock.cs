namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// A byte-range lock held by an open ([MS-FSA] 2.1.1.4 ByteRangeLock) as an <see cref="IOpenCifsSharedStateStore" />
    /// records it.
    /// </summary>
    /// <remarks>
    /// Instances are immutable and safe to share between threads. SMB2 locks are owned by the open, so the lock key of
    /// [MS-FSA] is not used.
    /// </remarks>
    public sealed class OpenCifsSharedByteRangeLock
    {
        /// <summary>
        /// Initialize a lock record.
        /// </summary>
        /// <param name="ownerOpenId">Identifier of the open that holds the lock (<see cref="OpenCifsSharedOpen.OpenId" />).</param>
        /// <param name="offset">First byte of the range.</param>
        /// <param name="length">Length of the range in bytes; may be zero.</param>
        /// <param name="isExclusive"><c>true</c> for an exclusive lock, <c>false</c> for a shared lock.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="ownerOpenId" /> is null or whitespace.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="ownerOpenId" /> is longer than 256 characters.</exception>
        public OpenCifsSharedByteRangeLock(string ownerOpenId, ulong offset, ulong length, bool isExclusive)
        {
            OpenCifsSharedOpen.ValidateIdentifier(ownerOpenId, nameof(ownerOpenId));
            OwnerOpenId = ownerOpenId;
            Offset = offset;
            Length = length;
            IsExclusive = isExclusive;
        }

        /// <summary>
        /// Identifier of the owning open.
        /// </summary>
        public string OwnerOpenId { get; }

        /// <summary>
        /// First byte of the range.
        /// </summary>
        public ulong Offset { get; }

        /// <summary>
        /// Length of the range in bytes.
        /// </summary>
        public ulong Length { get; }

        /// <summary>
        /// Whether the lock is exclusive.
        /// </summary>
        public bool IsExclusive { get; }

        /// <summary>
        /// Determine whether an access to a range conflicts with a list of byte-range locks, following
        /// [MS-FSA] 2.1.4.10 exactly (including its treatment of zero-length ranges).
        /// </summary>
        /// <param name="locks">Locks held on the file.</param>
        /// <param name="offset">First byte of the accessed range.</param>
        /// <param name="length">Length of the accessed range.</param>
        /// <param name="isExclusive">Whether the access has exclusive intent (a write, or an exclusive lock).</param>
        /// <param name="lockIntent">Whether the access is a lock request rather than a read or write.</param>
        /// <param name="openId">Identifier of the open performing the access.</param>
        /// <returns><c>true</c> when the access conflicts.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="locks" /> or <paramref name="openId" /> is null.</exception>
        public static bool Conflicts(IReadOnlyList<OpenCifsSharedByteRangeLock> locks, ulong offset, ulong length, bool isExclusive, bool lockIntent, string openId)
        {
            ArgumentNullException.ThrowIfNull(locks);
            ArgumentNullException.ThrowIfNull(openId);

            if (offset == 0 && length == 0)
            {
                return false;
            }

            ulong lastByte = unchecked(offset + length - 1);

            for (int index = 0; index < locks.Count; index++)
            {
                OpenCifsSharedByteRangeLock existing = locks[index];

                if (existing.Offset == 0 && existing.Length == 0)
                {
                    continue;
                }

                ulong existingLastByte = unchecked(existing.Offset + existing.Length - 1);

                if (offset > existingLastByte || lastByte < existing.Offset)
                {
                    continue;
                }

                bool sameOwner = string.Equals(existing.OwnerOpenId, openId, StringComparison.Ordinal);

                if (existing.IsExclusive)
                {
                    if (!sameOwner)
                    {
                        return true;
                    }

                    if (isExclusive && lockIntent)
                    {
                        return true;
                    }
                }
                else if (isExclusive)
                {
                    return true;
                }
            }

            return false;
        }
    }
}
