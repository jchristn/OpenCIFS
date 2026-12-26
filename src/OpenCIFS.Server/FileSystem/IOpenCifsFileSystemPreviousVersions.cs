namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Optional interface for an <see cref="IOpenCifsFileSystem" /> that keeps read-only snapshots of its share, which
    /// clients see as previous versions (shadow copies). The server uses it only when the file system also sets
    /// <see cref="OpenCifsFileSystemCapabilities.SupportsPreviousVersions" />.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A client names a snapshot by its time. The time reaches the file system as
    /// <see cref="OpenCifsFileSystemCreateRequest.SnapshotTimestampUtc" /> in
    /// <see cref="IOpenCifsFileSystem.CreateAsync" />, and as a parameter of <see cref="LookupPreviousVersionAsync" />
    /// for every lookup the server makes for that CREATE and for the open it returns. Clients take the time from a
    /// <c>@GMT-</c> token, which holds whole seconds, so a file system should match a snapshot by the second.
    /// </para>
    /// <para>
    /// A version is an open like any other: the server reads, lists, queries and closes its handle through
    /// <see cref="IOpenCifsFileSystem" />. The server treats the snapshot as a read-only volume ([MS-FSA] 2.1.1.1
    /// Volume.IsReadOnly), so it never asks the file system to write to, change, rename or delete a version. It keeps
    /// share modes, byte-range locks, oplocks and leases of a version apart from those of the live file and of other
    /// versions, even when they report the same <see cref="OpenCifsFileInformation.FileId" />.
    /// </para>
    /// <para>
    /// Thread safety: the same rules as <see cref="IOpenCifsFileSystem" />.
    /// </para>
    /// </remarks>
    public interface IOpenCifsFileSystemPreviousVersions
    {
        /// <summary>
        /// Look up a path in a snapshot without opening it.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="path">Share-relative path as it was in the snapshot; empty for the share root.</param>
        /// <param name="snapshotTimestampUtc">Time of the snapshot, in UTC, as the client sent it.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Metadata of the version, or <c>null</c> when nothing existed at the path or there is no snapshot of
        /// that time. The share root must be found for every snapshot that exists: that is how the server tells a
        /// missing snapshot from a missing name.</returns>
        Task<OpenCifsFileInformation?> LookupPreviousVersionAsync(OpenCifsServerCallerContext context, string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken);

        /// <summary>
        /// List the times of the snapshots a client may open for an open file or directory
        /// (FSCTL_SRV_ENUMERATE_SNAPSHOTS, [MS-SMB2] 3.3.5.15.1). The server encodes the answer: it writes each time as a
        /// <c>@GMT-</c> token, newest first, leaves out times that fall in the same second, and answers a client whose
        /// buffer is too small with the size it needs.
        /// </summary>
        /// <param name="context">Caller context.</param>
        /// <param name="handle">Handle of the open the client asked on: a file or directory, live or a version.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Snapshot times, in any order. Never null; empty when there are none. A
        /// <see cref="DateTimeKind.Local" /> value is converted to UTC; any other kind is taken as UTC.</returns>
        Task<IReadOnlyList<DateTime>> EnumerateSnapshotsAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);
    }
}
