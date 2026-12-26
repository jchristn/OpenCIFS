# Server storage seam

`OpenCIFS.Server` keeps every piece of SMB protocol state itself and asks a share's file system only for the
namespace and the bytes. The file system is an `IOpenCifsFileSystem`. Two implementations ship:

| Type | Content kept in | Notes |
| --- | --- | --- |
| `OpenCifsServerLocalFileSystem(rootPath, createRootIfMissing = true, isCaseSensitive = null)` | A directory on the local disk | `null` probes the root once for case sensitivity. |
| `OpenCifsServerInMemoryFileSystem(isCaseSensitive = false, capacityBytes = 1 GiB)` | Process memory | Starts empty; content is lost when the process ends. Growing a file past the maximum length fails with `STATUS_DISK_FULL`. |

Register shares with the builders:

```csharp
OpenCifsServerBuilder builder = new OpenCifsServerBuilder(options);
builder.AddFileSystemShare("data", "/srv/data");                 // local disk
builder.AddInMemoryShare("scratch");                             // memory
builder.AddShare("custom", new MyDatabaseFileSystem(connection)); // your own
```

`OpenCifsServerHostBuilder` has the same methods plus `AddShare(OpenCifsServerShare)`. `OpenCifsServerShareBuilder`
has `UseLocalFileSystem`, `UseInMemoryFileSystem` and `UseFileSystem`. `OpenCifsServer` creates each share's file
system once and gives the same instance to every listener, so all connections see one namespace.

The sample server picks the storage with `--share-storage local-disk|in-memory` (configuration key `ShareStorage`,
default `LocalDisk`).

## What the server does and what the file system does

The server, not the file system:

- validates every CREATE, READ, WRITE, FLUSH, CLOSE, QUERY_INFO, SET_INFO and QUERY_DIRECTORY field and answers with
  the status [MS-SMB2] 3.3.5.9 to 3.3.5.21 specify (the client-side request validators in `OpenCIFS.Protocol` are no
  longer used on inbound requests, because they rejected some well-formed requests by dropping the connection);
- answers the CREATE contexts `AlSi` (sets the allocation of a new or overwritten file), `MxAc` (maximal access),
  `QFid` (the stable file ID as DiskFileId, the volume serial number as VolumeId) and `TWrp`
  (passed to a file system with previous versions, otherwise `STATUS_OBJECT_NAME_NOT_FOUND`: no snapshots);
- applies the [MS-FSA] 2.1.5.1 create checks: desired-access validity, `FILE_DIRECTORY_FILE` /
  `FILE_NON_DIRECTORY_FILE` rules, the read-only and HIDDEN/SYSTEM overwrite rules, delete-on-close checks;
- applies share access ([MS-FSA] 2.1.5.1.2.2; only FILE_READ_DATA, FILE_EXECUTE, FILE_WRITE_DATA, FILE_APPEND_DATA
  and DELETE take part), oplocks, leases, byte-range locks and durable handles;
- keeps the per-open FilePositionInformation and FileModeInformation values ([MS-FSA] 2.1.5.15.9, 2.1.5.15.10);
- keeps delete-pending state and deletes on the last close ([MS-FSA] 2.1.5.4);
- evaluates directory search patterns ([MS-FSA] 2.1.4.4) and pages QUERY_DIRECTORY results;
- applies the FILE_BASIC_INFORMATION timestamp special values ([MS-FSCC] 2.4.7);
- reports AllocationSize as `BlockAlign(max(AllocationSize, EndOfFile), ClusterSize)` wherever it appears (the
  CREATE response, QUERY_INFO, QUERY_DIRECTORY, FileStreamInformation and the CLOSE post-query; [MS-FSA] 2.1.5.4,
  2.1.5.15.1), so a file system can report the bytes it actually holds. The cluster size is
  `OpenCifsFileSystemCapabilities.ClusterSize` (default 4096); a file system whose `GetVolumeInformationAsync`
  reports another `BytesPerSector` times `SectorsPerAllocationUnit` should set it to that value;
- publishes change notifications.

The file system resolves names, applies the create disposition, stores data and metadata, renames, deletes and
enumerates. It reports namespace outcomes from `CreateAsync` and `LookupAsync` through their results and every other
failure by throwing `OpenCifsFileSystemException(NtStatus, message)`; the server returns that status unchanged.

## Contract

- **Paths** are share-relative, use `\`, have no leading separator; the empty string is the share root. The server
  has already rejected empty, `.` and `..` components and characters [MS-FSCC] 2.1.5.2 forbids.
- **File IDs.** `OpenCifsFileInformation.FileId` is a stable 64-bit identifier that survives renames. It is what
  FileInternalInformation reports, and the server uses it to decide whether two opens refer to the same file. Two
  files never share an identifier while either exists. Identifiers of the two shipped implementations are not kept
  across a restart of the process.
- **Caller.** Every call takes an `OpenCifsServerCallerContext` and a `CancellationToken`. The context carries the
  session, tree and share, the client end point and dialect, and from the session's `OpenCifsServerSessionIdentity`
  (see `docs/smb311-and-authentication.md`) the user, domain, guest and anonymous state, `AuthenticationMechanism`
  and the identity itself (workstation, resolver principal). `IsSigned` and `IsEncrypted` describe the request being
  served: whether it carried a verified signature ([MS-SMB2] 3.3.5.2.4) or arrived in a TRANSFORM_HEADER
  ([MS-SMB2] 3.3.5.2.1.1). An encrypted request is not signed.
- **Capabilities** (`OpenCifsFileSystemCapabilities`) are read on every request and must not change while the file
  system is registered: `IsCaseSensitive`, `PreservesCase`, `SupportsUnicodeNames`, `SupportsNamedStreams`,
  `SupportsOpenByFileId`, `SupportsLocking`, `SupportsNotifications`, `SupportsPreviousVersions`. They drive FileFsAttributeInformation and the
  server's name comparison. FILE_PERSISTENT_ACLS is not a capability: the server sets it if and only if the file
  system implements `IOpenCifsFileSystemSecurity` and its `EnforcesAccessControlLists` is `true` ([MS-FSCC] 2.5.1),
  so it cannot claim ACLs it does not keep or does not enforce.
- **Security descriptors (optional).** A file system that implements `IOpenCifsFileSystemSecurity` has an object
  store that "implements security" ([MS-FSA] 2.1.5.14, 2.1.5.17). It stores one self-relative SECURITY_DESCRIPTOR
  ([MS-DTYP] 2.4.6) per file and returns it whole:

  ```csharp
  Task<byte[]?> GetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);
  Task SetSecurityDescriptorAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, byte[] securityDescriptor, CancellationToken cancellationToken);
  ```

  The server does the protocol work: it validates descriptors from clients (`SelfRelativeSecurityDescriptor.Parse`,
  `STATUS_INVALID_SECURITY_DESCR` for a malformed one), checks READ_CONTROL, WRITE_DAC, WRITE_OWNER and
  ACCESS_SYSTEM_SECURITY against Open.GrantedAccess, selects the owner, group, DACL, SACL and label parts a query
  names ([MS-FSA] 2.1.5.14), merges the parts a set names into the stored descriptor and sets FILE_ATTRIBUTE_ARCHIVE
  and the change time ([MS-FSA] 2.1.5.17), breaks handle caching of other opens, and reports a descriptor that does
  not fit as `STATUS_BUFFER_TOO_SMALL` with the required size ([MS-SMB2] 3.3.5.20.3). A `null` descriptor is
  returned as the empty descriptor (Revision 1, SE_SELF_RELATIVE). The SMB2_CREATE_SD_BUFFER descriptor of a CREATE
  that makes a new file reaches `CreateAsync` as `OpenCifsFileSystemCreateRequest.SecurityDescriptor`, validated; it
  is ignored for a file that exists ([MS-SMB2] 3.3.5.9.2).

  The server does not evaluate DACLs. [MS-FSCC] 2.5.1 defines FILE_PERSISTENT_ACLS as "The file system preserves and
  enforces access control lists", and storing descriptors is only preserving them. The interface therefore has a
  read-only `bool EnforcesAccessControlLists`: `true` only when the file system itself evaluates the stored DACLs
  against the caller and the desired access ([MS-DTYP] 2.5.3.2), for example in `CreateAsync`, which has both. The
  server sets FILE_PERSISTENT_ACLS if and only if the interface is implemented and the property is `true`. A file
  system that only preserves descriptors returns `false`: its shares are protected by share-level authorization
  alone, the flag is clear, and security queries and sets still work. `OpenCifsServerInMemoryFileSystem` is such a
  store and always returns `false`.
  ATTRIBUTE_SECURITY_INFORMATION and SCOPE_SECURITY_INFORMATION are accepted and not stored.

  Without the interface the store has no security: QUERY_INFO and SET_INFO with SMB2_0_INFO_SECURITY are
  `STATUS_INVALID_DEVICE_REQUEST` ([MS-FSA] 2.1.5.14, 2.1.5.17; a SET_INFO after the access checks of [MS-SMB2]
  3.3.5.21.3), and SMB2_CREATE_SD_BUFFER is ignored ([MS-SMB2] 3.3.5.9.2 allows it, and Windows ignores it, note
  329).
- **Server-side copy (optional).** The server implements FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE for every
  file system ([MS-SMB2] 3.3.5.15.6). It reads each chunk whole with `ReadAsync` and writes it with `WriteAsync`. A
  file system that can copy without the data passing through the server implements
  `IOpenCifsFileSystemServerSideCopy`:

  ```csharp
  Task CopyRangeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle source, long sourceOffset, IOpenCifsFileHandle destination, long destinationOffset, int length, OpenCifsFileTimestampUpdates sourceTimestampUpdates, OpenCifsFileTimestampUpdates destinationTimestampUpdates, CancellationToken cancellationToken);
  ```

  The server calls it once per chunk when both opens are on that file system, after every protocol check (resume
  key, limits, access, session, byte-range locks, and that the source range ends within the file). The ranges may be
  in one file and may overlap; the result must be as if the range were read before it is written.
- **Previous versions (optional).** A file system that keeps snapshots of its share sets
  `OpenCifsFileSystemCapabilities.SupportsPreviousVersions` (default `false`) and implements
  `IOpenCifsFileSystemPreviousVersions`; see [Previous versions](#previous-versions).
- **Timestamps.** Read, write and set-end-of-file take an `OpenCifsFileTimestampUpdates` value saying which times the
  operation updates; the server clears the ones a client froze with -1 and restores them with -2.
- **Directory enumeration** is paged: `EnumerateDirectoryAsync` returns at most
  `OpenCifsDirectoryEnumerationRequest.MaximumEntries` entries and an opaque resume token, or `null` when the
  directory is exhausted. The server never asks for a whole directory. `OpenCifsServerOptions.DirectoryEnumerationPageSize`
  (default 256, 1 to 65536) sets the page size.
- **Thread safety.** One instance serves every connection, and the server processes requests of different
  connections, sessions, and opens concurrently, so implementations must be safe for concurrent calls on different
  handles and for concurrent namespace calls. The server never makes two concurrent calls on the same handle: requests
  on one open run one at a time. Several server instances (in one process or several) may serve the same storage; see
  [clustering.md](clustering.md) for the shared-state store that keeps their share modes, locks, oplocks, and leases
  consistent, and for `IOpenCifsSharedStateVolume`, which names the volume the same way on every instance.

## Previous versions

Windows Explorer's Previous Versions tab, `smbclient` (`allinfo` and `@GMT-` paths) and Linux `mount.cifs -o snapshot=`
open files as they were in a snapshot (shadow copy). They name the snapshot by its time, in the
SMB2_CREATE_TIMEWARP_TOKEN create context (`TWrp`, [MS-SMB2] 2.2.13.2.7), and learn the times from
FSCTL_SRV_ENUMERATE_SNAPSHOTS. A file system offers them in three parts:

```csharp
public sealed class MyFileSystem : IOpenCifsFileSystem, IOpenCifsFileSystemPreviousVersions
{
    // Capabilities.SupportsPreviousVersions = true

    // CreateAsync: request.SnapshotTimestampUtc is null for the live file, or the time of the snapshot to open from.

    public Task<OpenCifsFileInformation?> LookupPreviousVersionAsync(OpenCifsServerCallerContext context, string path, DateTime snapshotTimestampUtc, CancellationToken cancellationToken);
    public Task<IReadOnlyList<DateTime>> EnumerateSnapshotsAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken);
}
```

- Match a snapshot by the second: clients take the time from a `@GMT-YYYY.MM.DD-HH.MM.SS` token, which holds no
  fraction.
- `LookupPreviousVersionAsync` must find the share root (the empty path) in every snapshot that exists. That is how the
  server tells a missing snapshot from a missing name.
- A version is an open like any other: the server reads, lists, queries and closes the handle `CreateAsync` returned.
- `EnumerateSnapshotsAsync` returns times in any order. The server writes the tokens, newest first and one for each
  second, and answers a buffer that is too small with the count and the size it needs ([MS-SMB2] 2.2.32.2,
  3.3.5.15.1). A client can ask for at most 64 KiB, so only the newest 1310 are listed. An `IoctlCallback` that
  answers FSCTL_SRV_ENUMERATE_SNAPSHOTS still wins.

The server does the rest:

| Request | Answer | Specification |
| --- | --- | --- |
| `TWrp` without the capability, or for a snapshot that does not exist | `STATUS_OBJECT_NAME_NOT_FOUND` | [MS-SMB2] 3.3.5.9.4 |
| `TWrp` data that is not 8 bytes | `STATUS_INVALID_PARAMETER` | [MS-SMB2] 3.3.5.9, 2.2.13.2.7 |
| A name the snapshot lacks, or a missing parent in it | `STATUS_OBJECT_NAME_NOT_FOUND`, `STATUS_OBJECT_PATH_NOT_FOUND` | [MS-FSA] 2.1.5.1 |
| FILE_CREATE, FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF, or a FILE_OPEN_IF that would create | `STATUS_MEDIA_WRITE_PROTECTED` | [MS-FSA] 2.1.5.1 |
| FILE_DELETE_ON_CLOSE | `STATUS_CANNOT_DELETE` | [MS-FSA] 2.1.5.1.2.1 |
| An open with write access | succeeds; MAXIMUM_ALLOWED and `MxAc` leave out FILE_WRITE_DATA, FILE_APPEND_DATA and FILE_DELETE_CHILD | [MS-FSA] 2.1.5.1.2.1 |
| WRITE, FLUSH, SET_INFO, or a server-side copy onto a version | `STATUS_MEDIA_WRITE_PROTECTED`, after the access checks | [MS-FSA] 2.1.5.4, 2.1.5.7, 2.1.5.15 |

A snapshot is a volume with `Volume.IsReadOnly` ([MS-FSA] 2.1.1.1), so the file system is never asked to change a
version. A version may be the source of a server-side copy, which is how a client restores it.

A version and the live file are different files to the server, even when they report the same `FileId`: share modes,
byte-range locks, oplocks, leases, delete-pending state and change notifications of one never affect the other, or
another version, on this instance or on another one (see [clustering.md](clustering.md#keys)). Opens of a version can
hold oplocks, leases and durable handles. The version is part of the open's name, so a lease key used on both a version
and the live file is `STATUS_INVALID_PARAMETER` ([MS-SMB2] 3.3.5.9.8, 3.3.5.9.11), and the reconnect of a leased
durable open must carry the same `TWrp` ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12).

`src/Test.Shared/Server/PreviousVersions/SnapshotInMemoryFileSystem.cs` is a small complete example with two snapshots.

## Interpretations

Where the specifications leave room, the server does the following.

- **"." and ".."** ([MS-FSA] 2.1.5.6.3) lead a fresh scan of a subdirectory and are then filtered by the pattern
  like any other entry. They are left out for the share root and for the pattern `.`. The text also leaves them out
  for "a wildcard pattern that `.` matches", which would drop them for `*`; Windows and Samba return them for `*`,
  and smbtorture (`smb2.dir.find`) and clients expect them, so the server applies that exception to wildcard
  patterns that `.` does not match. `OpenCifsClient` listings skip both entries.
- **Empty results.** The first query of a scan, and the first query after `SMB2_RESTART_SCANS` or `SMB2_REOPEN`, that
  matches nothing is `STATUS_NO_SUCH_FILE`; a later query of an exhausted scan is `STATUS_NO_MORE_FILES`.
- **`SMB2_INDEX_SPECIFIED`** continues the scan; the file index is not used (as on Windows).
- **Buffers.** QUERY_DIRECTORY and QUERY_INFO buffers smaller than the fixed part of one entry or class are
  `STATUS_INFO_LENGTH_MISMATCH`. A first directory entry whose name does not fit, and a variable-length information
  class that does not fit, are returned truncated with `STATUS_BUFFER_OVERFLOW`.
- **Classes.** A QUERY_DIRECTORY class listed in [MS-SMB2] 2.2.33 that the server does not encode, and a settable
  [MS-FSCC] 2.4 class the server does not apply (for example FileLinkInformation, FileDispositionInformationEx), are
  `STATUS_NOT_SUPPORTED`; any other class is `STATUS_INVALID_INFO_CLASS`. A QUERY_INFO class [MS-FSCC] 2.4 documents
  for query that [MS-SMB2] 2.2.37 does not list (the directory classes, FileQuotaInformation) is
  `STATUS_NOT_SUPPORTED` ([MS-SMB2] 3.3.5.20.1, SHOULD); a set-only, LOCAL or undocumented class is
  `STATUS_INVALID_INFO_CLASS`. FileIdInformation is the volume serial number and the 64-bit FileId zero-extended to
  128 bits on SMB 3.x, and `STATUS_NOT_SUPPORTED` below 3.0 ([MS-SMB2] 3.3.5.20.1). Quota information is
  `STATUS_NOT_SUPPORTED` ([MS-SMB2] 3.3.5.20.4, 3.3.5.21.4).
- **FSCTLs.** A file system FSCTL ([MS-FSCC] 2.3, device type 0x0009) is passed to the object store, which implements
  none, so it is `STATUS_INVALID_DEVICE_REQUEST` ([MS-SMB2] 3.3.5.15, [MS-FSA] 2.1.5.10), after the server's own
  checks for FSCTL_FILE_LEVEL_TRIM, FSCTL_DUPLICATE_EXTENTS_TO_FILE(_EX) and FSCTL_MARK_HANDLE ([MS-SMB2] 3.3.5.15.14,
  3.3.5.15.17 to 3.3.5.15.19). Server, network, pipe and undefined FSCTLs the server does not support, and IOCTL
  (Flags 0) requests, are `STATUS_NOT_SUPPORTED` ([MS-SMB2] 3.3.5.15, 3.3.5.15.8).
- **Rename** ([MS-SMB2] 3.3.5.21.1): `RootDirectory` must be zero (otherwise `STATUS_INVALID_PARAMETER`) and
  `FileName` is a full share-relative path. The destination directory is checked for sharing as if opened for
  FILE_ADD_FILE (FILE_ADD_SUBDIRECTORY for a directory) sharing read and write, as Windows does ([MS-FSA] 2.1.5.15.12
  and its note <185>), so an open of it holding DELETE is `STATUS_SHARING_VIOLATION`. A stream rename (`:name`) on a file system without named streams is
  `STATUS_NOT_SUPPORTED`. Renaming a directory with open files beneath it is `STATUS_ACCESS_DENIED`.
- **FILE_DELETE_ON_CLOSE** is recorded on the open ([MS-FSA] 2.1.5.1 `Open.Mode`) and makes the file delete-pending
  when that open closes. Other opens succeed until then. The delete checks (read-only, non-empty directory, share root)
  are made at create time.
- **The share root** cannot be created, overwritten, superseded or deleted (`STATUS_ACCESS_DENIED`,
  `STATUS_CANNOT_DELETE`).
- **CREATE fields.** Reserved CreateOptions bits (0xFF000000), FILE_ATTRIBUTE_VOLUME, FILE_ATTRIBUTE_DEVICE and
  attribute bits from 0x8000 up, and a name with a leading separator are `STATUS_INVALID_PARAMETER`;
  FILE_RESERVE_OPFILTER, FILE_OPEN_BY_FILE_ID and FILE_CREATE_TREE_CONNECTION are `STATUS_NOT_SUPPORTED`. The
  desired-access check comes before the attribute check, as on Windows. Creating, overwriting or superseding needs no
  write access in the request: [MS-FSA] 2.1.5.1.1 and 2.1.5.1.2 check that against the file's security descriptor,
  which the seam does not have.
- **READ and WRITE.** A directory is `STATUS_INVALID_DEVICE_REQUEST` ([MS-FSA] 2.1.5.2, 2.1.5.3). FILE_EXECUTE allows
  reads. A read returning fewer bytes than `MinimumCount`, or no bytes when `Length` is non-zero, is
  `STATUS_END_OF_FILE`; a zero-length read succeeds. A non-zero `Channel` is `STATUS_INVALID_PARAMETER` (no RDMA).
  FilePositionInformation is not advanced by READ or WRITE, as on Windows.
- **Information classes without a backing feature.** FileAlternateNameInformation is `STATUS_NOT_SUPPORTED`:
  no store has short names, and "if the store does not support the data requested, the server MUST fail the request
  with STATUS_NOT_SUPPORTED" ([MS-SMB2] 3.3.5.20.1). `STATUS_OBJECT_NAME_NOT_FOUND` ([MS-FSA] 2.1.5.12.4) is for a
  file without a short name in a store that has them, and `smbclient allinfo` stops at it. FileStreamInformation lists `::$DATA` for a data file and nothing for a directory.
  FileCompressionInformation reports COMPRESSION_FORMAT_NONE. FileNormalizedNameInformation is `STATUS_NOT_SUPPORTED`
  on SMB 2.0.2, 2.1 and 3.0.2, the dialects [MS-SMB2] 3.3.5.20.1 names; on SMB 3.0 and 3.1.1 it is the share-relative path (empty for the share
  root), with each component in the case the file was opened with, because the seam reports no stored-case names. FileFsControlInformation and FileFsObjectIdInformation are
  `STATUS_INFO_LENGTH_MISMATCH` below their size and `STATUS_INVALID_PARAMETER` otherwise ([MS-FSA] 2.1.5.13.6,
  2.1.5.13.8). The QUERY_INFO minimum sizes of variable-length classes are the Windows structure sizes (for example
  24 for FileFsVolumeInformation, 104 for FileAllInformation).

## Local disk specifics

- **No security descriptors.** `OpenCifsServerLocalFileSystem` does not implement `IOpenCifsFileSystemSecurity`, so
  it reports no FILE_PERSISTENT_ACLS and security queries and sets are `STATUS_INVALID_DEVICE_REQUEST`. A descriptor
  synthesized from the POSIX owner, group and mode (Samba's `S-1-22-1-<uid>` and `S-1-22-2-<gid>`) was considered and
  rejected: a SET_INFO could not be stored as [MS-FSA] 2.1.5.17 requires without writing a second permission system
  next to the mode bits, the S-1-22 SIDs mean nothing to a Windows client, and FILE_PERSISTENT_ACLS would claim
  enforcement that the mode bits only approximate. Access on a local share is decided by share-level authorization
  and the process's own permissions.

- **DOS attributes on Linux and macOS** are kept in the `user.DOSATTRIB` extended attribute, in the format Samba
  writes (`0x<hex>` text), and Samba-written values are read. Where the file system does not support user extended
  attributes (`ENOTSUP`), the attributes are kept in memory for the life of the process instead. Read-only is also
  reflected in the file's write permission bits. The server enforces FILE_ATTRIBUTE_READONLY itself ([MS-FSA]
  2.1.5.1.2.1), so the result does not depend on the operating-system rights of the server process (root included).
- **Creation time on Linux** of a file the server created is kept in `user.opencifs.creationtime` (a little-endian
  FILETIME), because Linux file systems without a birth time derive the reported creation time from times later
  writes change.
- **Missing root.** With `createRootIfMissing: false` the constructor does not throw when the root is missing, so a
  share can be registered before its storage is mounted; operations fail as the missing directory dictates (for
  example `STATUS_OBJECT_PATH_NOT_FOUND`).
- **Free space.** FileFsFullSizeInformation reports the space this process can allocate as both caller and actual
  availability.

## Tests

- `Server-FileSystemSeam` (and every `Server-*` and `Interop-Loopback*` suite) runs against the local disk; the
  `-InMemory` copies run the same cases against the in-memory file system. Cases that inspect the share directory on
  disk are skipped there with the reason recorded in `ServerInMemoryBackendExclusions`.
- `Server-PreviousVersions` covers the shared-state keys of versions and the protocol helpers, the
  `PreviousVersions.*` cases of each compliance suite the wire behavior at every dialect, and
  `Server-PreviousVersions-Docker` real clients: `smbclient` at every dialect, `mount.cifs -o snapshot=` and `smbinfo
  list-snapshots`.
- `eng/run-linux-touchstone.ps1` runs the whole suite on Linux in Docker, as root and as an unprivileged user.
- `eng/run-smbtorture.ps1` runs Samba's smbtorture `smb2.create`, `smb2.read`, `smb2.rename`, `smb2.dir`,
  `smb2.getinfo`, `smb2.setinfo`, `smb2.delete-on-close-perms`, `smb2.lock`, `smb2.oplock` and `smb2.lease` against
  the sample server with an in-memory share, both in Linux containers. Every expected failure is listed with its
  reason in `eng/smbtorture/expected-failures.txt`; the script fails when
  the results differ from the list in either direction. `-Dialect` pins the run to one dialect with its own
  expected-failures file; see [conformance.md](conformance.md). The `Interop-Smbtorture` Touchstone suite runs it when
  `OPENCIFS_SMBTORTURE_DOCKER=1` (`OPENCIFS_SMBTORTURE_PREFIX` sets the Docker name prefix) and otherwise skips with
  that reason; it always checks that every expected-failures entry has a reason.
