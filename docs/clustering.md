# Concurrency and clustering

This page is for host authors. It covers how `OpenCIFS.Server` runs requests concurrently, how several server
instances that serve the same storage keep their opens consistent through a shared-state store, how a host breaks
oplocks and leases for changes made outside SMB, and what happens when an instance fails.

## Concurrency inside one instance

`OpenCifsDirectTcpServer` serves each TCP connection with its own `OpenCifsServerHost`. Requests run concurrently;
the server keeps these orders:

| What | Order kept | Reference |
| --- | --- | --- |
| Packets of one connection | Decoded (decrypted, signature-checked, message ID and credits accepted) one at a time, in arrival order. Each packet then runs on the connection's receive loop until its first wait that does not complete at once (storage I/O, a lock, a break acknowledgment), and continues from there while the next packet is read. Breaks a request causes before it waits are therefore sent before the next packet of the connection is processed. | [MS-SMB2] 3.3.5.2, 3.3.5.2.3 |
| Commands of one compound chain | Run in order, related commands with the file ID of the previous one; the chain answers as one packet. | [MS-SMB2] 3.3.5.2.7 |
| Message IDs, sequence window, credits | Guarded per connection; responses may leave in any order. | [MS-SMB2] 3.3.1.1, 3.3.5.2.3 |
| NEGOTIATE and SESSION_SETUP | One at a time per connection (they change connection and session state). | [MS-SMB2] 3.3.5.4, 3.3.5.5 |
| Requests on one open | One at a time (the server never makes two calls on one file handle). | |
| Signing and encryption | Per session, applied as each response is encoded. | [MS-SMB2] 3.3.4.1.1, 3.3.4.1.4 |

A request that must wait, such as a CREATE waiting for a break acknowledgment or a LOCK without
`SMB2_LOCKFLAG_FAIL_IMMEDIATELY` waiting for a conflicting lock to go away, first answers with an interim
`STATUS_PENDING` response carrying an AsyncId ([MS-SMB2] 3.3.4.2). Interim responses are sent only for a request that
is alone in its packet. SMB2 CANCEL finds the request by AsyncId or by MessageId; a waiting LOCK then completes with
`STATUS_CANCELLED` ([MS-SMB2] 3.3.5.16, 3.3.5.14.2).

Storage calls of different opens, sessions, and connections run in parallel, so an `IOpenCifsFileSystem` must accept
concurrent calls on different handles (see [storage-seam.md](storage-seam.md)). A call that blocks its thread before
returning a task delays the next packets of the same connection until it returns, so slow storage work belongs behind
an awaited asynchronous operation. Host callbacks
(`IOpenCifsCredentialResolver` and the authorization hooks) may also run concurrently.

## The shared-state store

Share modes and delete-pending state ([MS-FSA] 2.1.5.1.2.2), byte-range locks ([MS-FSA] 2.1.5.8, 2.1.4.10), and
oplocks and leases ([MS-SMB2] 3.3.1.4, [MS-FSA] 2.1.4.12) are kept in an `IOpenCifsSharedStateStore`.
`OpenCifsServerOptions.SharedStateStore` selects it. When it is `null` (the default) every `OpenCifsDirectTcpServer`
gets a private `OpenCifsInMemorySharedStateStore`, and the server behaves as a single instance.

Instances that pass the same store conflict with each other exactly as opens of one instance do:

- an open whose access or sharing is incompatible with an open on another instance fails with
  `STATUS_SHARING_VIOLATION`;
- a lock that overlaps another instance's lock fails with `STATUS_LOCK_NOT_GRANTED` (or waits, without
  FAIL_IMMEDIATELY), and a read or write in a range another instance locked fails with `STATUS_FILE_LOCK_CONFLICT`;
- an open, write, lock, rename, or delete that conflicts with an oplock or lease held through another instance waits
  until that instance has sent the break notification and the client has acknowledged it, or until
  `BreakAcknowledgmentTimeout` passes ([MS-SMB2] 3.3.4.6, 3.3.4.7). Only then does the conflicting operation
  proceed.

### Keys

The store keys state by `OpenCifsSharedFileKey`: a volume identifier and the file's stable 64-bit file identifier from
the `IOpenCifsFileSystem`. Paths are never used, so a rename on one instance does not separate a file from its state.

- Implement `IOpenCifsSharedStateVolume` on the file system and return the same `SharedStateVolumeId` (1 to 256
  characters) on every instance that serves the volume. Without it, the volume identifier is unique to the
  file-system object, which is right only for instances in one process that use the same object.
- File identifiers must be the same on every instance for the same file, and must not be reused while state for the
  old file might still exist.

`OpenCifsServerSharedState.GetFileKey(fileSystem, fileId)` computes the key the server uses.

A file opened in a snapshot ([Previous versions](storage-seam.md#previous-versions)) has a key of its own: the volume
identifier followed by `@snapshot-` and the snapshot's time as a hexadecimal FILETIME. The state of a version never
meets that of the live file, whatever file identifier the file system reports for it, and is shared by the instances
like any other. A store needs no change: the volume identifier is an opaque string to it.
`GetFileKey(fileSystem, fileId, snapshotTimestampUtc)` computes that key.

### Implementing a store

`OpenCifsInMemorySharedStateStore` is the reference implementation and the right choice for several instances in one
process. Instances in several processes need a store over a database or coordination service. The contract:

- **One record per file.** `GetFileStateAsync` returns the file's `OpenCifsSharedFileState` (opens, locks,
  delete-pending, version), or `OpenCifsSharedFileState.CreateEmpty` when there is none. `TryReplaceFileStateAsync`
  is a compare-and-swap on `Version`: it writes the replacement only if the stored version still equals the expected
  one, assigns a greater version, and returns `false` otherwise. The server applies every [MS-FSA] rule itself and
  retries on `false`; the store does not interpret the state. A store may delete a record whose state is empty.
- **Change wake-ups.** `WaitForFileStateChangeAsync` returns when the file's version moves past the one given, or
  after `maximumWait`. Blocking locks use it. A store without change notification may just wait for `maximumWait`;
  the server re-reads and re-checks.
- **Instance table.** `RegisterInstanceAsync`, `RenewInstanceAsync`, `UnregisterInstanceAsync`, and
  `ExpireInstancesAsync` maintain the instance leases described below.
- **Break routing.** `SendBreakAsync` delivers an `OpenCifsSharedBreakRequest` to the
  `IOpenCifsSharedStateBreakHandler` the target instance registered, and returns its `OpenCifsSharedBreakResult`. In
  another process this is a call to that instance (for example an RPC endpoint that calls the handler there). The
  call lasts as long as the client takes to acknowledge, up to the target's `BreakAcknowledgmentTimeout`. When the
  target is not live the store returns `OpenCifsSharedBreakOutcome.InstanceUnavailable`, and the requester treats the
  holder's caching as gone.
- **Thread safety.** Every member may be called concurrently from every instance, and every method observes its
  `CancellationToken`.

## Instance leases and failure

Each instance registers under `OpenCifsServerOptions.InstanceId` (default `null`: a new random identifier per server
object; at most 128 characters, no colon, unique among the instances sharing the store) with a lease of `InstanceLeaseDuration` (default 30 seconds, 100 ms to
1 hour). `OpenCifsDirectTcpServer.RunAsync` runs `OpenCifsServerSharedState.RunInstanceLeaseAsync`, which:

1. renews the lease every third of `InstanceLeaseDuration`;
2. calls `ExpireInstancesAsync` on each round, so the store releases the state of instances that stopped renewing;
3. unregisters when the server stops, which releases every open and lock the instance still owned.

When an instance fails (process crash, network partition), its lease lapses after at most `InstanceLeaseDuration`.
From then on the store must stop returning its opens and locks, and break requests to it return
`InstanceUnavailable`, so other instances can open and lock the files. Until the lease lapses, the failed instance's
opens still conflict: choose the lease duration as the longest time a crashed node may keep files unavailable.

A renewal that comes after expiry returns `false`: the instance was fenced. It cancels
`OpenCifsServerSharedState.FencedToken`, which closes every connection of that instance, because the state those
connections relied on is gone. The `opencifs.server.instance.fenced` counter records it. Clients reconnect, to this
or another instance, and reopen their files. The instance registers again at once, and `FencedToken` then returns a new
token for the connections it accepts from there on. (Before 0.4.0 it closed those too, until the process restarted.)

Durable opens are kept by the instance that granted them; a detached durable open is still an open in the store and
still conflicts. Reconnecting a durable handle through a different instance is not supported, and a durable open
whose instance failed is released with the instance.

## Breaking caching from outside SMB

A host that changes files through another path (NFS, S3, a local process) must first break the SMB clients' caching
of the file, or those clients may keep serving stale data or write back old data:

```csharp
int broken = await directTcpServer.BreakFileCachingAsync(
    fileSystem, fileId, OpenCifsCachingBreakReason.Write, cancellationToken);
```

`OpenCifsServerSharedState.BreakFileCachingAsync(OpenCifsSharedFileKey, ...)` does the same given a key. The call
finds every open of the file, on any instance sharing the store, whose caching conflicts with the reason, sends the
oplock or lease break notifications, waits for each acknowledgment up to `BreakAcknowledgmentTimeout` (default
35 seconds, 10 ms to 10 minutes; [MS-SMB2] 3.3.2.1 and 3.3.2.5 name 35 seconds), and lowers the caching of opens whose
clients did not answer in time. When it returns, no open of the file holds caching that conflicts with the reason. It
returns the number of opens it broke.

| Reason | Caching broken ([MS-FSA] 2.1.4.12) |
| --- | --- |
| `Read` | Write caching (exclusive and batch oplocks become level II; leases lose W). |
| `Write` | Read and write caching (oplocks become none; leases lose R and W). |
| `NamespaceChange` (rename or delete of the file or a parent) | Handle caching (batch oplocks become none; leases lose H). |
| `All` | Everything. |

## Break notifications

Breaks are sent as [MS-SMB2] 3.3.4.6 and 3.3.4.7 specify:

- Oplock break notifications carry MessageId 0xFFFFFFFFFFFFFFFF, TreeId 0, the open's SessionId, and are not signed.
- Lease break notifications carry MessageId 0xFFFFFFFFFFFFFFFF, TreeId 0, SessionId 0 (the session's identifier only
  when the session encrypts, so the notification can be encrypted), and are not signed. A break from R alone to none
  needs no acknowledgment and has Flags 0.
- A level II oplock breaks to none, and a read-only lease to none, without an acknowledgment; the conflicting
  operation does not wait for them.
- When an acknowledgment does not arrive within `BreakAcknowledgmentTimeout`, the oplock or lease is lowered as if
  the client had acknowledged the lowest level: the oplock to none, the lease to none ([MS-SMB2] 3.3.6.4, 3.3.6.5).
- A durable open with no connection cannot receive a break: an oplock break closes it, and a lease break closes it
  unless the lease keeps handle caching.

Acknowledgments are checked as [MS-SMB2] 3.3.5.22 specifies: an oplock acknowledgment for an open that is not
breaking is `STATUS_INVALID_DEVICE_STATE`, one with an invalid level is `STATUS_INVALID_OPLOCK_PROTOCOL`, a lease
acknowledgment for an unknown lease key is `STATUS_OBJECT_NAME_NOT_FOUND`, one for a lease that is not breaking is
`STATUS_UNSUCCESSFUL`, and one that asks for more than the server offered is `STATUS_REQUEST_NOT_ACCEPTED`.

## Leases and lease epochs

Lease state lives in the instance that granted it, one record per ClientGuid and lease key ([MS-SMB2] 3.3.1.4), and
the store carries each open's lease key and caching state so other instances know what to break. The record is
removed with the lease's last open.

- **V1 and V2.** On SMB 2.1 only `SMB2_CREATE_REQUEST_LEASE` (32 bytes) is used; a 52-byte
  `SMB2_CREATE_REQUEST_LEASE_V2` is ignored. On SMB 3.0, 3.0.2 and 3.1.1 both are handled. The response has the
  request's version: V1 for a V1 request ([MS-SMB2] 3.3.5.9.8) and V2 for a V2 request ([MS-SMB2] 3.3.5.9.11). An
  "RqLs" context of any other size fails a lease request with `STATUS_INVALID_PARAMETER` ([MS-SMB2] 3.3.5.9).
- **Version, epoch and parent key.** A new lease takes Version 2, the request's Epoch, and the request's
  ParentLeaseKey (only when `SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET` is set) from a V2 request, and Version 1 from a V1
  request. Later requests for the same key do not change them.
- **Epoch increments.** Every change of a version 2 lease's state adds one to its epoch: the grant of the new lease,
  a promotion (by a V1 or V2 request), and each break ([MS-SMB2] 3.3.4.7). A request that leaves the state as it is
  (same state, or not a superset) does not. V2 responses carry the epoch after the request.
- **Breaks.** `NewEpoch` in a lease break notification is the lease's epoch plus one for a version 2 lease on SMB 3.x
  and zero otherwise ([MS-SMB2] 2.2.23.2). A break caused through another instance is routed through the store to the
  instance that holds the lease, which increments its own record's epoch and sends the notification. The notification
  goes out on the oldest connection of that instance with the lease's ClientGuid and an authenticated session.
- **Lease keys.** A lease key already used for another file fails the CREATE with `STATUS_INVALID_PARAMETER`, unless
  an open of the lease was created with `FILE_DELETE_ON_CLOSE` (`Lease.FileDeleteOnClose`).
- **Directories.** See [Directory leases](#directory-leases).
- **Limitation.** One client (ClientGuid) connected to two instances has two independent lease records for the
  same key, one on each instance, each with its own state and epoch.

## Directory leases

With `OpenCifsServerOptions.EnableDirectoryLeasing` (default `true`) the server advertises
`SMB2_GLOBAL_CAP_DIRECTORY_LEASING` on SMB 3.0, 3.0.2 and 3.1.1 to a client that sets it in its NEGOTIATE request
([MS-SMB2] 3.3.5.4), and grants leases on directory opens on such a connection.

- **Grants.** A directory lease is READ_CACHING or READ_CACHING|HANDLE_CACHING ([MS-FSA] 2.1.5.17): write caching is
  taken out of the request ([MS-SMB2] 3.3.5.9.11), so RWH and RH are granted RH and R is granted R. V1 and V2 lease
  contexts are both handled on 3.x; below 3.0, and on a connection without the capability, a lease request on a
  directory gets no lease and no oplock. An oplock request on a directory gets none. A durable handle request with a
  directory lease is ignored ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
- **Breaks.** Every change to a directory's entries breaks the directory's leases to none ([MS-FSA] 2.1.4.12 with
  PARENT_OBJECT, BreakCacheState READ_CACHING|WRITE_CACHING): a file or subdirectory created in it (2.1.5.1.1), an open
  that overwrites or supersedes one of its files, the close that deletes an entry (2.1.5.5 Phase 8), the close of an
  open that wrote data (the entry's size and times are updated then, 2.1.5.5 Phase 3), FileEndOfFileInformation and
  FileAllocationInformation (2.1.5.15.5, 2.1.5.15.1), FileBasicInformation that changes the attributes or sets a time
  to an explicit value (2.1.5.15.2), and a rename, which breaks the source directory first and then the destination
  directory when it differs (2.1.5.15.12). A read-handle lease breaks with `SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED`,
  a read lease without it ([MS-SMB2] 3.3.4.7). No operation waits for these breaks (no HANDLE_CACHING in the break
  mask), and within a request they are sent after the request's response.
- **Parent lease key.** A change made through an open whose V2 lease request set `SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET`
  does not break the directory lease with that key ([MS-FSA] 2.1.4.12.2; TargetOplockKey is the lease key and
  ParentOplockKey the request's ParentLeaseKey). Keys are compared by value, without the ClientGuid, so the exemption
  holds for opens made through any instance. An open without a parent key breaks every directory lease.
- **Across instances.** Directory leases are kept and broken like file leases: the store records each open of the
  directory with its lease key and caching state, and a change made through any instance breaks a lease granted by
  another one through the store. The directory is found by the parent's stable file ID, recorded on the open at
  CREATE, so it follows renames. Each change costs one store read of the parent's state (and a break request per
  lease); with no directory leases the read finds nothing to break. Every instance that shares a store must use the
  same `EnableDirectoryLeasing` value.
- **Changes made outside SMB.** A host that changes a directory's entries through another protocol calls
  `OpenCifsDirectTcpServer.BreakDirectoryCachingAsync(fileSystem, directoryFileId)` or
  `OpenCifsServerSharedState.BreakDirectoryCachingAsync(OpenCifsSharedFileKey)` (or `BreakFileCachingAsync` with
  `OpenCifsCachingBreakReason.DirectoryChange`), which breaks the directory's leases on every instance and returns the
  number of opens broken without waiting for acknowledgments.
- **Not covered.** The store has no hard links, so FileLinkInformation fails with `STATUS_NOT_SUPPORTED` and no
  directory lease is broken for it; short names are not implemented (2.1.5.15.14).

## Telemetry

- `opencifs.server.lock.waiting`: requests waiting for the request gate of their open.
- `opencifs.server.shared_state.breaks`: breaks sent through the store.
- `opencifs.server.instance.fenced`: lease expirations seen by a running instance.

See [TELEMETRY.md](../TELEMETRY.md).
