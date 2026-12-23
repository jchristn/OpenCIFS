# Resource limits and hostile input

A server on a network has to survive clients that send malformed requests or try to use up its memory, threads or handles. This page lists every bound the server enforces and the setting that controls it. It says what a client sees when it reaches a bound and how the hardening suites test it.

## Settings

Every bound is a property of `OpenCifsServerOptions`. Each has a default and a range, and a value outside the range throws `ArgumentOutOfRangeException` when it is set.

| Setting | Default | Range | When exceeded |
|---|---|---|---|
| `MaximumConnections` | 1024 | 1 to 1,000,000 | The direct-TCP listener closes the new connection before reading from it (telemetry close reason `limit`). |
| `MaximumSessionsPerConnection` | 64 | 1 to 65,535 | A SESSION_SETUP that would create another session fails with `STATUS_INSUFFICIENT_RESOURCES` ([MS-SMB2] 3.3.5.5). Sessions still being set up count. Reauthentication does not. |
| `MaximumTreeConnectsPerSession` | 1024 | 1 to 65,535 | TREE_CONNECT fails with `STATUS_INSUFFICIENT_RESOURCES` ([MS-SMB2] 3.3.5.7). |
| `MaximumOpensPerSession` | 16384 | 1 to 1,000,000 | CREATE fails with `STATUS_INSUFFICIENT_RESOURCES` ([MS-SMB2] 3.3.5.9). |
| `MaximumOpensPerTreeConnect` | 16384 | 1 to 1,000,000 | CREATE on that tree connect fails with `STATUS_INSUFFICIENT_RESOURCES`. |
| `MaximumAsyncOperationsPerConnection` | 512 | 1 to 65,535 | Counts requests that were sent an interim `STATUS_PENDING` plus pending CHANGE_NOTIFY requests ([MS-SMB2] 3.3.4.2; Windows Server's blocking operation credit is also 512). Past it, CHANGE_NOTIFY and blocking LOCK fail with `STATUS_INSUFFICIENT_RESOURCES`. A wait for an oplock or lease break acknowledgment runs without an interim response, so it keeps holding the client's credits until it ends; `BreakAcknowledgmentTimeout` bounds that wait. |
| `MaximumLocksPerOpen` | 65536 | 1 to 1,000,000 | A LOCK that would take the open past it fails with `STATUS_INSUFFICIENT_RESOURCES` ([MS-SMB2] 3.3.5.14) and takes none of its locks. |
| `MaximumCompoundRequests` | 256 | 1 to 65,535 | A compounded message with more requests than this disconnects. No request in it is processed. |
| `ServerSideCopyMaximumChunkCount` | 256 | 1 to 65,535 | ServerSideCopyMaxNumberofChunks ([MS-SMB2] 3.3.1.5). A FSCTL_SRV_COPYCHUNK or FSCTL_SRV_COPYCHUNK_WRITE with more chunks fails with `STATUS_INVALID_PARAMETER` and the three limits in its SRV_COPYCHUNK_RESPONSE ([MS-SMB2] 3.3.5.15.6.2). The default is Windows' value (note 223). |
| `ServerSideCopyMaximumChunkSize` | 1 MiB | 1 byte to 16 MiB | ServerSideCopyMaxChunkSize. A chunk longer than this, or of length 0, fails the same way. The server reads a whole chunk into one pooled buffer before writing it, so this bounds the memory one copy holds. Windows: 1 MB (note 224). |
| `ServerSideCopyMaximumDataSize` | 16 MiB | 1 byte to 1 GiB | ServerSideCopyMaxDataSize. A copy whose chunks add up to more fails the same way. Windows: 16 MB (note 225). |
| `MaximumCredits` | 64 | 1 to 65,535 | The server never has more than this many credits outstanding, however many a client requests, and it always leaves the client at least one ([MS-SMB2] 3.3.1.2). |
| `FrameReceiveTimeout` | 60 s | 100 ms to 1 day, or infinite | Once the first byte of a frame arrives, the rest must arrive within this time or the connection closes (close reason `timeout`). This stops a slowloris client. Idle time between frames is not limited. |
| `UnauthenticatedConnectionTimeout` | 2 min | 100 ms to 1 day, or infinite | A connection with no completed SESSION_SETUP this long after it was accepted is closed (close reason `timeout`). Once a session has been established, the connection is not timed again. |
| `BreakAcknowledgmentTimeout` | 35 s | 10 ms to 10 min | How long the server waits for an oplock or lease break acknowledgment. |

Limits are checked when a request arrives. A connection can have several requests in flight at once, up to its credit window, so concurrent CREATEs can pass an open limit by at most that many.

## Fixed bounds

These bounds come from the protocol or from what the server implements. They are not settings.

- **Frame size.** Until a session has been established, a direct-TCP frame longer than 70 KiB disconnects as soon as its length field is read, before its body is buffered. After that the limit is 1 MiB plus 64 KiB.
- **Request size** ([MS-SMB2] 3.3.5.2). When Connection.SupportsMultiCredit is FALSE (before NEGOTIATE, and on SMB 2.0.2), any request over 68 KiB disconnects. When it is TRUE, a request over 68 KiB disconnects unless it is a READ, WRITE, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO or SET_INFO, and one of those disconnects if it is larger than the largest negotiated size (MaxTransactSize, MaxReadSize or MaxWriteSize) plus 256 bytes. The spec states the last bound as "Connection.MaxTransactSize+256". The server measures it against the largest size any command may carry, so that a WRITE of MaxWriteSize works, and so that an IOCTL whose InputCount exceeds MaxTransactSize still reaches the [MS-SMB2] 3.3.5.15 check, which fails it with `STATUS_INVALID_PARAMETER`.
- **Negotiated sizes.** MaxTransactSize is 64 KiB. MaxReadSize and MaxWriteSize are 64 KiB on SMB 2.0.2 and 1 MiB from SMB 2.1. A READ, WRITE, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY or QUERY_INFO that asks for more fails with `STATUS_INVALID_PARAMETER`, as do requests whose CreditCharge is too small for their size ([MS-SMB2] 3.3.5.2.5).
- **Change notifications.** Each directory open that has had a CHANGE_NOTIFY buffers at most 64 KiB of changes while no CHANGE_NOTIFY is pending. Past that, the next CHANGE_NOTIFY completes with `STATUS_NOTIFY_ENUM_DIR`.
- **Sequence window** ([MS-SMB2] 3.3.5.2.3). A MessageId outside the granted window, or one already used, disconnects.

## Malformed input

[MS-SMB2] 3.3.5.2.6 says a request that does not match the structures of section 2 MUST fail with `STATUS_INVALID_PARAMETER`, and the server MAY disconnect. The server fails a malformed request body with `STATUS_INVALID_PARAMETER` and keeps the connection open. It disconnects when the header, compound chain, frame or transform header is malformed, and in every case where the spec says to disconnect. Every length and offset field is checked against the buffer it points into, using 64-bit arithmetic, before anything is allocated or sliced. After decryption, the server disconnects when the first request has `SMB2_FLAGS_RELATED_OPERATIONS` set, or when the first request or any later unrelated request names a session other than the TRANSFORM_HEADER's ([MS-SMB2] 3.3.5.2.1.1).

## Share access

Share-level authorization ([security.md](security.md#share-level-authorization)) has these limits:

- **One mask per tree connect.** The server does not evaluate security descriptors, so TreeConnect.MaximalAccess applies to every file and directory of the share, also on a file system that stores descriptors (`IOpenCifsFileSystemSecurity`). Per-file permissions belong to the `IOpenCifsFileSystem`, which sees the identity, `ShareMaximalAccess` and the open's `GrantedAccess`. Setting a descriptor needs WRITE_DAC or WRITE_OWNER in Open.GrantedAccess, which a read-only tree connect never grants.
- **No SIDs.** NTLM sessions carry a user name and domain, not a Windows token, so an authorizer decides from `OpenCifsServerSessionIdentity` (and the client end point, dialect, signing and encryption). Group membership is the host's business.
- **Decided at TREE_CONNECT.** A reauthentication, including one to a guest or anonymous identity, keeps the tree connects it had and their MaximalAccess. A host that revokes access must also disconnect the session.
- **IPC$ is not checked.** Named pipe endpoints (srvsvc, the sample echo pipe) see every session that can authenticate, anonymous ones included when `AllowAnonymous` is on.
- **LOCK has no access check.** Neither [MS-SMB2] 3.3.5.14 nor [MS-FSA] 2.1.5.8 checks the open's access, so any open on a read-only tree connect can take byte-range locks.
- **Server-side copy writes through the destination open.** FSCTL_SRV_COPYCHUNK and FSCTL_SRV_COPYCHUNK_WRITE need FILE_WRITE_DATA or FILE_APPEND_DATA in the destination's Open.GrantedAccess, which is within the tree connect's MaximalAccess, and FILE_READ_DATA in the source's ([MS-SMB2] 3.3.5.15.6). The source must be an open of the same session, found by a 24-byte random resume key, so a key cannot be guessed from FileIds.
- **Nothing else writes.** FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA, FSCTL_SET_REPARSE_POINT, FSCTL_DELETE_REPARSE_POINT, FSCTL_SET_OBJECT_ID and the other file system FSCTLs are `STATUS_INVALID_DEVICE_REQUEST`; hard links, extended attributes, short names and quotas are `STATUS_NOT_SUPPORTED`; security descriptors are stored only by a file system that implements `IOpenCifsFileSystemSecurity`, after the WRITE_DAC and WRITE_OWNER checks. None of them needs a share check of its own beyond the ones in security.md.
- **FILE_DELETE_ON_CLOSE.** A FILE_DELETE_ON_CLOSE open must include DELETE in DesiredAccess or it fails with `STATUS_INVALID_PARAMETER` before the share is checked, so on a share without DELETE the status is `STATUS_ACCESS_DENIED` from the DesiredAccess check, and the separate FILE_DELETE_ON_CLOSE check of [MS-SMB2] 3.3.5.9 (footnote 309) is a second line that no request reaches today.

## Tests

- `Hardening-CodecFuzz` mutates a valid seed for every request body and for SMB2 headers, compound chains, NTLM and SPNEGO tokens, SMB1 NEGOTIATE and the three transform ciphers, and feeds each mutated input to the parser. A parser may reject input only with `ProtocolEncodingException` or `ProtocolValidationException`. It must not take more than a second, or allocate more than 1 MiB plus 64 bytes for each input byte.
- `Hardening-WireFuzz` sends mutated NEGOTIATE requests, session setups, post-authentication commands at SMB 2.1 and 3.1.1, headers, compound chains, direct-TCP frames and transform frames to a running server. After each one it sends an ECHO probe, which must be answered, or the connection must close, within 10 seconds. The server must record no unexpected exception. When the run ends, every connection and every shared-state entry must have been released, and thread count and heap must be back near where they started.
- `Hardening-Limits` covers every row of the settings table and every fixed bound above.
- `Hardening-Regressions` has one deterministic case for each defect the fuzzers and the Linux stress run found.

The fuzz suites are deterministic. `OPENCIFS_FUZZ_ITERATIONS` sets the iterations for each target (the default is 2000 for codecs and 400 for the wire). `OPENCIFS_FUZZ_SEED` sets the base seed. `OPENCIFS_FUZZ_REPORT` names a file that receives one summary line per target. `OPENCIFS_FUZZ_ISOLATE=1` gives every mutated command its own connection, to find which input leaked state. A failure prints the target, the iteration and the input in hex, and rerunning with the same seed and iterations reproduces it.

```
OPENCIFS_FUZZ_ITERATIONS=200000 dotnet src/Test.Automated/bin/Release/net10.0/Test.Automated.dll --suite Hardening-CodecFuzz,Hardening-WireFuzz --case-timeout 7200
```
