# OpenCIFS documentation

The repository [README](../README.md) is the place to start: what OpenCIFS is, how to install it, and a first server and client. The pages here go deeper. Most readers want one of three things, and the list below is ordered that way: building a server on your own storage, understanding the security and protocol behavior, or checking how far the compliance claims go.

## Building on the server

- [storage-seam.md](storage-seam.md): the `IOpenCifsFileSystem` contract a share is served from, what the server does itself and what it leaves to the file system, the two shipped implementations (local disk and in memory), and the places where the specifications leave room and the server made a choice. Read it before you write a file system of your own.
- [clustering.md](clustering.md): how one server instance runs requests concurrently, how several instances share opens, locks, oplocks and leases through an `IOpenCifsSharedStateStore`, instance leases and fencing, directory leases, and how a host breaks client caching for changes made outside SMB. Read it if more than one process serves the same storage, or if your storage changes underneath SMB.
- [limits.md](limits.md): every resource limit (connections, sessions, tree connects, opens, asynchronous operations, locks, compound length, request sizes, partial-frame and unauthenticated timeouts), what a client sees past it, how malformed input is answered, and the fuzz and limit suites with their environment variables. Read it before you expose a server to untrusted clients.
- [security.md](security.md): path containment and handle isolation: how client names are normalized and which statuses malformed names get, the symbolic link policy of the local file system and its limits, how FileIds, TreeIds, SessionIds and durable handles are bound to where they were issued, and the access checks on write paths. Read it with limits.md before you expose a share.
- [smb311-and-authentication.md](smb311-and-authentication.md): SMB 3.1.1 negotiation, signing and encryption, NTLMv2 credentials and the credential resolver, Kerberos acceptors and client tickets, session identity, reauthentication, guest and anonymous policy, and the Windows client settings guest access needs.

## Compliance and conformance

- [compliance.md](compliance.md): the three layers of protocol checking (a catalog of spec requirements, one wire-level Touchstone suite per dialect, and Docker conformance runs), the interpretations the server tests, and the write-through behavior with the spec text behind it.
- [compliance-matrix.md](compliance-matrix.md): every catalog entry, its spec section, the dialects whose suite covers it, and whether it is implemented, declined or not implemented. The file is generated. Do not edit it by hand; the `Compliance-Inventory` suite rewrites it when run with `OPENCIFS_WRITE_COMPLIANCE_MATRIX=1` and fails when it is out of date.
- [conformance.md](conformance.md): smbtorture, smbclient and mount.cifs against the sample server in Docker, once per dialect, with the expected-failure categories, the latest results, and the server fixes those runs found. This is where the known limitations live.
- [coverage-matrix.md](coverage-matrix.md): the older per-dialect, per-area coverage table that the build validates (`OpenCIFS.Build validate-coverage`). It records implementation status, the suite that covers each area, and the last Samba and Windows verification dates.
- [interop-matrix.md](interop-matrix.md): the external interoperability lanes (Python `smbprotocol`, Samba, the Linux kernel client, the Windows client, DFS, two-process and cross-version runs) with their last verified date and evidence paths. The release gate checks it.

## Reference material

- [protocol-notes/](protocol-notes/README.md): implementation notes and golden vectors (`golden-vectors/security-vectors.json`) used by the tests. Notes here describe completed work and are not capability claims.
- [samples/](samples/): two copy-paste client programs, [OpenCifsClientHappyPath.cs](samples/OpenCifsClientHappyPath.cs) (the exception-based path) and [OpenCifsClientResultEnvelopeHappyPath.cs](samples/OpenCifsClientResultEnvelopeHappyPath.cs) (the `Try...Async` result-envelope path).
- [coding-standards.md](coding-standards.md): the C# conventions every source file follows.

Two related documents sit at the repository root: [TELEMETRY.md](../TELEMETRY.md), the metrics and spans catalog with alerts and a dashboard map, and [TESTING_GAPS.md](../TESTING_GAPS.md), the register of interoperability testing that is still missing.
