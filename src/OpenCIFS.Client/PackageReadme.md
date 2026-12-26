# OpenCIFS.Client

Pure .NET SMB2 and SMB3 client library for OpenCIFS: dialects SMB 2.0.2 through SMB 3.1.1, signing, encryption, leases, durable handles, and DFS referrals, with no native dependencies.

OpenCIFS 0.4.0 is alpha software: the public API can still change between 0.x releases.

## Scope

- Kerberos authentication with a service ticket the caller supplies (`OpenCifsClientCredential.KerberosCredential`, for example from an MIT credential cache), verifying the server's AP-REP
- NTLMv2 authentication over direct TCP, with session reauthentication (`ReauthenticateAsync`, and an automatic retry after `STATUS_NETWORK_SESSION_EXPIRED`)
- SMB 3.1.1 by default: SHA-512 preauthentication integrity, AES-128-GCM, AES-128-CCM, AES-256-GCM and AES-256-CCM encryption, AES-GMAC, AES-CMAC and HMAC-SHA256 signing; SMB 3.0 and 3.0.2 secure-negotiate validation
- tree connect, open, read, write, query, set, enumerate, rename, and delete through grouped path-first `Files`, `Directories`, `Metadata`, and `Locks` APIs
- ranged reads, lazy seekable read streams, streamed uploads from any readable stream, existence checks, recursive directory creation, and complete multi-page directory enumeration with per-entry timestamps
- oplocks, leases V1 and V2 with lease epochs, durable handles V1 and V2 with reconnect after transport loss, `CHANGE_NOTIFY`, and multi-credit large I/O
- DFS referral resolution with a referral cache, remote share browsing and share inspection over `IPC$` and `srvsvc`, and generic named-pipe transceive over `IPC$`
- safe concurrent use of one client and its share sessions, with requests serialized over the single SMB connection
- non-throwing `Try...Async` companions that return `OpenCifsClientResult` / `OpenCifsClientResult<T>`

## Install

```powershell
dotnet add package OpenCIFS.Client
```

This package depends on `OpenCIFS.Protocol`, `OpenCIFS.Security`, and `OpenCIFS.Transport`.

## Example

```csharp
using System.Text;
using OpenCIFS.Client;

OpenCifsClientCredential credential = new OpenCifsClientCredential
{
    UserName = "alice",
    UserDomain = "CONTOSO",
    Password = "Password123!",
};

await using OpenCifsClient client = new OpenCifsClientBuilder()
    .WithServer("fileserver.contoso.local", 445)
    .Build();
await client.ConnectAsync(credential);
await using OpenCifsShareSession share = await client.OpenShareAsync("share");
await share.Files.WriteAllBytesAsync("/docs/hello.txt", Encoding.UTF8.GetBytes("hello from OpenCIFS"));
byte[] fileBytes = await share.Files.ReadAllBytesAsync("/docs/hello.txt");
```

## Files, Streams, And Directories

The grouped share-session operations cover whole-file, ranged, and streamed access plus large directories. Every call has a `Try...Async` companion that returns `OpenCifsClientResult` / `OpenCifsClientResult<T>`.

```csharp
await share.Directories.CreateAsync("/blobs/2026/09", createParents: true);

await using (FileStream source = File.OpenRead("photo.jpg"))
{
    await share.Files.WriteAsync("/blobs/2026/09/photo.jpg", source);
}

bool exists = await share.Metadata.ExistsAsync("/blobs/2026/09/photo.jpg");
byte[] header = await share.Files.ReadAsync("/blobs/2026/09/photo.jpg", offset: 0, count: 64);

await using (Stream stream = await share.Files.OpenReadAsync("/blobs/2026/09/photo.jpg"))
{
    await stream.CopyToAsync(Console.OpenStandardOutput());
}

foreach (OpenCifsClientDirectoryEntry entry in await share.Directories.EnumerateAsync("/blobs/2026/09"))
{
    Console.WriteLine($"{entry.FileName} {entry.IsDirectory} {entry.EndOfFile} {entry.LastWriteTimeUtc:o}");
}
```

- `EnumerateAsync` pages through every `QUERY_DIRECTORY` response, excludes `.` and `..`, and reports `IsDirectory` plus UTC creation, access, write, and change times. Empty, `/`, and `\` paths address the share root.
- `ReadAsync` returns fewer bytes at end-of-file and an empty array at or beyond it. `OpenReadAsync` returns a read-only, seekable stream (share-read access) whose `Length` is the end-of-file at open time; dispose it to close the handle.
- `WriteAsync(path, stream, length)` creates or truncates the file and streams the source in negotiated-size chunks; it accepts non-seekable sources and throws `EndOfStreamException` when an explicit `length` is longer than the source.
- `PreviousVersions` reads the snapshots a server keeps: `ListAsync(path)` returns their times, and `ReadAllBytesAsync`, `OpenReadAsync` and `EnumerateDirectoryAsync` take one of them to read a file or folder as it was.
- `ExistsAsync` returns `false` for not-found statuses and propagates other failures.
- Connection failures (refused connect, connect timeout, server close or reset) raise `OpenCifsClientTransportException` (category `IoError`, `IsTimeout` for connect timeouts); `IsConnected` and `IsAuthenticated` turn `false` once the transport is gone. `OperationCanceledException` is reserved for your own cancellation token.
- One `OpenCifsClient` and its share sessions are safe to use from concurrent callers. Requests are serialized over the single SMB connection, so a long `WaitForChangeAsync` holds the connection until it completes; use a separate client for notification waits.

For normal integration work, stay on `OpenCifsClientBuilder` -> `OpenCifsClient` -> `OpenCifsShareSession` and its grouped `Files`, `Directories`, `Metadata`, `Locks`, and `PreviousVersions` members. Use `OpenCifsClientConnection`, `OpenCifsClientSession`, tracked tree and open handles, and `OpenCifsShareSession.AdvancedConnection` when you need protocol-exact SMB control: lease-backed and durable opens and their reconnect, oplock and lease break waits, compound helpers, and explicit large reads and writes.

Server-returned SMB failures raise `OpenCifsStatusException` with the SMB2 command, NTSTATUS, decoded error data, and normalized `OpenCifsErrorCategory`. RPC-service failures raise `OpenCifsClientRpcException`, lifecycle misuse raises `OpenCifsClientStateException`, and malformed server behavior raises `OpenCifsClientProtocolException`.

Multichannel, persistent handles, directory leases, and compression are not supported. The client is checked on the wire against the repository's per-dialect compliance suites, and end to end against Samba in Docker.

## Observability

The client emits metrics and traces through the BCL `Meter` and `ActivitySource` named `OpenCIFS.Client` (constants on `OpenCIFS.Protocol.OpenCifsTelemetryNames`), with no extra dependencies and near-zero cost until the host subscribes. It covers per-operation latency and outcome, per-request round trips by SMB2 command and NT status, connect latency and failures, connection-lock queueing, transport failures, and bytes, with `OpenCIFS <Operation>` spans wrapping `SMB2 <COMMAND>` client spans under the caller's current span. See `TELEMETRY.md` in the repository for the catalog and alerts.
