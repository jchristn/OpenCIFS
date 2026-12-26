# OpenCIFS

OpenCIFS is an SMB2 and SMB3 server and client written entirely in C#. It speaks every dialect from SMB 2.0.2 through SMB 3.1.1, signs and encrypts the way Windows does, and runs anywhere .NET runs, including as a native AOT binary. There is no Samba underneath, no P/Invoke into the operating system's SMB stack, and no kernel module. You reference a package, hand the server an object that knows where your files live, and the Windows SMB client, `mount.cifs` and `smbclient` can open a share backed by whatever that object talks to.

**Status:** alpha. The 0.x API can still change between releases; breaking changes are listed in [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.4.0

**Directory leases.** A Windows client browsing a share asks the server again and again whether a folder has changed. With 0.4.0 the server grants SMB 3 directory leases on 3.0, 3.0.2 and 3.1.1, so the client caches the listing and its handle and only goes back to the server when something in that folder really changed. Every change to a directory's entries breaks the lease: a create, a delete, a rename in or out, a write, a size, attribute or timestamp change. The break never makes the change wait. Leases are kept in the shared-state store, so a file created through one instance breaks a lease granted by another, and a host that changes storage outside SMB can break them with `BreakDirectoryCachingAsync`. smbtorture's `smb2.dirlease` suite from Samba 4.22 runs against it at every SMB 3 dialect.

**Kerberos for SMB, in managed code.** Server and client both speak Kerberos V5 now, with no native library and no new package dependency. On the server, plug in an `IOpenCifsKerberosAcceptor` (or the shipped `OpenCifsKerberosKeytabAcceptor`, which reads an MIT keytab) and SPNEGO offers Kerberos beside NTLMv2. The server checks the ticket, the authenticator, clock skew and replays itself, accepts the four AES encryption types (SHA-1 and SHA-2), answers mutual authentication with an AP-REP, and lets you map each client principal to a session identity. On the client, hand `OpenCifsClientCredential.KerberosCredential` a service ticket you already hold, for example one read from an MIT credential cache, and the client authenticates with it and verifies the server. Both sides are tested against an MIT KDC with `smbclient --use-kerberos=required` in Docker.

**Previous versions.** If your storage keeps snapshots, implement `IOpenCifsFileSystemPreviousVersions` and clients can list them, open files and folders as they were, and copy a version back. Versions are read-only, and the server refuses any change to them itself. It is tested with `smbclient` and Linux `mount.cifs -o snapshot=`; Windows clients have not been tested. See [docs/storage-seam.md](docs/storage-seam.md#previous-versions).

The checks behind these features found and fixed a few older bugs: a replacing rename onto a file with open handles now breaks those handles' caching instead of failing, NegTokenInit2 from Windows and Samba decodes, and SMB 2.x sessions with a key longer than 16 bytes sign the way Windows does. Directory leasing is on by default (`EnableDirectoryLeasing` turns it off) while Kerberos and previous versions are off until you configure them, so 0.3 code builds and runs unchanged. The [CHANGELOG](CHANGELOG.md) has the details.

## Who it is for

OpenCIFS is for .NET developers who need SMB as a feature of their own product rather than as a separate server to install and babysit. The typical case is a service that already owns its data (an object store, a database, a content repository, a backup catalog) and wants people to reach that data from a mapped drive. You write an `IOpenCifsFileSystem` that resolves names and moves bytes; the SMB protocol state, from share modes and byte-range locks to oplock breaks and durable reconnects, stays in the server.

The client is for the opposite job: talking to Windows file servers, Samba and NAS devices from .NET code on any platform, without shelling out to `smbclient` or depending on the host having a working SMB redirector.

It is also a good fit for tests. An in-memory share in an in-process server gives integration tests a real SMB endpoint that starts in milliseconds and leaves nothing behind.

## Why you can trust it

File-sharing protocols punish guesswork. A server that answers a malformed CREATE by dropping the connection works until the first client that sends one, and then a mapped drive hangs. So OpenCIFS is tested against the text of the Microsoft open specifications, and the code cites the section it implements ([MS-SMB2] 3.3.5.9, [MS-FSA] 2.1.5.1 and so on) so a reviewer can check the reading.

- A machine-readable catalog lists every SMB2 command, FSCTL, information class, negotiate context, status code and client rule per dialect, and marks each one implemented, declined (refused with the exact status the spec gives a server without it) or not implemented. The [compliance matrix](docs/compliance-matrix.md) is generated from it.
- One Touchstone suite per dialect drives the server with a raw wire client that builds every request from the spec layouts, so it can send exactly the out-of-dialect or malformed request a section describes and check the precise response. A guard suite fails the build if a catalog entry has no test.
- smbtorture, smbclient and `mount.cifs` run against the sample server in Docker for each of the five dialects, with signing and encryption variants. Every expected smbtorture failure is listed with a category and a reason, and a failure that turns out to be a spec violation in the server gets fixed rather than listed.

Where the specification leaves the server a choice, the choice is written down and tested. Read [Limitations and conformance](docs/conformance.md) for the latest per-dialect results and for what is deliberately not supported.

## Install

```powershell
dotnet add package OpenCIFS.Server
dotnet add package OpenCIFS.Client
```

Both target .NET 8 and .NET 10. `OpenCIFS.Protocol`, `OpenCIFS.Security` and `OpenCIFS.Transport` come along as dependencies; the libraries take no dependencies outside the base class library and `System.IO.Pipelines`.

## Quick start

### A server on your own storage

The server keeps all SMB state itself and asks the file system only for names and bytes. To show the shape of the seam, this file system wraps the shipped local-disk implementation and records who writes what; a real one would call your database or object store in the same places.

```csharp
using System;
using System.Threading;
using System.Threading.Tasks;
using OpenCIFS.Server;

OpenCifsServer definition = new OpenCifsServerBuilder()
    .WithServerName("demo-server")
    .WithBindAddress("0.0.0.0")
    .WithBindPort(4450)
    .AddUser("alice", "Password123!", "WORKGROUP")
    .AddShare("docs", new AuditingFileSystem(new OpenCifsServerLocalFileSystem("./DemoShare")))
    .AddInMemoryShare("scratch")
    .Build();

await using OpenCifsServerApplication server = definition.BuildApplication(
    exception => Console.Error.WriteLine(exception.Message));

using CancellationTokenSource stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; stop.Cancel(); };

Console.WriteLine(@"Serving \\127.0.0.1\docs on port 4450. Ctrl+C stops.");
await server.RunAsync(stop.Token);

sealed class AuditingFileSystem : IOpenCifsFileSystem
{
    private readonly IOpenCifsFileSystem _Inner;

    public AuditingFileSystem(IOpenCifsFileSystem inner) => _Inner = inner;

    public OpenCifsFileSystemCapabilities Capabilities => _Inner.Capabilities;

    public async Task WriteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, ReadOnlyMemory<byte> data, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken)
    {
        await _Inner.WriteAsync(context, handle, offset, data, timestampUpdates, cancellationToken);
        Console.WriteLine($"{context.UserDomain}\\{context.UserName} wrote {data.Length} bytes on {context.ShareName} over {context.Dialect}");
    }

    public Task<OpenCifsFileSystemVolumeInformation> GetVolumeInformationAsync(OpenCifsServerCallerContext context, CancellationToken cancellationToken) => _Inner.GetVolumeInformationAsync(context, cancellationToken);
    public Task<OpenCifsFileInformation?> LookupAsync(OpenCifsServerCallerContext context, string path, CancellationToken cancellationToken) => _Inner.LookupAsync(context, path, cancellationToken);
    public Task<OpenCifsFileSystemCreateResult> CreateAsync(OpenCifsServerCallerContext context, OpenCifsFileSystemCreateRequest request, CancellationToken cancellationToken) => _Inner.CreateAsync(context, request, cancellationToken);
    public Task CloseAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken) => _Inner.CloseAsync(context, handle, cancellationToken);
    public Task<int> ReadAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long offset, Memory<byte> buffer, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken) => _Inner.ReadAsync(context, handle, offset, buffer, timestampUpdates, cancellationToken);
    public Task FlushAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken) => _Inner.FlushAsync(context, handle, cancellationToken);
    public Task<OpenCifsFileInformation> GetInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken) => _Inner.GetInformationAsync(context, handle, cancellationToken);
    public Task SetBasicInformationAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsFileBasicInformationChange change, CancellationToken cancellationToken) => _Inner.SetBasicInformationAsync(context, handle, change, cancellationToken);
    public Task SetEndOfFileAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long endOfFile, OpenCifsFileTimestampUpdates timestampUpdates, CancellationToken cancellationToken) => _Inner.SetEndOfFileAsync(context, handle, endOfFile, timestampUpdates, cancellationToken);
    public Task SetAllocationSizeAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, long allocationSize, CancellationToken cancellationToken) => _Inner.SetAllocationSizeAsync(context, handle, allocationSize, cancellationToken);
    public Task RenameAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, string destinationPath, bool replaceIfExists, CancellationToken cancellationToken) => _Inner.RenameAsync(context, handle, destinationPath, replaceIfExists, cancellationToken);
    public Task DeleteAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, CancellationToken cancellationToken) => _Inner.DeleteAsync(context, handle, cancellationToken);
    public Task<OpenCifsDirectoryPage> EnumerateDirectoryAsync(OpenCifsServerCallerContext context, IOpenCifsFileHandle handle, OpenCifsDirectoryEnumerationRequest request, CancellationToken cancellationToken) => _Inner.EnumerateDirectoryAsync(context, handle, request, cancellationToken);
}
```

Every call carries the caller (user, domain, guest or anonymous, dialect, whether this request was signed or encrypted) and a cancellation token. Paths arrive share-relative and already validated, and one instance serves every connection, so it has to accept concurrent calls on different handles. [docs/storage-seam.md](docs/storage-seam.md) has the full contract, including how to report errors with an NTSTATUS and how directory enumeration is paged.

Windows Explorer and `net use` cannot mount a share on a custom port. Bind to 445 (`WithBindPort(445)`, usually with elevated rights) when you want a mapped drive; keep 4450 for scripted clients like the one below.

### A client

```csharp
using System;
using System.Text;
using OpenCIFS.Client;

OpenCifsClientCredential credential = new OpenCifsClientCredential
{
    UserName = "alice",
    UserDomain = "WORKGROUP",
    Password = "Password123!"
};

await using OpenCifsClient client = new OpenCifsClientBuilder()
    .WithServer("127.0.0.1", 4450)
    .Build();
await client.ConnectAsync(credential);
Console.WriteLine($"Negotiated {client.Session.NegotiatedDialect}, cipher {client.Session.NegotiatedCipher}");

await using OpenCifsShareSession share = await client.OpenShareAsync("docs");
await share.Directories.CreateAsync("/reports/2026", createParents: true);
await share.Files.WriteAllBytesAsync("/reports/2026/hello.txt", Encoding.UTF8.GetBytes("hello from OpenCIFS"));

byte[] content = await share.Files.ReadAllBytesAsync("/reports/2026/hello.txt");
Console.WriteLine(Encoding.UTF8.GetString(content));

foreach (OpenCifsClientDirectoryEntry entry in await share.Directories.EnumerateAsync("/reports/2026"))
{
    Console.WriteLine($"{entry.FileName}: {entry.EndOfFile} bytes, modified {entry.LastWriteTimeUtc:o}");
}

await share.Files.RenameAsync("/reports/2026/hello.txt", "/reports/2026/greeting.txt");
await share.Files.DeleteAsync("/reports/2026/greeting.txt");
await client.DisconnectAsync();
```

Point it at the server above, or at any Windows, Samba or NAS share on port 445. The client prefers SMB 3.1.1 and encryption, and settles on the greatest dialect both sides support.

## Features

### Protocol and security

All five SMB2 and SMB3 dialects (2.0.2, 2.1, 3.0, 3.0.2, 3.1.1) on both sides, over direct TCP. SMB 3.1.1 is the default on both sides, and it negotiates SHA-512 preauthentication integrity, the cipher (AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM, in that server preference order) and the signing algorithm (AES-GMAC, AES-CMAC, HMAC-SHA256); `OpenCifsServerOptions.EncryptionCiphers` and `SigningAlgorithms` narrow the lists and `MaximumDialect` caps the dialect. SMB 3.0 and 3.0.2 validate the negotiation with FSCTL_VALIDATE_NEGOTIATE_INFO. Where the platform lacks AES-CCM or AES-GCM (macOS), portable constant-time implementations take over, so encryption works everywhere.

Authentication is NTLMv2 or Kerberos V5 inside SPNEGO. For NTLMv2 the server keeps only NT hashes, compares proofs in constant time, and refuses NTLMv1 and LM. Kerberos is managed code on both sides: the server takes service keys from an `IOpenCifsKerberosAcceptor` (an MIT keytab acceptor ships in the box), and the client authenticates with a service ticket the caller holds. Accounts come from the builder (`AddUser`) or from your own `IOpenCifsCredentialResolver`, guest and anonymous access are explicit opt-ins, and sessions can reauthenticate in place. Details in [docs/smb311-and-authentication.md](docs/smb311-and-authentication.md).

### Files, caching and durability

The server handles share modes and delete-on-close, byte-range locks (blocking and fail-immediately, with CANCEL), batch and exclusive oplocks, leases V1 and V2 with epochs, SMB 3 directory leases, durable handles V1 and V2 that survive a dropped connection, app instance IDs, CHANGE_NOTIFY, previous versions, compounded requests, multi-credit large I/O, and the QUERY_INFO and SET_INFO classes of [MS-FSCC]. Oplock and lease breaks follow [MS-FSA] 2.1.4.12: the conflicting operation waits for the acknowledgment, and the new caching level depends on what the operation does.

If your storage keeps snapshots, clients can open files as they were: the Previous Versions clients of SMB (`smbclient allinfo` and `@GMT-` paths, Linux `mount.cifs -o snapshot=`) list the snapshots and read them, as read-only versions kept apart from the live files. Your file system implements `IOpenCifsFileSystemPreviousVersions`; the server handles the rest ([docs/storage-seam.md](docs/storage-seam.md#previous-versions)). Windows Explorer uses the same requests but has not been tested.

It also hosts `IPC$` with a built-in `srvsvc` endpoint for share browsing, plus any named-pipe endpoints you register, and it can answer DFS referrals.

### Concurrency and clustering

Requests on one connection are decoded in order and then dispatched concurrently; compound chains still run in order, and requests on one open run one at a time. A slow storage call on one session does not hold up another. A request that has to wait (a CREATE waiting for a break acknowledgment, a blocking lock) sends an interim `STATUS_PENDING` first, as clients expect.

Point several server instances, in one process or many, at the same `IOpenCifsSharedStateStore` and they behave like one server: an open on one instance gets a sharing violation from an open on another, locks conflict across instances, and an oplock held through one instance is broken before a conflicting open on another proceeds. Instances hold leases in the store, so a crashed instance's opens and locks are released when its lease lapses, and an instance whose lease expired while it ran closes its connections.

```csharp
using OpenCIFS.Server;

OpenCifsInMemorySharedStateStore store = new OpenCifsInMemorySharedStateStore();

OpenCifsServer CreateNode(string instanceId, int port)
{
    OpenCifsServerOptions options = new OpenCifsServerOptions
    {
        SharedStateStore = store,
        InstanceId = instanceId
    };

    return new OpenCifsServerBuilder(options)
        .WithBindPort(port)
        .AddUser("alice", "Password123!")
        .AddFileSystemShare("data", "/srv/shared-data")
        .Build();
}

await using OpenCifsServerApplication nodeA = CreateNode("node-a", 4450).BuildApplication();
await using OpenCifsServerApplication nodeB = CreateNode("node-b", 4451).BuildApplication();
await nodeA.StartAsync();
await nodeB.StartAsync();
```

The in-memory store keeps instances in one process consistent; for several machines you implement the store against something they all reach. When the storage changes underneath SMB, `BreakFileCachingAsync` breaks the clients' caching first. [docs/clustering.md](docs/clustering.md) covers the store contract, keys, instance leases, external breaks and lease epochs.

### The client

`OpenCifsClientBuilder` builds an `OpenCifsClient`; `OpenShareAsync` returns an `OpenCifsShareSession` with grouped, path-first `Files`, `Directories`, `Metadata`, `Locks` and `PreviousVersions` operations. Each operation has a `Try...Async` twin that returns `OpenCifsClientResult` / `OpenCifsClientResult<T>` instead of throwing for expected SMB failures. Below that, `OpenCifsClientConnection` exposes protocol-exact control: explicit opens with oplock or lease requests, break waits and acknowledgments, durable reconnect, compound helpers, CHANGE_NOTIFY, DFS referral resolution, share browsing over `srvsvc` and named-pipe transceive.

Streams and large directories are first-class. These snippets continue from the client quick start (`share` is the open share session) and need `using System.IO;` and `using OpenCIFS.Protocol;`:

```csharp
// Recursive, idempotent directory creation.
await share.Directories.CreateAsync("/archive/2026/09", createParents: true);

// Streamed upload from any readable stream; the source is never buffered whole.
await using (FileStream source = File.OpenRead("backup.bin"))
{
    await share.Files.WriteAsync("/archive/2026/09/backup.bin", source);
}

// Ranged read: fewer bytes at end of file, an empty array at or beyond it.
byte[] header = await share.Files.ReadAsync("/archive/2026/09/backup.bin", offset: 0, count: 1024);

// A lazy, seekable, read-only stream over an open handle; dispose it to close the handle.
await using (Stream stream = await share.Files.OpenReadAsync("/archive/2026/09/backup.bin"))
{
    stream.Seek(-16, SeekOrigin.End);
    await stream.CopyToAsync(Stream.Null);
}

// Enumeration pages through every QUERY_DIRECTORY response and never returns "." or "..".
bool exists = await share.Metadata.ExistsAsync("/archive/2026/09/backup.bin");
OpenCifsClientDirectoryEntry[] entries = await share.Directories.EnumerateAsync("/archive/2026/09");
```

Errors keep their SMB meaning. A status from the server raises `OpenCifsStatusException` with the command, the NTSTATUS and a normalized category; a dead connection raises `OpenCifsClientTransportException`, after which `IsConnected` is `false` until you reconnect; `OperationCanceledException` only ever means your own token fired.

```csharp
try
{
    await share.Directories.DeleteAsync("/archive");
}
catch (OpenCifsStatusException exception)
{
    Console.WriteLine($"{exception.Command} failed with {exception.Status} ({exception.Category})");
}
catch (OpenCifsClientTransportException exception) when (exception.IsTimeout)
{
    Console.WriteLine("The connect timed out.");
}

OpenCifsClientResult<byte[]> read = await share.Files.TryReadAllBytesAsync("/archive/missing.txt");
if (!read.IsSuccess && read.Status == NtStatus.ObjectNameNotFound)
{
    Console.WriteLine("No such file.");
}
```

One client and its share sessions are safe to share across threads. Requests are serialized over the single SMB connection, so open more clients for parallel throughput, and give long `WaitForChangeAsync` calls a client of their own.

## AOT support

Supported. `OpenCIFS.Protocol`, `OpenCIFS.Security`, `OpenCIFS.Transport`, `OpenCIFS.Server` and `OpenCIFS.Client` set `IsAotCompatible`, so the trim, single-file and native AOT analyzers run on every build, and `TreatWarningsAsErrors` fails the build on any `IL2xxx` or `IL3xxx` warning. The libraries use no reflection-based serialization, `Reflection.Emit` or runtime code generation.

`src/Test.Aot` publishes the whole shared test suite (the same cases `Test.Automated` runs) as a native AOT binary, and CI runs it on Linux, Windows and macOS on every push and pull request:

```bash
dotnet publish src/Test.Aot -c Release -r osx-arm64 -o out/aot
./out/aot/Test.Aot --results results-aot.json
```

Publish to a folder inside the repository, as above: the repository-artifact cases find the repository root by walking up from the executable.

## Observability

The server and client emit metrics and traces through the base class library's `Meter` and `ActivitySource`, named `OpenCIFS.Server` and `OpenCIFS.Client` (constants on `OpenCifsTelemetryNames`). There is nothing to enable and no exporter dependency; nothing is recorded until your host subscribes, for example with the OpenTelemetry SDK's `.AddMeter("OpenCIFS.Server", "OpenCIFS.Client")` and `.AddSource("OpenCIFS.Server", "OpenCIFS.Client")`.

You get connection lifecycle, per-stage packet latency, per-command latency by NT status, storage latency per file-system call, authentication outcomes, live session, tree and open gauges, break and notification delivery, and spans per packet and per storage call on the server; operation and request latency, connects and transport failures on the client. Labels are bounded and never carry paths, file names, user names or credentials. [TELEMETRY.md](TELEMETRY.md) is the full catalog, with alerts and a dashboard map.

## The sample server

`src/Sample.OpenCifsServer` is a ready-to-run host with a JSON configuration file and command-line overrides. It is what the Docker conformance lanes run.

```powershell
dotnet run --project ./src/Sample.OpenCifsServer -- --write-default-config
dotnet run --project ./src/Sample.OpenCifsServer -- --print-config
dotnet run --project ./src/Sample.OpenCifsServer -- --share-storage in-memory --bind-port 4450
```

Other options include `--share-path`, `--account-username` / `--account-password`, `--maximum-credits` (default 64; smbtorture's `smb2.credits` wants 8192), `--allow-anonymous` and `--allow-write-through-without-no-intermediate-buffering` (see [docs/compliance.md](docs/compliance.md) "Write-through"). `eng/publish-sample-server.ps1` publishes a bundle with launcher scripts.

`src/OpenCIFS.TestServer` and `src/OpenCIFS.TestClient` are menu-driven consoles for poking at a server or client by hand: start a temporary share, browse shares, send a named-pipe message, read and write files.

## Building and testing

```powershell
dotnet build src/OpenCIFS.sln
dotnet run --project src/Test.Automated -f net10.0 -- --case-timeout 120
```

The build also runs the repository's validators (coverage and interop matrices, package graph, package claims, source audit). Every suite lives once in `src/Test.Shared` and runs under four hosts: `Test.Automated` (the Touchstone console runner CI uses), `Test.Aot`, `Test.Xunit3` and `Test.Nunit`. `Test.Automated` takes every Touchstone option (`--tag`, `--results`, `--html`, `--case-timeout`); cases tagged `docker` skip when Docker is not available.

The Docker lanes run on Linux, macOS and Windows with PowerShell:

```powershell
pwsh eng/run-smbtorture.ps1 -Dialect all
pwsh eng/run-samba-interop.ps1 -Conformance
pwsh eng/run-linux-cifs-interop.ps1 -Conformance
```

[docs/conformance.md](docs/conformance.md) explains the lanes and the expected-failure files. `eng/run-release-gates.ps1` is the full release gate; it needs Windows for the native Windows client lane, and on other hosts it runs only the release validators and says so.

| Project | What it is |
| --- | --- |
| `src/OpenCIFS.Protocol` | SMB2/SMB3 structures, codecs and validators |
| `src/OpenCIFS.Security` | NTLMv2, Kerberos V5, SPNEGO, signing, encryption and key derivation |
| `src/OpenCIFS.Transport` | Direct-TCP and NetBIOS framing |
| `src/OpenCIFS.Server` | The embeddable server |
| `src/OpenCIFS.Client` | The client |
| `src/Sample.OpenCifsServer` | Ready-to-run sample host |
| `src/OpenCIFS.TestServer`, `src/OpenCIFS.TestClient` | Manual tester consoles |
| `src/Test.Shared` and the four runner projects | The test suites and their hosts |

## Documentation

[docs/README.md](docs/README.md) indexes everything. The pages most people need:

- [Server storage seam](docs/storage-seam.md): the `IOpenCifsFileSystem` contract and the shipped file systems.
- [SMB 3.1.1 and authentication](docs/smb311-and-authentication.md): negotiation, NTLMv2 and Kerberos credentials, guest access, reauthentication.
- [Concurrency and clustering](docs/clustering.md): parallel requests, the shared-state store, external breaks, directory leases.
- [Protocol compliance](docs/compliance.md) and the generated [compliance matrix](docs/compliance-matrix.md): what the per-dialect suites check, entry by entry.
- [Limitations and conformance](docs/conformance.md): smbtorture, smbclient and `mount.cifs` results per dialect, and what is not supported.
- [TELEMETRY.md](TELEMETRY.md): metrics and spans.

## License

MIT. See [LICENSE.md](LICENSE.md).
