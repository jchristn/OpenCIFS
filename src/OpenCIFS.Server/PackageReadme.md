# OpenCIFS.Server

Pure .NET embeddable SMB2 and SMB3 server library for OpenCIFS: dialects SMB 2.0.2 through SMB 3.1.1, pluggable async storage through `IOpenCifsFileSystem`, and clustering through a shared-state store.

OpenCIFS 0.4.0 is alpha software: the public API can still change between 0.x releases.

## Scope

- direct-TCP listener with concurrent request processing: requests of different opens, sessions, and connections run in parallel, compound chains run in order
- SMB 3.1.1 by default with every [MS-SMB2] 2.2.3.1 negotiate context answered: SHA-512 preauthentication integrity, AES-128-GCM, AES-128-CCM, AES-256-GCM and AES-256-CCM encryption, AES-GMAC, AES-CMAC and HMAC-SHA256 signing
- NTLMv2 authentication against static accounts or a host credential resolver (`IOpenCifsCredentialResolver`), explicit guest and anonymous policy, and session reauthentication
- Kerberos (SPNEGO and bare RFC 4121 tokens) through a host acceptor (`IOpenCifsKerberosAcceptor`, or `OpenCifsKerberosKeytabAcceptor` over an MIT keytab) that supplies service keys and maps principals: AES-SHA1 and AES-SHA2 encryption types, clock skew and replay checks, and an AP-REP for mutual authentication
- shares served by an `IOpenCifsFileSystem`: the shipped local-disk and in-memory file systems, or your own (a database, an object store)
- share modes, delete-on-close, byte-range locks (blocking and fail-immediately), oplocks, leases V1 and V2, durable handles V1 and V2, app instance IDs, and `CHANGE_NOTIFY`
- SMB 3 directory leases (READ and READ-HANDLE caching on directory opens), broken for every change to the directory's entries, across every instance that shares the state store
- previous versions (shadow copies) for a file system that implements `IOpenCifsFileSystemPreviousVersions`: clients list snapshots and open files in them, read-only and apart from the live files
- several server instances that share one `IOpenCifsSharedStateStore` see each other's share modes, locks, oplocks, and leases, with instance leases and fencing
- local `IPC$` / named-pipe hosting with the built-in `srvsvc` share-enumeration/share-info endpoint, the built-in UTF-8 echo endpoint, plus host-provided named-pipe endpoints
- typed request callbacks for authenticated session, tree connect, create, query, set, and IOCTL control

## Install

```powershell
dotnet add package OpenCIFS.Server
```

This package depends on `OpenCIFS.Protocol`, `OpenCIFS.Security`, and `OpenCIFS.Transport`.

## Example

```csharp
using OpenCIFS.Server;

OpenCifsServerBuilder builder = new OpenCifsServerBuilder()
    .WithServerName("demo-server")
    .WithBindAddress("0.0.0.0")
    .WithBindPort(4450)
    .AddUser("alice", "Password123!", "WORKGROUP")
    .AddFileSystemShare("share", "/srv/opencifs/share")
    .AddInMemoryShare("scratch");

foreach (OpenCifsServerShareInfo shareInfo in builder.GetAvailableShares())
{
    Console.WriteLine($"{shareInfo.ShareName} ({shareInfo.BackendKind})");
}

OpenCifsServer serverDefinition = builder.Build();
await using OpenCifsServerApplication server = serverDefinition.BuildApplication();
await server.RunAsync();
```

To serve your own storage, implement `IOpenCifsFileSystem` and register it with `AddShare("name", fileSystem)`. The server keeps all SMB protocol state (opens, share access, oplocks, leases, locks, delete-pending state, notifications, wildcard matching) and asks the file system only for the namespace and the bytes, through async calls keyed by stable 64-bit file IDs. One instance serves every connection, so it must accept concurrent calls on different handles. See `docs/storage-seam.md` in the repository.

`OpenCifsServerBuilder.BuildSettings()` returns immutable `OpenCifsServerSettings`, and `Build()` returns a configured `OpenCifsServer` for the builder -> server -> application flow. `GetAvailableShares()` on the builder, server, host builder, host, and application returns immutable share snapshots, including the synthetic `IPC$` share when named-pipe endpoints are registered. Builder and configuration faults raise `OpenCifsServerConfigurationException`, lifecycle faults raise `OpenCifsServerStateException`, and `OpenCifsServerApplication.TryRunAsync`, `TryStartAsync`, and `TryStopAsync` return `OpenCifsServerResult` instead of throwing.

Use `Sample.OpenCifsServer` in the repository for a ready-to-run host. Multichannel, persistent handles, compression, and RDMA are not supported; each is refused with the status the specification gives for a server without it. An SMB1 negotiate is answered only to move the client to SMB2. The server is checked against per-dialect compliance suites and against smbtorture, smbclient, and the Linux kernel CIFS client in CI.

## Observability

The server emits metrics and traces through the BCL `Meter` and `ActivitySource` named `OpenCIFS.Server` (constants on `OpenCIFS.Protocol.OpenCifsTelemetryNames`), with no extra dependencies and near-zero cost until the host subscribes (for example `settings.Sources.AddMeter("OpenCIFS.Server")` with Radiant, or `AddMeter` / `AddSource` with the OpenTelemetry SDK). It covers connections, per-stage packet latency including the wait for an open's request gate, per-command latency and NT status, storage-backend latency, authentication, sessions, trees, opens, durable reconnects, and break/notification delivery, with one root span per inbound packet. See `TELEMETRY.md` in the repository for the catalog and alerts.
