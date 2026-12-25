# OpenCIFS.Protocol

SMB2 and SMB3 protocol models, enums, codecs, validators, and state types shared by the OpenCIFS client and server packages. It covers the dialects OpenCIFS speaks, SMB 2.0.2 through SMB 3.1.1, and the SMB1 multi-protocol negotiate a server must answer.

OpenCIFS 0.4.0 is alpha software: the public API can still change between 0.x releases.

## Scope

- SMB2 and SMB3 headers, the transform header, and every SMB2 command request and response
- dialect enums, negotiate contexts, and negotiation helpers
- create contexts, including lease V1 and V2 and durable handle V1 and V2
- FSCC information classes, IOCTL and FSCTL payloads, DFS referral structures, and compounding helpers
- SMB1 frame, header, and negotiate codecs
- `NtStatus` values and the telemetry names (`OpenCifsTelemetryNames`) used by the client and server

`OpenCIFS.Protocol` is not a standalone SMB client or server. Use `OpenCIFS.Client` or `OpenCIFS.Server` for end-to-end SMB flows.

## Install

```powershell
dotnet add package OpenCIFS.Protocol
```

## Example

```csharp
using OpenCIFS.Protocol;

SmbDialect minimumDialect = SmbDialect.Smb2002;
SmbDialect maximumDialect = SmbDialect.Smb311;

Console.WriteLine($"Dialect range: {minimumDialect} to {maximumDialect}");
```

Every structure the library models is compared byte for byte against layouts built from [MS-SMB2] and [MS-FSCC] by the repository's per-dialect compliance suites. SMB1 file and session operations, SMB 3.1.1 compression, RDMA, and QUIC transport contexts are not supported: the codecs exist only so a server can refuse them correctly.

## Telemetry Names

`OpenCifsTelemetryNames` holds the stable meter, activity-source, instrument, and attribute names emitted by `OpenCIFS.Server` and `OpenCIFS.Client`, so hosts can subscribe without string literals. See `TELEMETRY.md` in the repository.
