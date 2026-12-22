# OpenCIFS.Transport

Transport helpers for OpenCIFS: direct-TCP SMB framing (port 445), NetBIOS session-service framing, and the framed pipe connection the client and server run on.

OpenCIFS 0.3.0 is alpha software: the public API can still change between 0.x releases.

## Scope

- direct-TCP frame encoding and decoding ([MS-SMB2] 2.1)
- NetBIOS session-service frame handling
- a `System.IO.Pipelines` based framed connection with bounded buffering and lifecycle handling

`OpenCIFS.Transport` is an advanced dependency package. Most consumers should use it transitively through `OpenCIFS.Client` or `OpenCIFS.Server` unless they are building custom protocol hosts on top of the OpenCIFS transport primitives.

## Install

```powershell
dotnet add package OpenCIFS.Transport
```

The transport carries every dialect OpenCIFS speaks, SMB 2.0.2 through SMB 3.1.1. SMB over QUIC and SMB Direct (RDMA) are not supported.
