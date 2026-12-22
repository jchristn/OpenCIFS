# Protocol compliance

OpenCIFS checks itself against the Microsoft open specifications with three layers of tests. The first is a catalog of what the specifications require. The second is a set of wire-level suites, one per dialect, that each cover their part of the catalog. The third is conformance runs in Docker against third-party implementations.

The generated table of every catalog entry is in [compliance-matrix.md](compliance-matrix.md).

## The catalog

`src/Test.Shared/Compliance/Catalog` holds a machine-readable inventory, `ComplianceCatalog.All`. Each entry has:

- an id, for example `CMD.CREATE`, `FSCTL.VALIDATE_NEGOTIATE_INFO`, `INFO.FILE.Q.18` or `STATUS.LOCK.RANGE_NOT_LOCKED`
- an area: command, status, feature, FSCTL, information class, encoding, transport, authentication, client, or Docker
- the spec section
- the dialects it applies to, or the one suite that covers it (NTLM, transport)
- a support level:
  - **Implemented.** OpenCIFS does what the section says.
  - **Declined.** OpenCIFS does not offer the feature, and refuses it with the exact status the spec gives for a server without it. Examples are persistent handles, directory leases, compression, RDMA, quota and security descriptors.
  - **Not implemented.** OpenCIFS does not support it yet. The note says what happens instead.

The catalog lists:

- every dialect: 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1
- every SMB2 command
- the FSCTLs of [MS-SMB2] 3.3.5.15 and [MS-FSCC] 2.3
- the QUERY_INFO and SET_INFO classes of [MS-FSCC] 2.4 and 2.5
- the negotiate contexts and capabilities
- caching: oplocks, leases V1 and V2, durable handles V1 and V2
- signing, encryption and preauthentication integrity
- the status codes each command section names
- the structure encodings
- NTLMv2 and SPNEGO
- direct TCP and the SMB1 multi-protocol negotiate
- the client-side rules of [MS-SMB2] 3.2

## The suites

| Suite | Covers |
|---|---|
| `Compliance-SMB2-0-2`, `Compliance-SMB2-1`, `Compliance-SMB3-0`, `Compliance-SMB3-0-2`, `Compliance-SMB3-1-1` | Every catalog entry for that dialect: server behavior on the wire, structure encodings, client behavior, and the Docker conformance cases |
| `Compliance-NTLM` | [MS-NLMP] message layouts, the 4.2.4 test vectors, SPNEGO DER, and the server's NTLM exchange on the wire |
| `Compliance-Transport` | Direct TCP framing ([MS-SMB2] 2.1) and SMB_COM_NEGOTIATE with "SMB 2.???" and "SMB 2.002" ([MS-SMB2] 3.3.5.3) |
| `Compliance-Inventory` | The guard described below |

The server cases use a raw wire client, `src/Test.Shared/Compliance/Wire`, and do not go through `OpenCIFS.Client`. It builds every request from the layouts in the spec. It keeps its own sequence window and credits. It signs with HMAC-SHA256, AES-CMAC or AES-GMAC. It encrypts with AES-CCM or AES-GCM. It authenticates with NTLMv2. A case can therefore send exactly the malformed or out-of-dialect request a section describes, and then check the exact status, the response fields, or a disconnect.

Each case is tagged `catalog:<id>` for every entry it covers. A tag counts only in a suite whose dialect is in the entry's dialect list.

The kinds of check:

- **Success fields.** StructureSize, flags, offsets, and values echoed from the request.
- **Every error the spec names.** Each with its exact NTSTATUS, including the SMB 3.1.1 error contexts.
- **Wrong-dialect features.** Leases on 2.0.2, V2 durable contexts below 3.0, encryption on 2.x and VALIDATE_NEGOTIATE_INFO on 3.1.1 are each sent where they do not belong, and the spec's answer is checked.
- **Declined features.** Persistent handles, directory leases, quota, security descriptors, RDMA and compression must each get the status the spec gives for a server without them.
- **Encoding round trips.** Every structure the protocol library models is compared byte for byte with a layout built from the spec, decoded, and re-encoded.

### Interpretations in the server

Where a section leaves the server a choice, the per-dialect suites test the choice made:

- **Asynchronous operations in a compound** ([MS-SMB2] 3.3.5.2.7, 3.3.5.2.7.2). A CHANGE_NOTIFY that is last in a chain, related or unrelated, is processed like a lone request: an interim `STATUS_PENDING` inside the compounded response, then the final response. One elsewhere in a chain fails with `STATUS_INTERNAL_ERROR` (the section lets a server fail such operations; Windows uses this status), and a related operation after it takes that status. A send that mixes related and unrelated requests, or whose first request has `SMB2_FLAGS_RELATED_OPERATIONS`, fails every request with `STATUS_INVALID_PARAMETER`. None of these drops the connection.
- **WRITE_THROUGH** ([MS-SMB2] 3.3.5.13). On SMB 2.1 and later, `SMB2_WRITEFLAG_WRITE_THROUGH` on an open without `FILE_NO_INTERMEDIATE_BUFFERING` fails with `STATUS_INVALID_PARAMETER` (unless SMB 3.0.2 or 3.1.1 also sets `SMB2_WRITEFLAG_WRITE_UNBUFFERED`). Some clients set the flag on ordinary opens (Linux cifs for `O_SYNC` writes, for example); `OpenCifsServerOptions.AllowWriteThroughWithoutNoIntermediateBuffering` accepts those writes and flushes them.
- **Application instances** ([MS-SMB2] 3.3.5.9.13). The maximal access of every user includes `GENERIC_READ` (the server keeps no security descriptors), so a CREATE from another client with the same AppInstanceId, path and share always closes the earlier open, attached or detached, unless the SMB 3.1.1 version check fails it with `STATUS_FILE_FORCED_CLOSED`.
- **Lock sequence verification** ([MS-SMB2] 3.3.5.14) applies to durable opens on SMB 2.1 and later. The server offers neither resilient handles nor multichannel, so other opens are not tracked.

### Running

```
dotnet build src/OpenCIFS.sln
dotnet run --project src/Test.Automated -f net10.0 --no-build -- --suite Compliance-SMB2-0-2,Compliance-SMB2-1,Compliance-SMB3-0,Compliance-SMB3-0-2,Compliance-SMB3-1-1,Compliance-NTLM,Compliance-Transport,Compliance-Inventory
dotnet run --project src/Test.Automated -f net10.0 --no-build -- --tag catalog:FSCTL.VALIDATE_NEGOTIATE_INFO
```

Native AOT runs the same suites:

```
dotnet publish src/Test.Aot -c Release
src/Test.Aot/bin/Release/net10.0/<rid>/publish/Test.Aot --suite Compliance-SMB3-1-1
```

Cases that need Docker skip with a reason when Docker is not available. Set `OPENCIFS_SKIP_DOCKER=1` to skip them on purpose.

## The inventory guard

`Compliance-Inventory` fails when:

- an implemented or declined entry has no case in some suite of its dialects
- a case's `catalog:` tag names no entry, or names an entry that does not apply to the case's dialect
- `docs/compliance-matrix.md` differs from what the catalog generates

After you change the catalog, regenerate the matrix:

```
OPENCIFS_WRITE_COMPLIANCE_MATRIX=1 dotnet run --project src/Test.Automated -f net10.0 --no-build -- --suite Compliance-Inventory
```

To add a feature:

1. Add its entries to the catalog part for the area (`ComplianceCatalogServer*.cs`, `ComplianceCatalogClient.cs`, and so on), marked `Implemented`.
2. Add cases that carry the `catalog:` tags.

The guard fails until both are done.

## Conformance in Docker

`eng/run-smbtorture.ps1`, `eng/run-linux-touchstone.ps1` and the Docker cases in each dialect suite run third-party clients against the OpenCIFS server:

- smbtorture with the protocol pinned per dialect
- smbclient with `--option=client min protocol` and `client max protocol` per dialect
- the Linux kernel's `mount.cifs` with `vers=2.0`, `2.1`, `3.0`, `3.02` and `3.1.1`, with `seal` and signing variants

Each dialect has a list of expected smbtorture failures in `eng/smbtorture/`. Each listed failure gives its reason. A mount variant that the kernel in the container refuses is skipped with the kernel's message. Ubuntu CI runs all of them. See [interop.md](interop.md) for the images and ports.
