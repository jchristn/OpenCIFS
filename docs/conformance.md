# External conformance in Docker

OpenCIFS is checked against three external SMB peers, once per dialect (SMB 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1):

| Lane | Peer | Harness | What it checks |
|------|------|---------|----------------|
| smbtorture | Samba `smbtorture` 4.17 (Debian bookworm `samba-testsuite`) | `eng/run-smbtorture.ps1 -Dialect` | The smb2 torture suites, pinned to one dialect, fail exactly as `eng/smbtorture/expected-failures-<dialect>.txt` says. |
| smbclient | Samba `smbclient` (Debian bookworm) | `eng/run-samba-interop.ps1 -Conformance` | Connect, `ls`, `mkdir`, `put`, `get`, `rename`, `rm`, `rmdir`, a rejected non-empty `rmdir`, byte-for-byte content compare (a 40-byte and a 200000-byte file). Variants: plain, signing required, encryption required (SMB 3.x). |
| mount.cifs | The Linux kernel CIFS client (`cifs-utils`) in a privileged container | `eng/run-linux-cifs-interop.ps1 -Conformance` | Mount, `mkdir`, write, read back and compare, `stat` size, rename, a rejected non-empty `rmdir`, delete, unmount. Variants: plain, `sign`, `seal` (SMB 3.x). |

Every lane runs the sample server (`src/Sample.OpenCifsServer`, `--share-storage in-memory`) in a Linux container and
the peer in another container on a private Docker network. No host port is published, so the lanes behave the same on
Docker Desktop and on a GitHub-hosted Ubuntu runner, and several runs can share one machine as long as their name
prefixes differ.

## Running the lanes

Requirements: Docker (Linux containers), PowerShell 7 (`pwsh`), the .NET 10 SDK. mount.cifs lanes also need privileged
containers and a kernel with the CIFS client.

```powershell
# smbtorture, one dialect or all five (SMB2_02, SMB2_10, SMB3_00, SMB3_02, SMB3_11, all)
pwsh eng/run-smbtorture.ps1 -Dialect SMB3_11
pwsh eng/run-smbtorture.ps1 -Dialect all

# smbclient lanes (all dialects and variants by default)
pwsh eng/run-samba-interop.ps1 -Conformance
pwsh eng/run-samba-interop.ps1 -Conformance -Dialects SMB3_00,SMB3_11 -Variants sign,seal

# mount.cifs lanes
pwsh eng/run-linux-cifs-interop.ps1 -Conformance
```

Without `-Dialect`, `eng/run-smbtorture.ps1` keeps its original run (no protocol pinning, the ten suites in its
`-Tests` default, `eng/smbtorture/expected-failures.txt`), which the `Interop-Smbtorture` Touchstone suite uses. Without
`-Conformance`, the other two scripts keep their original smoke runs.

Common parameters: `-NamePrefix` (every container, network and image is named `<prefix>-*`; image names are
lowercased), `-OutputDirectory` (logs, `summary.json` or `<tool>-lanes.json`), `-KeepImages` (keep the images for the
next run), `-NoBuild` (lanes only: reuse images a previous `-KeepImages` run built). smbtorture also takes
`-SuiteTimeoutSeconds` (default 600) and `-SubtestTimeoutSeconds` (default 120).

Each script exits non-zero when a lane fails. smbtorture also fails on an unexpected pass, so the expected-failures
files stay exact.

### From Touchstone

The per-dialect suites `Compliance-SMB2-0-2`, `Compliance-SMB2-1`, `Compliance-SMB3-0`, `Compliance-SMB3-0-2` and
`Compliance-SMB3-1-1` hold one case per lane (tagged `docker` and `catalog:CONF.*`):

```
dotnet run --project src/Test.Automated -f net10.0 -- --suite Compliance-SMB3-1-1 --tag docker
```

- smbclient and mount.cifs cases run whenever Docker is usable and skip with the reason otherwise (no Docker, no Linux
  containers, no `pwsh`, `OPENCIFS_SKIP_DOCKER=1`, or, for mount.cifs, no privileged containers or no kernel CIFS
  client).
- Before the run, a privileged probe container asks the kernel which `vers=` and `sign`/`seal` combinations it accepts
  (each is mounted against a closed port: "connection refused" means accepted). A combination the kernel refuses is
  skipped with the kernel's own message; it is never reported as passed. If the harness itself has to skip a lane at
  run time, the case fails with that reason.
- smbtorture cases run only with `OPENCIFS_SMBTORTURE_DOCKER=1` (tens of minutes per dialect). A case that needs no
  Docker checks that every `expected-failures-<dialect>.txt` entry names one smb2 test once and gives a reason.
- Images are built by the first lane of each tool and kept as `ocifs-comp-dock-*` for the rest of the run. Remove them
  with `docker images --format '{{.Repository}}:{{.Tag}}' | grep '^ocifs-comp-dock-' | xargs docker rmi`.

### CI

The `conformance` job in `.github/workflows/tests.yaml` runs the smbclient lanes, the mount.cifs lanes and smbtorture
for each dialect on `ubuntu-latest`, uploading the logs as an artifact.

## smbtorture per dialect

Suites run: `smb2.connect`, `smb2.create`, `smb2.read`, `smb2.rw`, `smb2.getinfo`, `smb2.setinfo`, `smb2.dir`,
`smb2.rename`, `smb2.delete-on-close-perms`, `smb2.lock`, `smb2.oplock`, `smb2.lease`, `smb2.durable-open`,
`smb2.durable-v2-open`, `smb2.compound`, `smb2.credits`, `smb2.ioctl`, `smb2.notify`, `smb2.session`,
`smb2.sharemode`, `smb2.maxfid`. `smb2.streams` is left out: the in-memory share does not report `FILE_NAMED_STREAMS`,
so every subtest would fail at its first named-stream create.

Each smbtorture invocation runs under `timeout -s KILL` in its container. When a suite times out or smbtorture crashes
mid-subtest, the subtest that was running is recorded as a failure (outcome `timeout` or `crash`) and the suite's
remaining subtests run one at a time.

### Expected-failures files

`eng/smbtorture/expected-failures-<dialect>.txt`, one per dialect, two kinds of entry, each with a reason:

```
smb2.connect.connect  # reason          an expected failure (hangs and crashes count as failures)
exclude smb2.lease  # reason             does not apply to the dialect: a suite is not run, a subtest's result is not counted
```

A reason that starts with `SERVER-BUG:` is a spec violation in the server, with the [MS-SMB2] or [MS-FSA] section; the
entry goes away when the server is fixed (the run then reports an unexpected pass until it is removed).

## Latest results

Run on Docker Desktop (Linux kernel 7.0.14-linuxkit, arm64) against `feat/cifs-compliance` 17aa433, Samba 4.17.12 (Debian bookworm).

### smbtorture

| Dialect | Results | Passed | Failed | Of those, hangs | Of those, client crashes | Skipped | Entries in expected-failures |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2.0.2 (`SMB2_02`) | 339 | 121 | 106 | 14 | 3 | 112 | 102 |
| 2.1 (`SMB2_10`) | 379 | 152 | 110 | 14 | 3 | 117 | 106 |
| 3.0 (`SMB3_00`) | 394 | 166 | 127 | 14 | 0 | 101 | 123 |
| 3.0.2 (`SMB3_02`) | 394 | 165 | 127 | 14 | 0 | 102 | 123 |
| 3.1.1 (`SMB3_11`) | 394 | 179 | 153 | 4 | 0 | 62 | 149 |

Every failure of that run is in the dialect's expected-failures file except `smb2.notify.rmdir1` to `rmdir4`: `feat/cifs-compliance` d1214f7 fixed them, a targeted run of those four on d1214f7 passed 4 of 4 on every dialect, and they were removed. 2.0.2 runs fewer results because `smb2.lease` and `smb2.durable-v2-open` are excluded there, and 2.1 because `smb2.durable-v2-open` is.

Skipped results are subtests smbtorture itself skips (a capability the server does not advertise, or a dialect the test needs); excluded entries in the expected-failures files are listed there with their reason.

### smbclient

| Dialect | plain | sign | seal |
|---|---|---|---|
| 2.0.2 | passed | passed | n/a (3.x only) |
| 2.1 | passed | passed | n/a (3.x only) |
| 3.0 | passed | passed | passed |
| 3.0.2 | passed | passed | passed |
| 3.1.1 | passed | passed | passed |

### mount.cifs

| Dialect | plain | sign | seal |
|---|---|---|---|
| 2.0.2 | skipped (kernel) | skipped (kernel) | n/a (3.x only) |
| 2.1 | passed | passed | n/a (3.x only) |
| 3.0 | passed | passed | passed |
| 3.0.2 | passed | passed | passed |
| 3.1.1 | passed | passed | passed |

Kernel-refused lanes (reported as skipped, never as passed):

- 2.0.2 plain: Linux kernel 7.0.14-linuxkit refused the mount before any SMB traffic: CIFS: VFS: vers=2.0 mount not permitted when legacy dialects disabled
- 2.0.2 sign: Linux kernel 7.0.14-linuxkit refused the mount before any SMB traffic: CIFS: VFS: vers=2.0 mount not permitted when legacy dialects disabled


### Open server findings (SERVER-BUG entries)

Each entry is also the reason on the affected tests in `eng/smbtorture/expected-failures-<dialect>.txt`; when the
server is fixed the run reports an unexpected pass and the entry is removed.

| Finding | Spec | Tests |
|---|---|---|
| A durable reconnect whose file name differs from the open's fails with STATUS_INVALID_PARAMETER even when the open has no lease, and before the other reconnect checks | [MS-SMB2] 3.3.5.9.7 step 5, 3.3.5.9.12 step 2 | `smb2.durable-open.reopen2`, `smb2.durable-v2-open.reopen1`, `reopen1a`, `reopen2`, `reopen2b`, `reopen2-lease`, `reopen2-lease-v2` |
| A DH2C reconnect that also carries a DHnQ request succeeds | [MS-SMB2] 3.3.5.9.12 step 2 | `smb2.durable-v2-open.create-blob` |
| AllocationSize is not cluster-aligned after a write that extends it (0x1001, not 0x2000) | [MS-FSA] 2.1.5.4 | `smb2.durable-open.alloc-size` |
| SMB2_CREATE_APP_INSTANCE_ID is ignored (the old open is broken, not closed) | [MS-SMB2] 3.3.5.9.13 | `smb2.durable-v2-open.app-instance` |
| A related compound chain that contains CHANGE_NOTIFY drops the connection | [MS-SMB2] 3.3.5.2.7, 3.3.5.2.7.2 | `smb2.compound.related8`, `interim1`, `interim2` |

Found by these runs and fixed on `feat/cifs-compliance` while this work was in progress (the tests now pass): a second
TREE_DISCONNECT status, READ and zero-length WRITE past MAXLONGLONG, durable reconnect with DesiredAccess 0 and the
reconnect check order, CHANGE_NOTIFY filter bits (defined and undefined), CANCEL before the interim response,
NOTIFY_CLEANUP on TREE_DISCONNECT and LOGOFF, the first related IOCTL's FileId, PreviousSessionId session removal,
decryption with the session keys when encryption is not required, file position across a durable reconnect, changes
queued while no notify is pending, and DELETE_PENDING for a watched directory that is deleted.

### Notify hangs below 3.1.1

On 2.0.2, 2.1, 3.0 and 3.0.2 most `smb2.notify` subtests hang (each is cut off after 120 s and recorded as a failure). This
is the client, not the server: smbtorture 4.17 sends a synchronous SMB2 CANCEL with MessageId 0 unless AES-GMAC signing
was negotiated (`smb2cli_req_compound_submit` in `libcli/smb/smbXcli_base.c`), and [MS-SMB2] 3.3.5.16 finds the request to
cancel by MessageId, so the notify stays pending. On 3.1.1 (GMAC signing) the CANCEL carries the notify's MessageId and the
same subtests pass.
