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
  Docker checks that every `expected-failures-<dialect>.txt` entry names one smb2 test once and gives a category and a
  reason (see Expected-failures files).
- Images are built by the first lane of each tool and kept as `ocifs-comp-dock-*` (or `$OPENCIFS_DOCKER_NAME_PREFIX-*`
  when that variable is set, so concurrent runs keep apart) for the rest of the run. Remove them
  with `docker images --format '{{.Repository}}:{{.Tag}}' | grep '^ocifs-comp-dock-' | xargs docker rmi`.

### CI

The `conformance` job in `.github/workflows/tests.yaml` runs the smbclient lanes, the mount.cifs lanes and smbtorture
for each dialect on `ubuntu-latest`, uploading the logs as an artifact.

## smbtorture per dialect

Suites run: `smb2.connect`, `smb2.create`, `smb2.read`, `smb2.rw`, `smb2.getinfo`, `smb2.setinfo`, `smb2.dir`,
`smb2.rename`, `smb2.delete-on-close-perms`, `smb2.lock`, `smb2.oplock`, `smb2.lease`, `smb2.durable-open`,
`smb2.durable-v2-open`, `smb2.compound`, `smb2.credits`, `smb2.ioctl`, `smb2.notify`, `smb2.session`,
`smb2.sharemode`, `smb2.maxfid`, `smb2.acls`, `smb2.maximum_allowed`. `smb2.streams` is left out: the in-memory share does not report `FILE_NAMED_STREAMS`,
so every subtest would fail at its first named-stream create.

Each smbtorture invocation runs under `timeout -s KILL` in its container. When a suite times out or smbtorture crashes
mid-subtest, the subtest that was running is recorded as a failure (outcome `timeout` or `crash`) and the suite's
remaining subtests run one at a time.

### Expected-failures files

`eng/smbtorture/expected-failures-<dialect>.txt`, one per dialect, two kinds of entry, each with a category and a reason:

```
smb2.dir.one  # NOT-ADVERTISED: reason       an expected failure (hangs and crashes count as failures)
exclude smb2.lease  # NOT-ADVERTISED: reason  does not apply to the dialect: a suite is not run, a subtest's result is not counted
```

Every entry is in exactly one of four categories:

| Category | Meaning | The reason gives |
|---|---|---|
| `NOT-ADVERTISED` | An optional feature the server does not provide and does not advertise (named streams, per-file access checks and security descriptor inheritance, extended attributes, short names, quotas, object IDs, resiliency, multichannel) | The spec text that makes the feature optional, and what the server advertises instead |
| `WINDOWS-SPECIFIC` | The test encodes Windows (or smbd) behavior that differs from the spec text the server follows | Both sides: the section the server follows and where Windows or smbd differ (often a Windows behavior note) |
| `SMBTORTURE-LIMITATION` | The client cannot exercise the server correctly: it hangs, crashes, or asserts a value the spec does not require | The evidence (source line, packet capture, or a Samba smbd control run) |
| `ENVIRONMENT` | The test needs something the harness does not provide | What is missing |

A spec violation in the server is never listed: it is fixed, with a compliance case at each affected dialect. The
check without Docker (`ComplianceDockerExpectedFailures`) fails on an entry without a category, and on a
`NOT-ADVERTISED` or `WINDOWS-SPECIFIC` entry that cites no `[MS-...]` section.

## Latest results

Run on Docker Desktop (Linux kernel 7.0.14-linuxkit, arm64) against `feat/cifs-compliance-2` 531799e, Samba 4.17.12 (Debian bookworm), with `eng/run-smbtorture.ps1 -Dialect <dialect>` for each dialect (the server runs with `--maximum-credits 8192 --allow-anonymous true`). The suites ran on c2dbad6; 531799e changes only the failed re-authentication path, and `smb2.notify` and `smb2.session` were run again on it. All five dialects were run again on `feat/cifs-hardening` 33dcdc8 with `-Dialect all`: the counts are the same except at 3.0.2, where `smb2.durable-open.lease` (which failed intermittently there) now passes.

### smbtorture

| Dialect | Results | Passed | Failed | Of those, hangs | Of those, client crashes | Skipped | Entries in expected-failures |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2.0.2 (`SMB2_02`) | 354 | 174 | 68 | 11 | 4 | 112 | 69 |
| 2.1 (`SMB2_10`) | 394 | 208 | 69 | 10 | 3 | 117 | 70 |
| 3.0 (`SMB3_00`) | 409 | 229 | 79 | 10 | 0 | 101 | 79 |
| 3.0.2 (`SMB3_02`) | 409 | 229 | 78 | 10 | 0 | 102 | 78 |
| 3.1.1 (`SMB3_11`) | 409 | 244 | 103 | 0 | 0 | 62 | 103 |

These are from `feat/cifs-secdesc` (security descriptors and server-side copy): `-Dialect all` for the list above, with
`smb2.acls` and `smb2.maximum_allowed` (15 results per dialect, all expected failures: per-file access checks) run on
their own and added in. `smb2.ioctl` was run again at every dialect after the FILE_EXECUTE change to the copy access
check and matched the files. At 2.0.2 that run also had `smb2.notify.rmdir3` hang (fixed since, see Intermittent
results) and one smbtorture client crash in `smb2.create.bench-path-contention-shared`, which did not recur when
`smb2.create` was run again.

Entries per category (failure entries, then `exclude` entries, which are all NOT-ADVERTISED):

| Dialect | NOT-ADVERTISED | WINDOWS-SPECIFIC | SMBTORTURE-LIMITATION | ENVIRONMENT | Excluded |
|---|---:|---:|---:|---:|---:|
| 2.0.2 | 34 | 15 | 15 | 2 | 3 |
| 2.1 | 35 | 18 | 13 | 3 | 1 |
| 3.0 | 38 | 25 | 11 | 5 | 0 |
| 3.0.2 | 38 | 24 | 11 | 5 | 0 |
| 3.1.1 | 71 | 26 | 1 | 5 | 0 |

2.0.2 runs fewer results because `smb2.lease` and `smb2.durable-v2-open` are excluded there, and 2.1 because `smb2.durable-v2-open` is. Skipped results are subtests smbtorture itself skips (a capability the server does not advertise, or a dialect the test needs). 3.1.1 lists more NOT-ADVERTISED entries because most `smb2.session.bind_negative_*` tests (multichannel) need 3.1.1 and are skipped below it, and the notify hangs (SMBTORTURE-LIMITATION) only happen below 3.1.1.

### smbclient

`eng/run-samba-interop.ps1 -Conformance` against the same tip:

| Dialect | plain | sign | seal |
|---|---|---|---|
| 2.0.2 | passed | passed | n/a (3.x only) |
| 2.1 | passed | passed | n/a (3.x only) |
| 3.0 | passed | passed | passed |
| 3.0.2 | passed | passed | passed |
| 3.1.1 | passed | passed | passed |

### mount.cifs

`eng/run-linux-cifs-interop.ps1 -Conformance` against the same tip:

| Dialect | plain | sign | seal |
|---|---|---|---|
| 2.0.2 | skipped (kernel) | skipped (kernel) | n/a (3.x only) |
| 2.1 | passed | passed | n/a (3.x only) |
| 3.0 | passed | passed | passed |
| 3.0.2 | passed | passed | passed |
| 3.1.1 | passed | passed | passed |

Kernel-refused lanes (reported as skipped, never as passed): 2.0.2 plain and sign, where Linux kernel 7.0.14-linuxkit
refused the mount before any SMB traffic ("CIFS: VFS: vers=2.0 mount not permitted when legacy dialects disabled").

The Touchstone Docker cases (`--tag docker` in the five `Compliance-SMB*` suites) gave the same results: 37 passed, 0
failed, 7 skipped (the five smbtorture cases without `OPENCIFS_SMBTORTURE_DOCKER=1`, and the two kernel-refused 2.0.2
mount lanes).

### Directory leases (Samba 4.22)

Samba 4.17 has no `smb2.dirlease`, so the directory lease suites run with smbtorture from Samba 4.22.11 (Debian
trixie): `eng/run-smbtorture.ps1 -Dialect SMB3_00,SMB3_02,SMB3_11 -Tests smb2.dirlease,smb2.lease -SambaRelease trixie`.
The same per-dialect expected-failures files apply; entries for subtests that Samba 4.17 does not have are reported
as listed but not run on bookworm. Run against `release/0.4.0` on 2026-12-25:

| Dialect | Suite | Results | Passed | Failed (all expected) | Skipped |
|---|---|---:|---:|---:|---:|
| 3.0 (`SMB3_00`) | `smb2.dirlease` | 18 | 13 | 5 | 0 |
| 3.0 (`SMB3_00`) | `smb2.lease` | 45 | 37 | 7 | 1 |
| 3.0.2 (`SMB3_02`) | `smb2.dirlease` | 18 | 13 | 5 | 0 |
| 3.0.2 (`SMB3_02`) | `smb2.lease` | 45 | 37 | 7 | 1 |
| 3.1.1 (`SMB3_11`) | `smb2.dirlease` | 18 | 13 | 5 | 0 |
| 3.1.1 (`SMB3_11`) | `smb2.lease` | 45 | 37 | 7 | 1 |

`smb2.lease.dynamic_share` skips (it needs a share the harness does not define). The `smb2.dirlease` expected
failures:

- `hardlink` (NOT-ADVERTISED): the in-memory share has no hard links.
- `oplocks` (SMBTORTURE-LIMITATION): the test loops past the end of its array of oplock levels and sends undefined
  RequestedOplockLevel values; the defined levels get no oplock on the directory, as the test expects.
- `overwrite` (SMBTORTURE-LIMITATION): the breaks are as the test expects; its cleanup closes a handle on the wrong
  tree, so the directory cannot be removed.
- `unlink_different_set_and_close`, `unlink_different_initial_and_close` (WINDOWS-SPECIFIC): [MS-FSA] 2.1.5.5 checks
  the parent's oplock with the open that closes last, and 2.1.4.12.2 exempts the lease whose key is that open's
  ParentOplockKey; the tests expect the lease of the open that requested the delete to break as well.

Of the `smb2.lease` subtests new in Samba 4.22, `rename_dir_openfile` (NTFS retries a directory rename after breaking
the handle leases of files open beneath it, [MS-FSA] 2.1.5.15.12 <186>) and `v2_rename_target_overwrite` (the spec
breaks the replaced target's lease to none, Windows to RW) are WINDOWS-SPECIFIC; `initial_delete_tdis`,
`initial_delete_logoff`, `initial_delete_disconnect`, `lease-epoch`, `v2_flags_breaking` and `v2_flags_parentkey`
pass. The other five `smb2.lease` failures are the entries the files already had.

Server changes these subtests check: directory lease breaks are sent after the response of the request that caused
them (`dirlease.rename` failed before this: it acknowledges a break the moment it arrives), a sharing conflict on a rename destination
directory breaks handle caching first (`dirlease.rename_dst_parent`), and a replacing rename breaks the target's
oplocks before it fails for the target's opens ([MS-FSA] 2.1.5.15.12).

### Server fixes found by these runs

Every failure these runs found that the spec text does not allow was fixed in the server, with a compliance case at each
affected dialect, instead of being listed:

- ECHO with SessionId 0 on a connection without a session (3.3.5.17 <406>): `smb2.connect.connect`, `session.two_logoff`.
- LOGOFF detaches durable opens instead of closing them (3.3.5.6, 3.3.7.1): `durable-open.reopen4`.
- A signed SESSION_SETUP for a session of another connection is verified with that session's key (3.3.5.2.4, 3.3.5.5
  step 4 <291>): `session.bind_negative_smb3to2s`, `bind_negative_smb3to2d`.
- "." and ".." path components ([MS-FSCC] 2.1.5.1): `notify.tree`.
- A read-handle lease break that keeps handle caching does not make the opener wait ([MS-FSA] 2.1.4.12):
  `lease.breaking4`.
- FILE_DELETE_ON_CLOSE survives detach and reconnect, and the durable scavenger deletes the file when it closes an
  expired open (3.3.6.2, [MS-FSA] 2.1.5.5): `durable-open.delete_on_close1`, `delete_on_close2`.
- `Sample.OpenCifsServer --maximum-credits`: `smb2.credits.*`.
- The DHnC reconnect response leaves out the optional DHnQ (3.3.5.9.7 <340>): `durable-open.reopen1a-lease`.
- DH2C with a zero or mismatched CreateGuid fails with STATUS_OBJECT_NAME_NOT_FOUND (3.3.5.9.12 step 2.1):
  `durable-v2-open.reopen2`.
- A DHnC may reclaim an open made durable with DH2Q (3.3.5.9.7 has no such check): `durable-v2-open.reopen2b`.
- A related CHANGE_NOTIFY after a failed request gets the ERROR body instead of a disconnect (2.2.2, 3.3.5.2.7.2):
  `compound.related8`.
- A durable lease open whose connection is lost during a handle break is closed (3.3.4.7):
  `durable-open.open2-lease` (intermittent before the fix).
- Session re-authentication (3.3.5.5): `session.reauth1`, `reauth2` (anonymous), `reauth6`.
- Also fixed on `feat/cifs-compliance-2` while these runs were in progress: durable reconnect name and order checks,
  AllocationSize, SMB2_CREATE_APP_INSTANCE_ID, related compound chains with CHANGE_NOTIFY (`related9`, `interim1`).

### Intermittent results

`smb2.durable-open.lease` failed intermittently at 3.0.2 (RH granted where the test expects RHW; 34 of 60 runs in two
loops on the tip above). The test drops the connection of a durable RHW-lease open and at once opens the file from a
second client with an RHW lease of its own. When the write break reached the open while or after it was detached, the
server kept RH, so the second client got RH. [MS-SMB2] 3.3.4.7 says otherwise: with no connection among the lease's
opens and none with the lease's ClientGuid, the notification cannot be sent, so Lease.Held becomes FALSE and the break
completes with NONE. The server now does that and releases the open, which cannot be reconnected without handle
caching (3.3.5.9.7). The test then passed 60 of 60 runs in a row at 3.0.2, and 50 of 50 at each of 2.1, 3.0 and 3.1.1.
`Durable-DetachedLeaseBreak` covers it.

`smb2.notify.rmdir3` hung now and then (about 1 in 100 runs at 2.0.2 locally, and at 2.0.2, 3.0 and 3.0.2 on the
0.3.0 CI run). The test sends CHANGE_NOTIFY on one connection and, without waiting for it, opens the directory on a
second connection, sets FileDispositionInformation and closes. When the CHANGE_NOTIFY reached the request loop after
the SET_INFO, the server registered it and let it wait, and smbtorture, which sets no timeout on it, waited forever.
[MS-SMB2] defines no order between requests on different connections (3.3.5.2), so the server must give the same
answer in either order: [MS-FSA] 2.1.5.11 completes a CHANGE_NOTIFY at once with STATUS_DELETE_PENDING when the open is
marked deleted (2.1.1.6, set when the directory is marked for deletion), which the server now checks when the request
arrives, under the same lock as the completion of pending notifications in 2.1.5.15.3. A final response queued that
way is also held until the CHANGE_NOTIFY's own interim response is written ([MS-SMB2] 3.3.4.2), so it cannot overtake
it. A build of the old server that sleeps 20 ms before dispatching each CHANGE_NOTIFY hung in every run (10 of 10 at
2.0.2, 3 of 3 at 3.1.1); the same delay added to the fixed server passed 100 of 100 runs at each of 2.0.2, 2.1, 3.0,
3.0.2 and 3.1.1, and so did the fixed server without it, with server and client each limited to one CPU.
`Server-ChangeNotifyDeletePending` covers it.

### Notify hangs below 3.1.1

On 2.0.2, 2.1, 3.0 and 3.0.2 most `smb2.notify` subtests hang (each is cut off and recorded as a failure,
`SMBTORTURE-LIMITATION`). This is the client, not the server: smbtorture 4.17 sets the CANCEL's MessageId to the
request's only when the signing algorithm is AES-128-GMAC or later, and to 0 otherwise
(`libcli/smb/smbXcli_base.c` lines 3319-3326), and it sends the CANCEL once (lines 2902-2938). [MS-SMB2] 3.3.5.16
finds the request a synchronous CANCEL targets by MessageId, so nothing is cancelled and the notify stays pending.

Packet evidence (tcpdump in the server's network namespace, decoded with tshark):

| Run | CHANGE_NOTIFY | CANCEL | Server |
|---|---|---|---|
| OpenCIFS, SMB2_10 `notify.dir` | MessageId 9, TreeId 1, SessionId 1 | Flags 0x00000000 (not async, unsigned, zero signature), MessageId 0, TreeId 0, SessionId 1, CreditCharge 0, sent 9 us after the notify | Interim STATUS_PENDING (Flags 0x3, MessageId 9, AsyncId 1), then nothing until the client is killed |
| OpenCIFS, SMB3_00 `notify.dir` | MessageId 14 | MessageId 0 | Same |
| OpenCIFS, SMB2_02 `notify.mask` | MessageId 8 | MessageId 0 | Same |
| OpenCIFS, SMB3_02 `notify.tcon` | MessageId 8 | MessageId 0 | Same |
| OpenCIFS, SMB3_11 `notify.dir` (AES-GMAC) | MessageId 13 | Flags 0x10 (signed), MessageId 13 | STATUS_PENDING, then STATUS_CANCELLED; the test passes |
| Samba smbd 4.17.12, SMB2_10 `notify.dir`, SMB2_02 `notify.mask`, SMB3_02 `notify.tcon` | as above | MessageId 0 | Hangs the same way |

The raw CANCEL header from the SMB2_10 run: `fe534d42 4000 0000 00000000 0c00 0000 00000000 00000000
0000000000000000 00000000 00000000 0100000000000000 0..0`, body `0400 0000`. The compliance case
`Cancel.SyncUnmatchedMessageIdLeavesNotifyPending` (every dialect) pins the server side: a synchronous CANCEL whose
MessageId matches no request gets no response, the notify stays pending, the connection stays usable, and a CANCEL
by the notify's AsyncId then completes it with STATUS_CANCELLED.
