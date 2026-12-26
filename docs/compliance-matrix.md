# Protocol compliance matrix

Generated from the compliance catalog in `src/Test.Shared/Compliance/Catalog` by the `Compliance-Inventory` suite (`OPENCIFS_WRITE_COMPLIANCE_MATRIX=1` rewrites it). Do not edit by hand.

Each entry is one requirement: an SMB2 command, a status a command returns for a condition the spec names, a feature, an FSCTL, an information class, a structure encoding, the transport, NTLM, Kerberos, or client behavior. **Implemented** entries and **Declined** entries (optional features answered with the exact status the spec names) must have a case in every suite they apply to; the `Compliance-Inventory.EveryImplementedEntryHasACase` case fails otherwise. **Not implemented** entries have no observable behavior to test and are listed for completeness.

## Coverage per suite

| Suite | Entries | Implemented | Declined | Not implemented | Covered |
|---|---:|---:|---:|---:|---:|
| Compliance-SMB2-0-2 | 368 | 339 | 29 | 0 | 368 |
| Compliance-SMB2-1 | 379 | 350 | 29 | 0 | 379 |
| Compliance-SMB3-0 | 419 | 387 | 31 | 1 | 418 |
| Compliance-SMB3-0-2 | 419 | 387 | 31 | 1 | 418 |
| Compliance-SMB3-1-1 | 433 | 399 | 33 | 1 | 432 |
| Compliance-NTLM | 30 | 30 | 0 | 0 | 30 |
| Compliance-Kerberos | 20 | 19 | 0 | 1 | 19 |
| Compliance-Transport | 12 | 9 | 1 | 2 | 10 |

## Commands

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `CMD.NEGOTIATE` | SMB2 NEGOTIATE | 2.2.3, 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `CMD.SESSION_SETUP` | SMB2 SESSION_SETUP | 2.2.5, 2.2.6, 3.3.5.5 | x | x | x | x | x |  | Implemented |
| `CMD.LOGOFF` | SMB2 LOGOFF | 2.2.7, 2.2.8, 3.3.5.6 | x | x | x | x | x |  | Implemented |
| `CMD.TREE_CONNECT` | SMB2 TREE_CONNECT | 2.2.9, 2.2.10, 3.3.5.7 | x | x | x | x | x |  | Implemented |
| `CMD.TREE_DISCONNECT` | SMB2 TREE_DISCONNECT | 2.2.11, 2.2.12, 3.3.5.8 | x | x | x | x | x |  | Implemented |
| `CMD.CREATE` | SMB2 CREATE | 2.2.13, 2.2.14, 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `CMD.CLOSE` | SMB2 CLOSE | 2.2.15, 2.2.16, 3.3.5.10 | x | x | x | x | x |  | Implemented |
| `CMD.FLUSH` | SMB2 FLUSH | 2.2.17, 2.2.18, 3.3.5.11 | x | x | x | x | x |  | Implemented |
| `CMD.READ` | SMB2 READ | 2.2.19, 2.2.20, 3.3.5.12 | x | x | x | x | x |  | Implemented |
| `CMD.WRITE` | SMB2 WRITE | 2.2.21, 2.2.22, 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `CMD.LOCK` | SMB2 LOCK | 2.2.26, 2.2.27, 3.3.5.14 | x | x | x | x | x |  | Implemented |
| `CMD.QUERY_DIRECTORY` | SMB2 QUERY_DIRECTORY | 2.2.33, 2.2.34, 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `CMD.CHANGE_NOTIFY` | SMB2 CHANGE_NOTIFY | 2.2.35, 2.2.36, 3.3.5.19 | x | x | x | x | x |  | Implemented |
| `CMD.ECHO` | SMB2 ECHO | 2.2.28, 2.2.29, 3.3.5.17 | x | x | x | x | x |  | Implemented |
| `CMD.CANCEL` | SMB2 CANCEL | 2.2.30, 3.3.5.16 | x | x | x | x | x |  | Implemented |
| `CMD.OPLOCK_BREAK` | SMB2 OPLOCK_BREAK notification, acknowledgment and response | 2.2.23, 2.2.24, 2.2.25, 3.3.5.22 | x | x | x | x | x |  | Implemented |
| `CMD.IOCTL` | SMB2 IOCTL | 2.2.31, 2.2.32, 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `CMD.QUERY_INFO` | SMB2 QUERY_INFO | 2.2.37, 2.2.38, 3.3.5.20 | x | x | x | x | x |  | Implemented |
| `CMD.SET_INFO` | SMB2 SET_INFO | 2.2.39, 2.2.40, 3.3.5.21 | x | x | x | x | x |  | Implemented |

## Status codes

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `STATUS.NEGOTIATE.INVALID_PARAMETER` | NEGOTIATE DialectCount 0: STATUS_INVALID_PARAMETER | 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `STATUS.NEGOTIATE.NOT_SUPPORTED` | NEGOTIATE without a common dialect: STATUS_NOT_SUPPORTED | 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `STATUS.NEGOTIATE.SIGNED` | Signed NEGOTIATE: STATUS_INVALID_PARAMETER | 3.3.5.2.4 | x | x | x | x | x |  | Implemented |
| `STATUS.SESSION_SETUP.LOGON_FAILURE` | Wrong password: STATUS_LOGON_FAILURE | 3.3.5.5.3 | x | x | x | x | x |  | Implemented |
| `STATUS.SESSION_SETUP.USER_SESSION_DELETED` | Unknown SessionId: STATUS_USER_SESSION_DELETED | 3.3.5.5 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.SESSION_SETUP` | SESSION_SETUP StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.LOGOFF.USER_SESSION_DELETED` | LOGOFF of an unknown session: STATUS_USER_SESSION_DELETED | 3.3.5.2.9, 3.3.5.6 | x | x | x | x | x |  | Implemented |
| `STATUS.SESSION.USER_SESSION_DELETED` | Session verification: STATUS_USER_SESSION_DELETED | 3.3.5.2.9 | x | x | x | x | x |  | Implemented |
| `STATUS.TREE_CONNECT.BAD_NETWORK_NAME` | Unknown share: STATUS_BAD_NETWORK_NAME | 3.3.5.7 | x | x | x | x | x |  | Implemented |
| `STATUS.TREE_CONNECT.INVALID_PARAMETER` | Malformed path: STATUS_INVALID_PARAMETER | 2.2.9, 3.3.5.7 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.TREE_CONNECT` | TREE_CONNECT StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.TREE_DISCONNECT.NETWORK_NAME_DELETED` | TREE_DISCONNECT of an unknown tree: STATUS_NETWORK_NAME_DELETED | 3.3.5.2.11, 3.3.5.8 | x | x | x | x | x |  | Implemented |
| `STATUS.TREE.NETWORK_NAME_DELETED` | Tree verification: STATUS_NETWORK_NAME_DELETED | 3.3.5.2.11 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.OBJECT_NAME_NOT_FOUND` | Open of a missing file: STATUS_OBJECT_NAME_NOT_FOUND | [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.OBJECT_PATH_NOT_FOUND` | Missing parent directory: STATUS_OBJECT_PATH_NOT_FOUND | [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.OBJECT_NAME_COLLISION` | FILE_CREATE of an existing file: STATUS_OBJECT_NAME_COLLISION | [MS-FSA] 2.1.5.1.2 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.NOT_A_DIRECTORY` | FILE_DIRECTORY_FILE on a file: STATUS_NOT_A_DIRECTORY | [MS-FSA] 2.1.5.1.2.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.FILE_IS_A_DIRECTORY` | FILE_NON_DIRECTORY_FILE on a directory: STATUS_FILE_IS_A_DIRECTORY | [MS-FSA] 2.1.5.1.2.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.SHARING_VIOLATION` | Conflicting ShareAccess: STATUS_SHARING_VIOLATION | [MS-FSA] 2.1.5.1.2.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.INVALID_PARAMETER` | Invalid option and disposition combinations: STATUS_INVALID_PARAMETER | 3.3.5.9, [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.ACCESS_DENIED` | DesiredAccess 0 or reserved bits: STATUS_ACCESS_DENIED | [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.NAME_LENGTH` | NameOffset or NameLength out of range: STATUS_INVALID_PARAMETER | 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.CONTEXT_INVALID` | Create context NameLength below 4: STATUS_INVALID_PARAMETER | 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `STATUS.CREATE.DIRECTORY_NOT_EMPTY` | Delete-on-close of a non-empty directory: STATUS_DIRECTORY_NOT_EMPTY | [MS-FSA] 2.1.5.4 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.CREATE` | CREATE StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.CLOSE.FILE_CLOSED` | CLOSE of an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.10 | x | x | x | x | x |  | Implemented |
| `STATUS.FILE_ID.PERSISTENT_MISMATCH` | FileId.Persistent mismatch: STATUS_FILE_CLOSED | 3.3.5.10 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.CLOSE` | CLOSE StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.FLUSH.FILE_CLOSED` | FLUSH of an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.11 | x | x | x | x | x |  | Implemented |
| `STATUS.FLUSH.ACCESS_DENIED` | FLUSH without write access: STATUS_ACCESS_DENIED | 3.3.5.11 | x | x | x | x | x |  | Implemented |
| `STATUS.READ.END_OF_FILE` | READ at end of file or below MinimumCount: STATUS_END_OF_FILE | 3.3.5.12 | x | x | x | x | x |  | Implemented |
| `STATUS.READ.ACCESS_DENIED` | READ without FILE_READ_DATA: STATUS_ACCESS_DENIED | 3.3.5.12 | x | x | x | x | x |  | Implemented |
| `STATUS.READ.FILE_CLOSED` | READ of an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.12 | x | x | x | x | x |  | Implemented |
| `STATUS.READ.INVALID_PARAMETER` | READ Length above MaxReadSize: STATUS_INVALID_PARAMETER | 3.3.5.12 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.READ` | READ StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.WRITE.ACCESS_DENIED` | WRITE without write access: STATUS_ACCESS_DENIED | 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `STATUS.WRITE.FILE_CLOSED` | WRITE to an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `STATUS.WRITE.INVALID_PARAMETER` | WRITE DataOffset above 0x100 or short data: STATUS_INVALID_PARAMETER | 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `STATUS.WRITE.MAX_WRITE_SIZE` | WRITE Length above MaxWriteSize: STATUS_INVALID_PARAMETER | 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `STATUS.WRITE.WRITE_THROUGH_WITHOUT_BUFFERING` | SMB2_WRITEFLAG_WRITE_THROUGH on an open without FILE_NO_INTERMEDIATE_BUFFERING: STATUS_INVALID_PARAMETER | 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.WRITE` | WRITE StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.LOCK.LOCK_NOT_GRANTED` | Conflicting FAIL_IMMEDIATELY lock: STATUS_LOCK_NOT_GRANTED | 3.3.5.14.2 | x | x | x | x | x |  | Implemented |
| `STATUS.LOCK.FILE_LOCK_CONFLICT` | READ or WRITE in a locked range: STATUS_FILE_LOCK_CONFLICT | [MS-FSA] 2.1.4.10 | x | x | x | x | x |  | Implemented |
| `STATUS.LOCK.RANGE_NOT_LOCKED` | Unlock of an unlocked range: STATUS_RANGE_NOT_LOCKED | 3.3.5.14.1 | x | x | x | x | x |  | Implemented |
| `STATUS.LOCK.INVALID_PARAMETER` | Invalid lock flag combinations: STATUS_INVALID_PARAMETER | 2.2.26.1, 3.3.5.14 | x | x | x | x | x |  | Implemented |
| `STATUS.LOCK.FILE_CLOSED` | LOCK of an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.14 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.LOCK` | LOCK with LockCount 0: STATUS_INVALID_PARAMETER | 2.2.26 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.NO_SUCH_FILE` | No match on the first query: STATUS_NO_SUCH_FILE | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.INVALID_INFO_CLASS` | Class not listed: STATUS_INVALID_INFO_CLASS | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.INVALID_PARAMETER` | QUERY_DIRECTORY on a file: STATUS_INVALID_PARAMETER | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.ACCESS_DENIED` | Without FILE_LIST_DIRECTORY: STATUS_ACCESS_DENIED | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.FILE_CLOSED` | Unknown FileId: STATUS_FILE_CLOSED | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_DIRECTORY.MAX_TRANSACT` | OutputBufferLength above MaxTransactSize: STATUS_INVALID_PARAMETER | 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.QUERY_DIRECTORY` | QUERY_DIRECTORY StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.CHANGE_NOTIFY.INVALID_PARAMETER` | CHANGE_NOTIFY on a file: STATUS_INVALID_PARAMETER | 3.3.5.19 | x | x | x | x | x |  | Implemented |
| `STATUS.CHANGE_NOTIFY.FILE_CLOSED` | CHANGE_NOTIFY on an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.19 | x | x | x | x | x |  | Implemented |
| `STATUS.CHANGE_NOTIFY.ACCESS_DENIED` | CHANGE_NOTIFY without FILE_LIST_DIRECTORY: STATUS_ACCESS_DENIED | 3.3.5.19 | x | x | x | x | x |  | Implemented |
| `STATUS.CHANGE_NOTIFY.CANCELLED` | CANCEL of a pending CHANGE_NOTIFY: STATUS_CANCELLED | 3.3.5.16 | x | x | x | x | x |  | Implemented |
| `STATUS.CHANGE_NOTIFY.NOTIFY_CLEANUP` | CLOSE with a pending CHANGE_NOTIFY: STATUS_NOTIFY_CLEANUP | 3.3.5.10 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.ECHO` | ECHO StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.CANCEL.CANCELLED` | A canceled request completes with STATUS_CANCELLED | 3.3.5.16 | x | x | x | x | x |  | Implemented |
| `STATUS.SEQUENCE.REUSED` | A reused MessageId terminates the connection | 3.3.1.1, 3.3.5.2.3 | x | x | x | x | x |  | Implemented |
| `STATUS.SEQUENCE.OUTSIDE_WINDOW` | A MessageId beyond the window terminates the connection | 3.3.5.2.3 | x | x | x | x | x |  | Implemented |
| `STATUS.MESSAGE.UNKNOWN_COMMAND` | An undefined Command code disconnects without a response | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.MESSAGE.SHORT` | A message shorter than the SMB2 header disconnects | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.COMPOUND.INVALID_HANDLE` | A related operation without a FileId to inherit: STATUS_INVALID_HANDLE | 3.3.5.2.7.2 | x | x | x | x | x |  | Implemented |
| `STATUS.CREDIT_CHARGE.INVALID_PARAMETER` | CreditCharge below the 3.1.5.2 charge: STATUS_INVALID_PARAMETER | 3.3.5.2.5 | - | x | x | x | x |  | Implemented |
| `STATUS.OPLOCK_BREAK.INVALID_DEVICE_STATE` | Acknowledgment without a break: STATUS_INVALID_DEVICE_STATE | 3.3.5.22.1 | x | x | x | x | x |  | Implemented |
| `STATUS.OPLOCK_BREAK.FILE_CLOSED` | Acknowledgment for an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.22.1 | x | x | x | x | x |  | Implemented |
| `STATUS.OPLOCK_BREAK.INVALID_OPLOCK_PROTOCOL` | Acknowledgment to a level the break does not allow: STATUS_INVALID_OPLOCK_PROTOCOL | 3.3.5.22.1 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.OPLOCK_BREAK` | OPLOCK_BREAK StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6, 3.3.5.22 | x | x | x | x | x |  | Implemented |
| `STATUS.LEASE_BREAK.OBJECT_NAME_NOT_FOUND` | Lease acknowledgment for an unknown lease: STATUS_OBJECT_NAME_NOT_FOUND | 3.3.5.22.2 | - | x | x | x | x |  | Implemented |
| `STATUS.LEASE_BREAK.UNSUCCESSFUL` | Lease acknowledgment without a break: STATUS_UNSUCCESSFUL | 3.3.5.22.2 | - | x | x | x | x |  | Implemented |
| `STATUS.CREATE.DURABLE_CONFLICT` | DH2Q with DHnQ: STATUS_INVALID_PARAMETER | 3.3.5.9.10 | - | - | x | x | x |  | Implemented |
| `STATUS.SIGNING.ACCESS_DENIED` | Signature verification failure: STATUS_ACCESS_DENIED | 3.3.5.2.4 | x | x | x | x | x |  | Implemented |
| `STATUS.SIGNING.UNSIGNED` | Unsigned request when Session.SigningRequired: STATUS_ACCESS_DENIED | 3.3.5.2.4 | x | x | x | x | x |  | Implemented |
| `STATUS.SIGNING.USER_SESSION_DELETED` | Signed request for an unknown session: STATUS_USER_SESSION_DELETED | 3.3.5.2.4 | x | x | x | x | x |  | Implemented |
| `STATUS.ENCRYPTION.ACCESS_DENIED` | Unencrypted request on an encrypted session: STATUS_ACCESS_DENIED | 3.3.5.2.9 | - | - | x | x | x |  | Implemented |
| `STATUS.IOCTL.NOT_FSCTL` | Flags other than SMB2_0_IOCTL_IS_FSCTL: STATUS_NOT_SUPPORTED | 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `STATUS.IOCTL.WILDCARD_FILE_ID` | Connection-scoped FSCTLs on a real FileId: STATUS_INVALID_PARAMETER | 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `STATUS.IOCTL.FILE_CLOSED` | FSCTL on an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `STATUS.IOCTL.INVALID_PARAMETER` | Buffer sizes above MaxTransactSize and bad InputOffset: STATUS_INVALID_PARAMETER | 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.IOCTL` | IOCTL StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.IOCTL.UNKNOWN_FSCTL` | An undefined FSCTL: STATUS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_REQUEST | 3.3.5.15 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.INVALID_INFO_CLASS` | QUERY_INFO class not listed: STATUS_INVALID_INFO_CLASS or STATUS_NOT_SUPPORTED | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.FS_INVALID_INFO_CLASS` | QUERY_INFO undocumented FS class: STATUS_INVALID_INFO_CLASS | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.INFO_LENGTH_MISMATCH` | OutputBufferLength below the fixed part: STATUS_INFO_LENGTH_MISMATCH with the dialect error data | 3.3.5.20.1, 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.ACCESS_DENIED` | Attribute classes without FILE_READ_ATTRIBUTES: STATUS_ACCESS_DENIED | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.QUOTA_INPUT` | Quota query InputBufferLength mismatch: STATUS_INVALID_PARAMETER | 3.3.5.20 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.FILE_CLOSED` | QUERY_INFO on an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.20 | x | x | x | x | x |  | Implemented |
| `STATUS.QUERY_INFO.MAX_TRANSACT` | OutputBufferLength above MaxTransactSize: STATUS_INVALID_PARAMETER | 3.3.5.20 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.QUERY_INFO` | QUERY_INFO StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `STATUS.SET_INFO.RENAME` | Rename collisions, RootDirectory, short buffer and DELETE access | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `STATUS.SET_INFO.ACCESS_DENIED` | SET_INFO without the named access: STATUS_ACCESS_DENIED | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `STATUS.SET_INFO.INVALID_INFO_CLASS` | SET_INFO undocumented or query-only class: STATUS_INVALID_INFO_CLASS | 3.3.5.21.1, 3.3.5.21.2 | x | x | x | x | x |  | Implemented |
| `STATUS.SET_INFO.FILE_CLOSED` | SET_INFO on an unknown FileId: STATUS_FILE_CLOSED | 3.3.5.21 | x | x | x | x | x |  | Implemented |
| `STATUS.SET_INFO.INVALID_PARAMETER` | SET_INFO BufferLength 0: STATUS_INVALID_PARAMETER | 3.3.5.21 | x | x | x | x | x |  | Implemented |
| `STATUS.STRUCTURE_SIZE.SET_INFO` | SET_INFO StructureSize: STATUS_INVALID_PARAMETER | 3.3.5.2.6 | x | x | x | x | x |  | Implemented |
| `SECURITY.QUERY.BUFFER_TOO_SMALL` | Security query that does not fit: STATUS_BUFFER_TOO_SMALL with the required size (error context on 3.1.1, 4 bytes below) | 3.3.5.20.3, 2.2.2 | x | x | x | x | x |  | Implemented |
| `SECURITY.QUERY.ACCESS` | Security query without READ_CONTROL or ACCESS_SYSTEM_SECURITY: STATUS_ACCESS_DENIED | 3.3.5.20.3 | x | x | x | x | x |  | Implemented |
| `SECURITY.SET.ACCESS` | Security set without WRITE_DAC, WRITE_OWNER or ACCESS_SYSTEM_SECURITY: STATUS_ACCESS_DENIED | 3.3.5.21.3 | x | x | x | x | x |  | Implemented |
| `SECURITY.SET.INVALID` | Security set with a malformed self-relative descriptor: STATUS_INVALID_SECURITY_DESCR | [MS-FSA] 2.1.5.17, [MS-DTYP] 2.4.6 | x | x | x | x | x |  | Implemented |
| `SECURITY.NO_STORE.QUERY` | Security query on a store without security: STATUS_INVALID_DEVICE_REQUEST | [MS-FSA] 2.1.5.14 | x | x | x | x | x |  | Implemented |
| `SECURITY.NO_STORE.SET` | Security set on a store without security: STATUS_INVALID_DEVICE_REQUEST | [MS-FSA] 2.1.5.17 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.RESUME_KEY.MAX_OUTPUT` | FSCTL_SRV_REQUEST_RESUME_KEY with MaxOutputResponse below 32: STATUS_INVALID_PARAMETER | 3.3.5.15.5 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.ACCESS` | Server-side copy without FILE_READ_DATA on the source, write access on the destination, or (FSCTL_SRV_COPYCHUNK) FILE_READ_DATA on the destination: STATUS_ACCESS_DENIED | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.INVALID_PARAMETER` | Server-side copy beyond the limits or with a short input: STATUS_INVALID_PARAMETER with the server's limits | 3.3.5.15.6, 3.3.5.15.6.2 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.MAX_OUTPUT` | Server-side copy with MaxOutputResponse below 12: STATUS_INVALID_PARAMETER | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.UNKNOWN_KEY` | Server-side copy with a SourceKey no open has: STATUS_OBJECT_NAME_NOT_FOUND | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.OTHER_SESSION` | Server-side copy from an open of another session: STATUS_OBJECT_NAME_NOT_FOUND | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.LOCK_CONFLICT` | Server-side copy that conflicts with a byte-range lock: STATUS_FILE_LOCK_CONFLICT before anything is copied | 3.3.5.15.6, 3.3.5.15.6.1 | x | x | x | x | x |  | Implemented |
| `AUDIT.QUERY_INFO.DOCUMENTED_UNLISTED` | QUERY_INFO class documented for query in [MS-FSCC] 2.4 and not in 2.2.37: STATUS_NOT_SUPPORTED | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `AUDIT.QUERY_INFO.USAGE_MISMATCH` | QUERY_INFO class that is set-only, LOCAL or undocumented: STATUS_INVALID_INFO_CLASS | 3.3.5.20.1, [MS-FSCC] 2.4 | x | x | x | x | x |  | Implemented |
| `AUDIT.QUERY_INFO.FULL_EA` | QUERY_INFO FileFullEaInformation with an EA list on a store without EAs: STATUS_NOT_SUPPORTED | 2.2.37, 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `AUDIT.SET_INFO.LINK` | SET_INFO FileLinkInformation on a store without hard links: STATUS_NOT_SUPPORTED | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `AUDIT.SET_INFO.SHORT_NAME` | SET_INFO FileShortNameInformation: DELETE, then STATUS_NOT_SUPPORTED | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `AUDIT.SET_INFO.FULL_EA` | SET_INFO FileFullEaInformation: FILE_WRITE_EA, STATUS_EA_LIST_INCONSISTENT on a store with security, then STATUS_NOT_SUPPORTED | 3.3.5.21.1, [MS-FSCC] 2.4.15 | x | x | x | x | x |  | Implemented |
| `AUDIT.IOCTL.FILE_SYSTEM_FSCTL` | File system FSCTL the object store does not implement: STATUS_INVALID_DEVICE_REQUEST | 3.3.5.15, [MS-FSA] 2.1.5.10 | x | x | x | x | x |  | Implemented |
| `AUDIT.IOCTL.SERVER_FSCTL` | Server, network, pipe or undefined FSCTL the server does not support, and an IOCTL: STATUS_NOT_SUPPORTED | 3.3.5.15, 3.3.5.15.8 | x | x | x | x | x |  | Implemented |
| `AUDIT.IOCTL.PASS_THROUGH_CHECKS` | FSCTL_FILE_LEVEL_TRIM, FSCTL_DUPLICATE_EXTENTS_TO_FILE and FSCTL_MARK_HANDLE checks before the object store | 3.3.5.15.14, 3.3.5.15.17, 3.3.5.15.19 | x | x | x | x | x |  | Implemented |

## Features

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `FEAT.NEGOTIATE.SECURITY_MODE` | SecurityMode reflects RequireMessageSigning | 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.NEGOTIATE.GREATEST_COMMON` | Greatest common dialect is selected | 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.NEGOTIATE.SECOND_NEGOTIATE` | A second NEGOTIATE disconnects | 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CONNECTION_STATE` | Requests before NEGOTIATE disconnect | 3.3.5.2.2 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.DFS` | SMB2_GLOBAL_CAP_DFS only with a DFS namespace | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.LEASING` | SMB2_GLOBAL_CAP_LEASING from SMB 2.1 | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.LARGE_MTU` | SMB2_GLOBAL_CAP_LARGE_MTU when multi-credit | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.MULTI_CHANNEL` | SMB2_GLOBAL_CAP_MULTI_CHANNEL clear | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Declined: The server is not multichannel capable. |
| `FEAT.CAP.PERSISTENT_HANDLES` | SMB2_GLOBAL_CAP_PERSISTENT_HANDLES clear | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Declined: The server has no persistent handles. |
| `FEAT.CAP.DIRECTORY_LEASING` | SMB2_GLOBAL_CAP_DIRECTORY_LEASING on 3.x when the client sets it | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.ENCRYPTION` | SMB2_GLOBAL_CAP_ENCRYPTION only for 3.0 and 3.0.2 | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CAP.NOTIFICATIONS` | SMB2_GLOBAL_CAP_NOTIFICATIONS clear | 2.2.4, 3.3.5.4 | x | x | x | x | x |  | Declined: The server sends no SERVER_TO_CLIENT_NOTIFICATION. |
| `FEAT.SESSION.REAUTH` | Reauthentication of a valid session | 3.3.5.5, 3.3.5.5.2, 3.3.5.5.3 | x | x | x | x | x |  | Implemented: The server has no session expiry, so Session.State Expired (3.3.5.5 step 5) never occurs; the session stays Valid during the exchange and keeps its keys and security context. |
| `FEAT.MULTICHANNEL` | Session binding: STATUS_REQUEST_NOT_ACCEPTED | 3.3.5.5 | x | x | x | x | x |  | Declined: IsMultiChannelCapable is FALSE. |
| `FEAT.TREE.IPC` | IPC$ is SMB2_SHARE_TYPE_PIPE | 3.3.5.7 | x | x | x | x | x |  | Implemented |
| `FEAT.TREE.SMB311_SIGNED_TREE_CONNECT` | 3.1.1 unsigned TREE_CONNECT disconnects | 3.3.5.7 | - | - | - | - | x |  | Implemented |
| `FEAT.CREATE.DISPOSITIONS` | CreateDisposition and CreateAction for every disposition | 2.2.13, 2.2.14, 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `FEAT.CREATE.DELETE_ON_CLOSE` | FILE_DELETE_ON_CLOSE deletes on the last close | 2.2.13, [MS-FSA] 2.1.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.CREATE.MXAC` | SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST | 2.2.13.2.5, 3.3.5.9.5 | x | x | x | x | x |  | Implemented |
| `FEAT.CREATE.QFID` | SMB2_CREATE_QUERY_ON_DISK_ID | 2.2.13.2.9, 3.3.5.9.9 | x | x | x | x | x |  | Implemented |
| `FEAT.CREATE.ALSI` | SMB2_CREATE_ALLOCATION_SIZE | 2.2.13.2.6, 3.3.5.9.3 | x | x | x | x | x |  | Implemented |
| `FEAT.CREATE.TWRP` | SMB2_CREATE_TIMEWARP_TOKEN for an unknown snapshot | 2.2.13.2.7, 3.3.5.9.4 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.OPEN` | SMB2_CREATE_TIMEWARP_TOKEN opens the version of a file in a snapshot, without a response context | 2.2.13.2.7, 2.2.14.2.8, 3.3.5.9.4 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.DIRECTORY` | A directory opened in a snapshot lists its entries as they were | 3.3.5.9.4, 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.MISSING` | A missing snapshot or name: STATUS_OBJECT_NAME_NOT_FOUND; a missing parent in a snapshot: STATUS_OBJECT_PATH_NOT_FOUND | 3.3.5.9.4, [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.MALFORMED` | SMB2_CREATE_TIMEWARP_TOKEN data that is not 8 bytes: STATUS_INVALID_PARAMETER | 2.2.13.2.7, 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.READ_ONLY_CREATE` | A CREATE that would change a snapshot: STATUS_MEDIA_WRITE_PROTECTED, or STATUS_CANNOT_DELETE for FILE_DELETE_ON_CLOSE | [MS-FSA] 2.1.5.1, 2.1.5.1.2.1 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.READ_ONLY_OPEN` | WRITE, FLUSH, SET_INFO and server-side copy to an open of a version: STATUS_MEDIA_WRITE_PROTECTED | [MS-FSA] 2.1.5.4, 2.1.5.7, 2.1.5.15 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.MAXIMAL_ACCESS` | MAXIMUM_ALLOWED and MxAc give no FILE_WRITE_DATA, FILE_APPEND_DATA or FILE_DELETE_CHILD on a version | 3.3.5.9.5, [MS-FSA] 2.1.5.1.2.1 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.STATE` | Share modes, locks, oplocks and notifications of a version are apart from the live file's and other versions' | 3.3.5.9.4, [MS-FSA] 2.1.1.3 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.LEASE` | A lease on a version is apart from the live file: one lease key for both is STATUS_INVALID_PARAMETER | 3.3.5.9.8, 3.3.5.9.11 | - | x | x | x | x |  | Implemented |
| `FEAT.TWRP.DURABLE` | A durable open of a version is reconnected as the version | 3.3.5.9.7, 3.3.5.9.12 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.RESTORE` | A version is the source of a server-side copy to the live file | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `FEAT.TWRP.CAPABILITY` | Without SupportsPreviousVersions no snapshot exists | 3.3.5.9.4 | x | x | x | x | x |  | Implemented |
| `FEAT.WRITE.WRITE_THROUGH_FLUSH` | A WRITE on an open whose CreateOptions carry FILE_WRITE_THROUGH or FILE_NO_INTERMEDIATE_BUFFERING, or with SMB2_WRITEFLAG_WRITE_THROUGH or WRITE_UNBUFFERED where accepted, reaches stable storage before it completes ([MS-FSA] 2.1.5.1, 2.1.5.4) | 2.2.13, 2.2.21, 3.3.5.13 | x | x | x | x | x |  | Implemented |
| `FEAT.RDMA_CHANNEL` | READ and WRITE RDMA channels on TCP: STATUS_INVALID_PARAMETER | 3.3.5.12, 3.3.5.13 | - | - | x | x | x |  | Declined: The server has no RDMA transport. |
| `FEAT.LOCK.RELEASE_ON_CLOSE` | CLOSE releases byte-range locks | [MS-FSA] 2.1.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.LOCK.SEQUENCE` | Lock sequence verification for resilient, durable or multichannel opens | 3.3.5.14 | - | x | x | x | x |  | Implemented |
| `FEAT.QUERY_DIRECTORY.FLAGS` | RESTART_SCANS, RETURN_SINGLE_ENTRY and REOPEN | 2.2.33, 3.3.5.18 | x | x | x | x | x |  | Implemented |
| `FEAT.ASYNC` | Interim STATUS_PENDING responses with AsyncId, credits on the interim | 3.3.4.2, 3.3.4.1.2 | x | x | x | x | x |  | Implemented |
| `FEAT.CREDITS` | Credits granted on NEGOTIATE and for nonzero CreditRequest; never zero | 3.3.1.2, 3.3.4.1.2 | x | x | x | x | x |  | Implemented |
| `FEAT.SEQUENCE_WINDOW` | Out-of-order MessageIds within the window | 3.3.1.1 | x | x | x | x | x |  | Implemented |
| `FEAT.COMPOUND.UNRELATED` | Compounded unrelated requests | 3.3.5.2.7.1 | x | x | x | x | x |  | Implemented |
| `FEAT.COMPOUND.RELATED` | Compounded related requests and compounded responses | 3.3.5.2.7.2, 3.3.4.1.3 | x | x | x | x | x |  | Implemented |
| `FEAT.COMPOUND.RELATED_ERROR` | A failed related CREATE fails the dependent operations with its status | 3.3.5.2.7.2 | x | x | x | x | x |  | Implemented |
| `FEAT.MULTI_CREDIT` | Multi-credit requests consume CreditCharge MessageIds | 3.3.5.2.3, 3.3.5.2.5 | - | x | x | x | x |  | Implemented |
| `FEAT.MULTI_CREDIT.SMB2002` | CreditCharge is reserved and ignored on 2.0.2 | 2.2.1 | x | - | - | - | - |  | Implemented |
| `FEAT.OPLOCK` | Oplock grant on CREATE | 2.2.14, 3.3.5.9 | x | x | x | x | x |  | Implemented |
| `FEAT.OPLOCK.BREAK` | Oplock break notification and acknowledgment | 3.3.4.6, 3.3.5.22.1 | x | x | x | x | x |  | Implemented |
| `FEAT.DURABLE.V1` | SMB2_CREATE_DURABLE_HANDLE_REQUEST | 2.2.13.2.3, 2.2.14.2.3, 3.3.5.9.6 | x | x | x | x | x |  | Implemented |
| `FEAT.DURABLE.V1_RECONNECT` | SMB2_CREATE_DURABLE_HANDLE_RECONNECT | 2.2.13.2.4, 3.3.5.9.7 | x | x | x | x | x |  | Implemented |
| `FEAT.LEASE.NOT_ON_2002` | A lease request on 2.0.2 is not granted | 2.2.13.2.8, 3.3.5.9.8 | x | - | - | - | - |  | Implemented |
| `FEAT.LEASE.V1` | SMB2_CREATE_REQUEST_LEASE | 2.2.13.2.8, 2.2.14.2.10, 3.3.5.9.8 | - | x | - | - | - |  | Implemented |
| `FEAT.LEASE.V2` | SMB2_CREATE_REQUEST_LEASE_V2 | 2.2.13.2.10, 2.2.14.2.11, 3.3.5.9.11 | - | - | x | x | x |  | Implemented |
| `FEAT.LEASE.BREAK` | Lease break notification and acknowledgment | 3.3.4.7, 3.3.5.22.2 | - | x | x | x | x |  | Implemented |
| `FEAT.DURABLE.V2` | SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 | 2.2.13.2.11, 2.2.14.2.12, 3.3.5.9.10 | - | - | x | x | x |  | Implemented |
| `FEAT.DURABLE.V2_RECONNECT` | SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 | 2.2.13.2.12, 3.3.5.9.12 | - | - | x | x | x |  | Implemented |
| `FEAT.DURABLE.V2_NOT_BELOW_30` | SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 below 3.0 is not granted | 2.2.13.2.11, 3.3.5.9.10 | x | x | - | - | - |  | Implemented |
| `FEAT.PERSISTENT` | SMB2_DHANDLE_FLAG_PERSISTENT | 3.3.5.9.10 | - | - | x | x | x |  | Declined: No continuously available shares: the flag is never granted. |
| `FEAT.CREATE.APP_INSTANCE` | SMB2_CREATE_APP_INSTANCE_ID and VERSION | 3.3.5.9.13 | - | - | x | x | x |  | Implemented |
| `FEAT.CREATE.SVHDX` | SVHDX_OPEN_DEVICE_CONTEXT | 3.3.5.9.14 | - | - | n/i | n/i | n/i |  | Not implemented: IsSharedVHDSupported is FALSE; the context is ignored. |
| `FEAT.DIRLEASE.NOT_BELOW_30` | No directory lease below SMB 3.0 | 3.3.5.4, 3.3.5.9.8 | x | x | - | - | - |  | Implemented |
| `FEAT.DIRLEASE.CLIENT_CAP` | No directory leasing when the client does not set SMB2_GLOBAL_CAP_DIRECTORY_LEASING | 3.3.5.4 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.GRANT` | V2 directory lease: R or RH, never W | 3.3.5.9.11; [MS-FSA] 2.1.5.17 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.V1` | V1 directory lease at 3.x: R or RH, never W | 3.3.5.9.8; [MS-FSA] 2.1.5.17 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.NO_OPLOCK` | No oplock on a directory | 3.3.5.9; [MS-FSA] 2.1.5.17 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.NO_DURABLE` | DHnQ and DH2Q with a directory lease are ignored | 3.3.5.9.6, 3.3.5.9.10 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.CREATE` | Creating an entry breaks the directory lease to none | 3.3.4.7; [MS-FSA] 2.1.5.1.1, 2.1.4.12 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.NO_WAIT` | A directory lease break does not make the operation wait | [MS-FSA] 2.1.4.12 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.READ` | A read-only directory lease breaks without an acknowledgment | 3.3.4.7, 3.3.5.22.2 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.NO_BREAK` | Opening and reading an entry does not break the directory lease | [MS-FSA] 2.1.5.1.2, 2.1.5.3, 2.1.5.5 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.DELETE` | Deleting an entry breaks the directory lease at the final close | [MS-FSA] 2.1.5.5 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.RENAME` | A rename breaks the source and the destination directory leases | [MS-FSA] 2.1.5.15.12 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.SIZE` | End-of-file and allocation changes break the directory lease | [MS-FSA] 2.1.5.15.1, 2.1.5.15.5 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.BASIC` | Attribute changes and explicit times break the directory lease | [MS-FSA] 2.1.5.15.2 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.OVERWRITE` | An overwriting open breaks the directory lease | [MS-FSA] 2.1.5.1.2 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.CLOSE_AFTER_WRITE` | Closing an open that wrote breaks the directory lease | [MS-FSA] 2.1.5.5, 2.1.4.19 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.PARENT_KEY` | A change through an open with the directory's lease key as ParentLeaseKey does not break it | 3.3.5.9.11; [MS-FSA] 2.1.4.12.2 | - | - | x | x | x |  | Implemented |
| `FEAT.DIRLEASE.BREAK.SHARING` | A sharing conflict on the directory breaks handle caching first | [MS-FSA] 2.1.5.1.2, 2.1.4.12 | - | - | x | x | x |  | Implemented |
| `FEAT.RENAME.TARGET_BREAK` | A replacing rename breaks the target's oplock before failing for its opens | [MS-FSA] 2.1.5.15.12, 2.1.4.12 | x | x | x | x | x |  | Implemented |
| `FEAT.RENAME.DEST_DIR_BREAK` | A sharing conflict on the rename destination directory breaks handle caching first | [MS-FSA] 2.1.5.15.12, 2.1.5.1.2 | - | - | x | x | x |  | Implemented |
| `FEAT.SIGNING` | Message signing | 3.1.4.1, 3.3.4.1.1 | x | x | x | x | x |  | Implemented |
| `FEAT.SIGNING.ALGORITHM` | Signing algorithm: HMAC-SHA256 (2.x), AES-128-CMAC (3.0, 3.0.2), negotiated (3.1.1) | 3.1.4.1, 3.3.5.4 | x | x | x | x | x |  | Implemented |
| `FEAT.SIGNING.OPTIONAL` | A signed request is verified and answered signed when signing is not required | 3.3.4.1.1, 3.3.5.2.4 | x | x | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION` | SMB2_SESSION_FLAG_ENCRYPT_DATA and encrypted responses | 3.1.4.3, 3.3.4.1.4, 3.3.5.5.3 | - | - | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION.CIPHER` | AES-128-CCM on 3.0 and 3.0.2, the negotiated cipher on 3.1.1 | 3.1.4.3, 3.3.5.4 | - | - | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION.DECRYPT_FAILURE` | Decryption failure disconnects | 3.3.5.2.1.1 | - | - | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION.UNKNOWN_SESSION` | TRANSFORM_HEADER for an unknown session disconnects | 3.3.5.2.1.1 | - | - | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION.BAD_FLAGS` | TRANSFORM_HEADER Flags other than 0x0001 disconnect | 2.2.41, 3.3.5.2.1.1 | - | - | x | x | x |  | Implemented |
| `FEAT.ENCRYPTION.NOT_ON_2X` | No encryption on 2.0.2 and 2.1; a TRANSFORM_HEADER disconnects | 3.3.5.2, 3.3.5.5.3 | x | x | - | - | - |  | Implemented |
| `FEAT.PREAUTH_INTEGRITY` | Preauthentication integrity hash and the signed final SESSION_SETUP | 3.3.5.5.3, 3.2.5.3.1 | - | - | - | - | x |  | Implemented |
| `FEAT.COMPRESSION` | SMB2_COMPRESSION_CAPABILITIES and compressed messages | 2.2.42, 3.3.5.2.1.2 | - | - | - | - | x |  | Declined: The context is not answered, so Connection.CompressionIds is empty. |
| `FEAT.RDMA_TRANSFORM` | SMB2_RDMA_TRANSFORM_CAPABILITIES | 2.2.3.1.6, 3.3.5.4 | - | - | - | - | x |  | Declined: No RDMA transport. |
| `FEAT.NEGOTIATE.NETNAME` | SMB2_NETNAME_NEGOTIATE_CONTEXT_ID is accepted and not answered | 2.2.3.1.4, 3.3.5.4 | - | - | - | - | x |  | Implemented |
| `FEAT.SIGNING.CONTEXT_AES_GMAC` | AES-GMAC signing through SMB2_SIGNING_CAPABILITIES | 2.2.3.1.7, 3.3.5.4 | - | - | - | - | x |  | Implemented |
| `FEAT.CREATE.SECD` | SMB2_CREATE_SD_BUFFER | 2.2.13.2.2, 3.3.5.9.2 | x | x | x | x | x |  | Implemented |
| `SECURITY.CREATE.SECD` | SMB2_CREATE_SD_BUFFER is ignored for an existing file; a malformed one is STATUS_INVALID_SECURITY_DESCR | 3.3.5.9.2, [MS-FSA] 2.1.5.1 | x | x | x | x | x |  | Implemented |
| `SECURITY.NO_STORE.SECD` | SMB2_CREATE_SD_BUFFER on a store without security is ignored | 3.3.5.9.2, note 329 | x | x | x | x | x |  | Implemented |
| `CONF.SMBTORTURE` | Samba smbtorture smb2 suites pinned to the dialect match the expected-failures list | 3.3 | x | x | x | x | x |  | Implemented: eng/run-smbtorture.ps1 -Dialect; eng/smbtorture/expected-failures-<dialect>.txt |
| `CONF.SMBCLIENT` | smbclient pinned to the dialect: connect, ls, put, get, mkdir, rename, rm, rmdir, content compare | 3.3.5 | x | x | x | x | x |  | Implemented: eng/run-samba-interop.ps1 -Conformance |
| `CONF.SMBCLIENT.SIGN` | smbclient with signing required on both ends | 3.3.4.1.1, 3.3.5.2.4 | x | x | x | x | x |  | Implemented: eng/run-samba-interop.ps1 -Conformance -Variants sign |
| `CONF.SMBCLIENT.SEAL` | smbclient with SMB 3.x encryption required on both ends | 3.3.4.1.4, 3.3.5.2.9 | - | - | x | x | x |  | Implemented: eng/run-samba-interop.ps1 -Conformance -Variants seal |
| `CONF.MOUNT_CIFS` | Linux mount.cifs with vers= the dialect: write, read, stat, rename, delete, unmount | 3.3.5 | x | x | x | x | x |  | Implemented: eng/run-linux-cifs-interop.ps1 -Conformance; skipped where the Docker kernel refuses the dialect |
| `CONF.MOUNT_CIFS.SIGN` | Linux mount.cifs with sign against a server that requires signing | 3.3.4.1.1, 3.3.5.2.4 | x | x | x | x | x |  | Implemented: eng/run-linux-cifs-interop.ps1 -Conformance -Variants sign |
| `CONF.MOUNT_CIFS.SEAL` | Linux mount.cifs with seal against a server that requires SMB 3.x encryption | 3.3.4.1.4, 3.3.5.2.9 | - | - | x | x | x |  | Implemented: eng/run-linux-cifs-interop.ps1 -Conformance -Variants seal |

## FSCTL and IOCTL codes

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `FSCTL.SRV_ENUMERATE_SNAPSHOTS` | FSCTL_SRV_ENUMERATE_SNAPSHOTS without snapshots | 2.2.32.2, 3.3.5.15.1 | x | x | x | x | x |  | Implemented |
| `FSCTL.SRV_ENUMERATE_SNAPSHOTS.LIST` | FSCTL_SRV_ENUMERATE_SNAPSHOTS lists the store's snapshots as @GMT tokens, newest first | 2.2.32.2, 3.3.5.15.1 | x | x | x | x | x |  | Implemented |
| `FSCTL.SRV_ENUMERATE_SNAPSHOTS.SMALL_BUFFER` | FSCTL_SRV_ENUMERATE_SNAPSHOTS with a small MaxOutputResponse returns the count and the size needed | 2.2.32.2, 3.3.5.15.1 | x | x | x | x | x |  | Implemented |
| `FSCTL.DFS_GET_REFERRALS` | FSCTL_DFS_GET_REFERRALS without DFS: STATUS_FS_DRIVER_REQUIRED | 3.3.5.15.2 | x | x | x | x | x |  | Implemented |
| `FSCTL.DFS_GET_REFERRALS_EX` | FSCTL_DFS_GET_REFERRALS_EX without DFS: STATUS_FS_DRIVER_REQUIRED | 3.3.5.15.2 | x | x | x | x | x |  | Implemented |
| `FSCTL.PIPE_TRANSCEIVE` | FSCTL_PIPE_TRANSCEIVE on a file: STATUS_NOT_SUPPORTED | 3.3.5.15.3 | x | x | x | x | x |  | Implemented |
| `FSCTL.PIPE_PEEK` | FSCTL_PIPE_PEEK on a file: STATUS_NOT_SUPPORTED | 3.3.5.15.4 | x | x | x | x | x |  | Implemented |
| `FSCTL.PIPE_WAIT` | FSCTL_PIPE_WAIT | 3.3.5.15.10 | x | x | x | x | x |  | Declined: The server does not wait for pipe instances. |
| `FSCTL.SRV_REQUEST_RESUME_KEY` | FSCTL_SRV_REQUEST_RESUME_KEY | 3.3.5.15.5 | x | x | x | x | x |  | Implemented |
| `FSCTL.SRV_COPYCHUNK` | FSCTL_SRV_COPYCHUNK | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `FSCTL.SRV_COPYCHUNK_WRITE` | FSCTL_SRV_COPYCHUNK_WRITE | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `FSCTL.SRV_READ_HASH` | FSCTL_SRV_READ_HASH | 3.3.5.15.7 | x | x | x | x | x |  | Declined: No BranchCache content information. |
| `FSCTL.LMR_REQUEST_RESILIENCY` | FSCTL_LMR_REQUEST_RESILIENCY | 3.3.5.15.9 | x | x | x | x | x |  | Declined: No resilient handles: STATUS_NOT_SUPPORTED. |
| `FSCTL.QUERY_NETWORK_INTERFACE_INFO` | FSCTL_QUERY_NETWORK_INTERFACE_INFO | 3.3.5.15.11 | x | x | x | x | x |  | Declined: Not multichannel capable: STATUS_NOT_SUPPORTED. |
| `FSCTL.SET_REPARSE_POINT` | FSCTL_SET_REPARSE_POINT | 3.3.5.15.13 | x | x | x | x | x |  | Declined: No reparse points: passed through to the object store, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.37). |
| `FSCTL.FILE_LEVEL_TRIM` | FSCTL_FILE_LEVEL_TRIM | 3.3.5.15.14 | x | x | x | x | x |  | Declined: No trim: a nonzero Key is STATUS_INVALID_PARAMETER, otherwise STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.6). |
| `FSCTL.DUPLICATE_EXTENTS_TO_FILE` | FSCTL_DUPLICATE_EXTENTS_TO_FILE | 3.3.5.15.17 | x | x | x | x | x |  | Declined: No block cloning: after the input and SourceFileID checks, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.4). |
| `FSCTL.DUPLICATE_EXTENTS_TO_FILE_EX` | FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX | 3.3.5.15.18 | x | x | x | x | x |  | Declined: No block cloning: after the input and SourceFileID checks, STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.5). |
| `FSCTL.SET_READ_COPY_NUMBER` | FSCTL_SET_READ_COPY_NUMBER | 3.3.5.15.19 | x | x | x | x | x |  | Declined: No storage copies: FSCTL_MARK_HANDLE is STATUS_NOT_SUPPORTED below 3.1.1 or with an undefined HandleInfo, otherwise STATUS_INVALID_DEVICE_REQUEST ([MS-FSA] 2.1.5.10.19). |
| `FSCTL.SVHDX` | Shared virtual disk FSCTLs: STATUS_INVALID_DEVICE_REQUEST | 3.3.5.15, 3.3.5.15.15, 3.3.5.15.16 | x | x | x | x | x |  | Implemented |
| `FSCTL.VALIDATE_NEGOTIATE_INFO` | FSCTL_VALIDATE_NEGOTIATE_INFO response | 2.2.32.6, 3.3.5.15.12 | x | x | x | x | - |  | Implemented |
| `FSCTL.VALIDATE_NEGOTIATE_INFO.MISMATCH` | FSCTL_VALIDATE_NEGOTIATE_INFO mismatch terminates the connection | 3.3.5.15.12 | x | x | x | x | - |  | Implemented |
| `FSCTL.VALIDATE_NEGOTIATE_INFO.SMB311` | FSCTL_VALIDATE_NEGOTIATE_INFO on 3.1.1 terminates the connection | 3.3.5.15.12 | - | - | - | - | x |  | Implemented |
| `COPYCHUNK.RESUME_KEY.UNIQUE` | FSCTL_SRV_REQUEST_RESUME_KEY: 24 bytes unique to the open, OutputCount 32 | 3.3.5.15.5, 2.2.32.3 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.SUCCESS` | Server-side copy: ChunksWritten, ChunkBytesWritten 0, TotalBytesWritten in OutputCount 12 | 3.3.5.15.6, 2.2.32.1 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.FALLBACK` | Server-side copy through reads and writes on a store without IOpenCifsFileSystemServerSideCopy | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.SAME_FILE` | Server-side copy of overlapping ranges within one file | 3.3.5.15.6 | x | x | x | x | x |  | Implemented |
| `COPYCHUNK.FAILURE_RESPONSE` | A chunk that cannot be copied: the failure status with the chunks written so far | 3.3.5.15.6.1 | x | x | x | x | x |  | Implemented |

## Information classes

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `INFO.DIR.1` | FileDirectoryInformation (1) | 3.3.5.18, [MS-FSCC] 2.4.10 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.2` | FileFullDirectoryInformation (2) | 3.3.5.18, [MS-FSCC] 2.4.14 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.3` | FileBothDirectoryInformation (3) | 3.3.5.18, [MS-FSCC] 2.4.8 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.12` | FileNamesInformation (12) | 3.3.5.18, [MS-FSCC] 2.4.33 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.37` | FileIdBothDirectoryInformation (37) | 3.3.5.18, [MS-FSCC] 2.4.22 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.38` | FileIdFullDirectoryInformation (38) | 3.3.5.18, [MS-FSCC] 2.4.24 | x | x | x | x | x |  | Implemented |
| `INFO.DIR.60` | FileIdExtdDirectoryInformation (60) | 3.3.5.18, [MS-FSCC] 2.4.23 | x | x | x | x | x |  | Declined: STATUS_NOT_SUPPORTED. |
| `INFO.DIR.78` | FileId64ExtdDirectoryInformation (78) | 3.3.5.18, [MS-FSCC] 2.4.19 | x | x | x | x | x |  | Declined: STATUS_NOT_SUPPORTED. |
| `INFO.DIR.79` | FileId64ExtdBothDirectoryInformation (79) | 3.3.5.18, [MS-FSCC] 2.4.18 | x | x | x | x | x |  | Declined: STATUS_NOT_SUPPORTED. |
| `INFO.DIR.80` | FileIdAllExtdDirectoryInformation (80) | 3.3.5.18, [MS-FSCC] 2.4.21 | x | x | x | x | x |  | Declined: STATUS_NOT_SUPPORTED. |
| `INFO.DIR.81` | FileIdAllExtdBothDirectoryInformation (81) | 3.3.5.18, [MS-FSCC] 2.4.20 | x | x | x | x | x |  | Declined: STATUS_NOT_SUPPORTED. |
| `INFO.FILE.Q.4` | FileBasicInformation (4) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.5` | FileStandardInformation (5) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.6` | FileInternalInformation (6) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.7` | FileEaInformation (7) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.8` | FileAccessInformation (8) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.14` | FilePositionInformation (14) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.15` | FileFullEaInformation (15) query | 3.3.5.20.1 | x | x | x | x | x |  | Declined: The store has no extended attributes: STATUS_NOT_SUPPORTED. |
| `INFO.FILE.Q.16` | FileModeInformation (16) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.17` | FileAlignmentInformation (17) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.18` | FileAllInformation (18) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.21` | FileAlternateNameInformation (21) query: STATUS_NOT_SUPPORTED from a store without short names | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.22` | FileStreamInformation (22) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.23` | FilePipeInformation (23) query on a file | 3.3.5.20.1 | x | x | x | x | x |  | Declined: Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED. |
| `INFO.FILE.Q.24` | FilePipeLocalInformation (24) query on a file | 3.3.5.20.1 | x | x | x | x | x |  | Declined: Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED. |
| `INFO.FILE.Q.25` | FilePipeRemoteInformation (25) query on a file | 3.3.5.20.1 | x | x | x | x | x |  | Declined: Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED. |
| `INFO.FILE.Q.28` | FileCompressionInformation (28) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.34` | FileNetworkOpenInformation (34) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.35` | FileAttributeTagInformation (35) query | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.48` | FileNormalizedNameInformation (48) query; STATUS_NOT_SUPPORTED on 2.0.2, 2.1 and 3.0.2 | 3.3.5.20.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.Q.59` | FileIdInformation (59) query | 3.3.5.20.1, [MS-FSA] 2.1.5.12.31 | x | x | x | x | x |  | Implemented: SMB 3.x: VolumeSerialNumber and the 64-bit FileId zero-extended; below 3.0 STATUS_NOT_SUPPORTED, as 3.3.5.20.1 requires. |
| `INFO.FS.Q.1` | FileFsVolumeInformation (1) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.3` | FileFsSizeInformation (3) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.4` | FileFsDeviceInformation (4) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.5` | FileFsAttributeInformation (5) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.6` | FileFsControlInformation (6) query: STATUS_INVALID_PARAMETER on a store without it | 3.3.5.20.2, [MS-FSA] 2.1.5.13 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.7` | FileFsFullSizeInformation (7) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.8` | FileFsObjectIdInformation (8) query: STATUS_INVALID_PARAMETER on a store without it | 3.3.5.20.2, [MS-FSA] 2.1.5.13 | x | x | x | x | x |  | Implemented |
| `INFO.FS.Q.11` | FileFsSectorSizeInformation (11) query | 3.3.5.20.2 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.4` | FileBasicInformation (4) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.10` | FileRenameInformation (10) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.11` | FileLinkInformation (11) set | 3.3.5.21.1 | x | x | x | x | x |  | Declined: The store has no hard links: STATUS_NOT_SUPPORTED (MUST). |
| `INFO.FILE.S.13` | FileDispositionInformation (13) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.14` | FilePositionInformation (14) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.15` | FileFullEaInformation (15) set | 3.3.5.21.1 | x | x | x | x | x |  | Declined: The store has no extended attributes: FILE_WRITE_EA, then STATUS_EA_LIST_INCONSISTENT for a malformed list on a store with security, then STATUS_NOT_SUPPORTED. |
| `INFO.FILE.S.16` | FileModeInformation (16) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.19` | FileAllocationInformation (19) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.20` | FileEndOfFileInformation (20) set | 3.3.5.21.1 | x | x | x | x | x |  | Implemented |
| `INFO.FILE.S.23` | FilePipeInformation (23) set on a file | 3.3.5.21.1 | x | x | x | x | x |  | Declined: Pipe information exists only for named pipes; a file open gets STATUS_NOT_SUPPORTED. |
| `INFO.FILE.S.39` | FileValidDataLengthInformation (39) set | 3.3.5.21.1 | x | x | x | x | x |  | Declined: The store keeps no valid data length: STATUS_NOT_SUPPORTED after the FILE_WRITE_DATA check. |
| `INFO.FILE.S.40` | FileShortNameInformation (40) set | 3.3.5.21.1 | x | x | x | x | x |  | Declined: The store has no short names: STATUS_NOT_SUPPORTED. |
| `INFO.FS.S.6` | FileFsControlInformation (6) set: STATUS_INVALID_PARAMETER on a store without quotas | 3.3.5.21.2, [MS-FSA] 2.1.5.16.6 | x | x | x | x | x |  | Implemented |
| `INFO.FS.S.8` | FileFsObjectIdInformation (8) set: STATUS_INVALID_PARAMETER on a store without object ids | 3.3.5.21.2, [MS-FSA] 2.1.5.16.8 | x | x | x | x | x |  | Implemented |
| `INFO.SECURITY.QUERY` | SMB2_0_INFO_SECURITY query | 3.3.5.20.3, [MS-FSA] 2.1.5.14 | x | x | x | x | x |  | Implemented: Through IOpenCifsFileSystemSecurity; a store without it is STATUS_INVALID_DEVICE_REQUEST. |
| `INFO.SECURITY.SET` | SMB2_0_INFO_SECURITY set | 3.3.5.21.3, [MS-FSA] 2.1.5.17 | x | x | x | x | x |  | Implemented: Through IOpenCifsFileSystemSecurity; a store without it is STATUS_INVALID_DEVICE_REQUEST. |
| `INFO.QUOTA.QUERY` | SMB2_0_INFO_QUOTA query | 3.3.5.20.4 | x | x | x | x | x |  | Declined: The store has no quotas: STATUS_NOT_SUPPORTED. |
| `INFO.QUOTA.SET` | SMB2_0_INFO_QUOTA set | 3.3.5.21.4 | x | x | x | x | x |  | Declined: The store has no quotas: STATUS_NOT_SUPPORTED. |
| `SECURITY.QUERY.SELECT` | Security query returns only the owner, group, DACL and SACL AdditionalInformation names, with their control bits | [MS-FSA] 2.1.5.14 | x | x | x | x | x |  | Implemented |
| `SECURITY.QUERY.EMPTY` | Security query of no parts: Revision 1 and SE_SELF_RELATIVE alone | [MS-FSA] 2.1.5.14 | x | x | x | x | x |  | Implemented |
| `SECURITY.QUERY.UNKNOWN_FLAGS` | Security query ignores AdditionalInformation flags 2.2.37 does not define | 3.3.5.20.3 | x | x | x | x | x |  | Implemented |
| `SECURITY.SET.MERGE` | Security set replaces only the parts AdditionalInformation names | 3.3.5.21.3, [MS-FSA] 2.1.5.17 | x | x | x | x | x |  | Implemented |
| `SECURITY.SET.ARCHIVE` | Security set on a file sets FILE_ATTRIBUTE_ARCHIVE; an owner flag without an owner is STATUS_INVALID_OWNER | [MS-FSA] 2.1.5.17 | x | x | x | x | x |  | Implemented |
| `SECURITY.FS.PERSISTENT_ACLS` | FILE_PERSISTENT_ACLS if and only if the store implements security and enforces its DACLs | [MS-FSCC] 2.5.1 | x | x | x | x | x |  | Implemented |

## Structure encodings

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `ENC.SMB2_HEADER_SYNC` | SMB2 packet header, synchronous form | [MS-SMB2] 2.2.1.2 | x | x | x | x | x |  | Implemented |
| `ENC.SMB2_HEADER_ASYNC` | SMB2 packet header, asynchronous form (SMB2_FLAGS_ASYNC_COMMAND, AsyncId) | [MS-SMB2] 2.2.1.1 | x | x | x | x | x |  | Implemented |
| `ENC.SMB2_TRANSFORM_HEADER` | SMB2 TRANSFORM_HEADER (ProtocolId 0x424D53FD, 52 bytes, Flags/EncryptionAlgorithm 0x0001, nonce layout per cipher) | [MS-SMB2] 2.2.41 | - | - | x | x | x |  | Implemented |
| `ENC.SMB2_ERROR_RESPONSE` | SMB2 ERROR response (StructureSize 9, one-byte ErrorData when ByteCount is zero) | [MS-SMB2] 2.2.2 | x | x | x | x | x |  | Implemented |
| `ENC.SMB2_ERROR_CONTEXT` | SMB2 ERROR response carrying SMB 3.1.1 error contexts (ErrorContextCount, 8-byte aligned SMB2_ERROR_CONTEXT entries) | [MS-SMB2] 2.2.2, 2.2.2.1 | - | - | - | - | x |  | Implemented |
| `ENC.NEGOTIATE_REQUEST` | SMB2 NEGOTIATE request (StructureSize 36; ClientStartTime below 3.1.1, NegotiateContextOffset/Count with 8-byte aligned contexts in 3.1.1) | [MS-SMB2] 2.2.3 | x | x | x | x | x |  | Implemented |
| `ENC.NEGOTIATE_RESPONSE` | SMB2 NEGOTIATE response (StructureSize 65, SecurityBufferOffset from the header, 3.1.1 NegotiateContextOffset aligned to 8) | [MS-SMB2] 2.2.4 | x | x | x | x | x |  | Implemented |
| `ENC.NEGOTIATE_CONTEXT` | SMB2_NEGOTIATE_CONTEXT header and list (ContextType, DataLength, Reserved; each later context 8-byte aligned, no pad after the last) | [MS-SMB2] 2.2.3.1, 2.2.4.1 | - | - | - | - | x |  | Implemented |
| `ENC.NEGCTX_PREAUTH_INTEGRITY` | SMB2_PREAUTH_INTEGRITY_CAPABILITIES (HashAlgorithmCount, SaltLength, HashAlgorithms, Salt) | [MS-SMB2] 2.2.3.1.1, 2.2.4.1.1 | - | - | - | - | x |  | Implemented |
| `ENC.NEGCTX_ENCRYPTION` | SMB2_ENCRYPTION_CAPABILITIES (CipherCount, Ciphers) | [MS-SMB2] 2.2.3.1.2, 2.2.4.1.2 | - | - | - | - | x |  | Implemented |
| `ENC.NEGCTX_NETNAME` | SMB2_NETNAME_NEGOTIATE_CONTEXT_ID (Unicode NetName) | [MS-SMB2] 2.2.3.1.4 | - | - | - | - | x |  | Implemented |
| `ENC.NEGCTX_SIGNING` | SMB2_SIGNING_CAPABILITIES (SigningAlgorithmCount, SigningAlgorithms) | [MS-SMB2] 2.2.3.1.7, 2.2.4.1.7 | - | - | - | - | x |  | Implemented |
| `ENC.SESSION_SETUP_REQUEST` | SMB2 SESSION_SETUP request (StructureSize 25, SecurityBufferOffset 0x58 from the header) | [MS-SMB2] 2.2.5 | x | x | x | x | x |  | Implemented |
| `ENC.SESSION_SETUP_RESPONSE` | SMB2 SESSION_SETUP response (StructureSize 9, SessionFlags, SecurityBufferOffset 0x48) | [MS-SMB2] 2.2.6 | x | x | x | x | x |  | Implemented |
| `ENC.LOGOFF` | SMB2 LOGOFF request and response (StructureSize 4, Reserved) | [MS-SMB2] 2.2.7, 2.2.8 | x | x | x | x | x |  | Implemented |
| `ENC.TREE_CONNECT_REQUEST` | SMB2 TREE_CONNECT request (StructureSize 9, Flags in 3.1.1, PathOffset 0x48, Unicode path) | [MS-SMB2] 2.2.9 | x | x | x | x | x |  | Implemented |
| `ENC.TREE_CONNECT_RESPONSE` | SMB2 TREE_CONNECT response (StructureSize 16, ShareType, ShareFlags, Capabilities, MaximalAccess) | [MS-SMB2] 2.2.10 | x | x | x | x | x |  | Implemented |
| `ENC.TREE_DISCONNECT` | SMB2 TREE_DISCONNECT request and response (StructureSize 4) | [MS-SMB2] 2.2.11, 2.2.12 | x | x | x | x | x |  | Implemented |
| `ENC.ECHO` | SMB2 ECHO request and response (StructureSize 4) | [MS-SMB2] 2.2.28, 2.2.29 | x | x | x | x | x |  | Implemented |
| `ENC.CANCEL` | SMB2 CANCEL request (StructureSize 4) | [MS-SMB2] 2.2.30 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_REQUEST` | SMB2 CREATE request (StructureSize 57, NameOffset 0x78, CreateContextsOffset 8-byte aligned from the header, one-byte minimum Buffer) | [MS-SMB2] 2.2.13 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_RESPONSE` | SMB2 CREATE response (StructureSize 89, timestamps, FileId, CreateContextsOffset 0x98) | [MS-SMB2] 2.2.14 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT` | SMB2_CREATE_CONTEXT chain (Next, NameOffset, NameLength, DataOffset 8-byte aligned, DataLength; every later context 8-byte aligned) | [MS-SMB2] 2.2.13.2 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT.DHNQ` | SMB2_CREATE_DURABLE_HANDLE_REQUEST (DHnQ, 16 reserved bytes) and its 8-byte response | [MS-SMB2] 2.2.13.2.3, 2.2.14.2.3 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT.DHNC` | SMB2_CREATE_DURABLE_HANDLE_RECONNECT (DHnC, 16-byte FileId) | [MS-SMB2] 2.2.13.2.4 | x | x | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT.RQLS_V1` | SMB2_CREATE_REQUEST_LEASE and SMB2_CREATE_RESPONSE_LEASE (RqLs version 1, 32 bytes) | [MS-SMB2] 2.2.13.2.8, 2.2.14.2.10 | - | x | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT.DH2Q` | SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 (DH2Q, 32 bytes) and its 8-byte response | [MS-SMB2] 2.2.13.2.11, 2.2.14.2.12 | - | - | x | x | x |  | Implemented |
| `ENC.CREATE_CONTEXT.DH2C` | SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 (DH2C, 36 bytes) | [MS-SMB2] 2.2.13.2.12 | - | - | x | x | x |  | Implemented |
| `ENC.CLOSE_REQUEST` | SMB2 CLOSE request (StructureSize 24, SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB, FileId) | [MS-SMB2] 2.2.15 | x | x | x | x | x |  | Implemented |
| `ENC.CLOSE_RESPONSE` | SMB2 CLOSE response (StructureSize 60, attributes after POSTQUERY_ATTRIB) | [MS-SMB2] 2.2.16 | x | x | x | x | x |  | Implemented |
| `ENC.FLUSH` | SMB2 FLUSH request (StructureSize 24, FileId) and response (StructureSize 4) | [MS-SMB2] 2.2.17, 2.2.18 | x | x | x | x | x |  | Implemented |
| `ENC.READ_REQUEST` | SMB2 READ request (StructureSize 49, Padding, Flags from 3.0.2, one-byte minimum Buffer) | [MS-SMB2] 2.2.19 | x | x | x | x | x |  | Implemented |
| `ENC.READ_RESPONSE` | SMB2 READ response (StructureSize 17, DataOffset 0x50 from the header) | [MS-SMB2] 2.2.20 | x | x | x | x | x |  | Implemented |
| `ENC.WRITE_REQUEST` | SMB2 WRITE request (StructureSize 49, DataOffset 0x70, Flags, one-byte minimum Buffer) | [MS-SMB2] 2.2.21 | x | x | x | x | x |  | Implemented |
| `ENC.WRITE_RESPONSE` | SMB2 WRITE response (StructureSize 17, Count, reserved Remaining and channel info) | [MS-SMB2] 2.2.22 | x | x | x | x | x |  | Implemented |
| `ENC.LOCK_REQUEST` | SMB2 LOCK request with SMB2_LOCK_ELEMENT array (StructureSize 48, LockSequenceNumber/Index from 2.1, 24-byte elements) | [MS-SMB2] 2.2.26, 2.2.26.1 | x | x | x | x | x |  | Implemented |
| `ENC.OPLOCK_BREAK` | SMB2 OPLOCK_BREAK notification, acknowledgment and response (StructureSize 24, OplockLevel, FileId) | [MS-SMB2] 2.2.23.1, 2.2.24.1, 2.2.25.1 | x | x | x | x | x |  | Implemented |
| `ENC.LEASE_BREAK` | SMB2 LEASE_BREAK notification (StructureSize 44), acknowledgment and response (StructureSize 36) | [MS-SMB2] 2.2.23.2, 2.2.24.2, 2.2.25.2 | - | x | x | x | x |  | Implemented |
| `ENC.IOCTL_REQUEST` | SMB2 IOCTL request (StructureSize 57, InputOffset 0x78, OutputOffset/OutputCount 0, SMB2_0_IOCTL_IS_FSCTL) | [MS-SMB2] 2.2.31 | x | x | x | x | x |  | Implemented |
| `ENC.IOCTL_RESPONSE` | SMB2 IOCTL response (StructureSize 49, OutputOffset = InputOffset + InputCount rounded up to 8) | [MS-SMB2] 2.2.32 | x | x | x | x | x |  | Implemented |
| `ENC.VALIDATE_NEGOTIATE_INFO` | VALIDATE_NEGOTIATE_INFO request and response | [MS-SMB2] 2.2.31.4, 2.2.32.6 | - | - | x | x | x |  | Implemented |
| `ENC.SRV_SNAPSHOT_ARRAY` | SRV_SNAPSHOT_ARRAY (NumberOfSnapShots, NumberOfSnapShotsReturned, SnapShotArraySize, @GMT tokens with the final double null) | [MS-SMB2] 2.2.32.2 | x | x | x | x | x |  | Implemented |
| `ENC.DFS_REFERRAL` | REQ_GET_DFS_REFERRAL, REQ_GET_DFS_REFERRAL_EX and RESP_GET_DFS_REFERRAL with DFS_REFERRAL_V2 and V3 entries (offsets from the entry start) | [MS-DFSC] 2.2.2, 2.2.3, 2.2.4, 2.2.5.2, 2.2.5.3 | x | x | x | x | x |  | Implemented |
| `ENC.QUERY_DIRECTORY_REQUEST` | SMB2 QUERY_DIRECTORY request (StructureSize 33, FileNameOffset 0x60, Unicode pattern) | [MS-SMB2] 2.2.33 | x | x | x | x | x |  | Implemented |
| `ENC.QUERY_DIRECTORY_RESPONSE` | SMB2 QUERY_DIRECTORY response (StructureSize 9, OutputBufferOffset 0x48) | [MS-SMB2] 2.2.34 | x | x | x | x | x |  | Implemented |
| `ENC.CHANGE_NOTIFY_REQUEST` | SMB2 CHANGE_NOTIFY request (StructureSize 32, SMB2_WATCH_TREE, CompletionFilter) | [MS-SMB2] 2.2.35 | x | x | x | x | x |  | Implemented |
| `ENC.CHANGE_NOTIFY_RESPONSE` | SMB2 CHANGE_NOTIFY response with FILE_NOTIFY_INFORMATION entries (NextEntryOffset a multiple of 4, every FileName padded to 4) | [MS-SMB2] 2.2.36, [MS-FSCC] 2.7.1 | x | x | x | x | x |  | Implemented |
| `ENC.QUERY_INFO_REQUEST` | SMB2 QUERY_INFO request (StructureSize 41, InputBufferOffset 0x68 when input is present) | [MS-SMB2] 2.2.37 | x | x | x | x | x |  | Implemented |
| `ENC.QUERY_INFO_RESPONSE` | SMB2 QUERY_INFO response (StructureSize 9, OutputBufferOffset 0x48) | [MS-SMB2] 2.2.38 | x | x | x | x | x |  | Implemented |
| `ENC.SET_INFO` | SMB2 SET_INFO request (StructureSize 33, BufferOffset 0x60) and response (StructureSize 2) | [MS-SMB2] 2.2.39, 2.2.40 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_BASIC_INFORMATION` | FileBasicInformation (40 bytes, four FILETIMEs, FileAttributes, Reserved) | [MS-FSCC] 2.4.7 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_STANDARD_INFORMATION` | FileStandardInformation (24 bytes, DeletePending and Directory bytes, Reserved) | [MS-FSCC] 2.4.47 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_ALL_INFORMATION` | FileAllInformation (Basic, Standard, Internal, Ea, Access, Position, Mode, Alignment, Name) | [MS-FSCC] 2.4.2 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_SMALL_CLASSES` | FileInternalInformation, FileEndOfFileInformation, FileAllocationInformation, FileDispositionInformation, FileAttributeTagInformation, FileNameInformation | [MS-FSCC] 2.4.4, 2.4.6, 2.4.11, 2.4.13, 2.4.22, 2.4.27 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_NETWORK_OPEN_INFORMATION` | FileNetworkOpenInformation (56 bytes) | [MS-FSCC] 2.4.29 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_RENAME_INFORMATION_TYPE2` | FILE_RENAME_INFORMATION_TYPE_2 (ReplaceIfExists, 7 reserved bytes, 64-bit RootDirectory, FileNameLength, FileName) | [MS-FSCC] 2.4.37.2 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_FS_CLASSES` | FileFsVolumeInformation, FileFsSizeInformation, FileFsFullSizeInformation, FileFsDeviceInformation, FileFsAttributeInformation, FileFsSectorSizeInformation | [MS-FSCC] 2.5.1, 2.5.4, 2.5.7, 2.5.8, 2.5.9, 2.5.10 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_DIRECTORY_INFORMATION` | FileDirectoryInformation entries (64-byte fixed part, 8-byte aligned chaining) | [MS-FSCC] 2.4.10 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_FULL_DIRECTORY_INFORMATION` | FileFullDirectoryInformation entries (EaSize, 68-byte fixed part) | [MS-FSCC] 2.4.14 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_BOTH_DIRECTORY_INFORMATION` | FileBothDirectoryInformation entries (ShortNameLength, 24-byte ShortName, 94-byte fixed part) | [MS-FSCC] 2.4.8 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_ID_BOTH_DIRECTORY_INFORMATION` | FileIdBothDirectoryInformation entries (Reserved2, FileId, 104-byte fixed part) | [MS-FSCC] 2.4.17 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_ID_FULL_DIRECTORY_INFORMATION` | FileIdFullDirectoryInformation entries (EaSize, Reserved, FileId, 80-byte fixed part) | [MS-FSCC] 2.4.18 | x | x | x | x | x |  | Implemented |
| `ENC.FSCC.FILE_NAMES_INFORMATION` | FileNamesInformation entries (12-byte fixed part) | [MS-FSCC] 2.4.28 | x | x | x | x | x |  | Implemented |

## Transport

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `TRANSPORT.DIRECT_TCP.FRAMING` | Direct TCP framing: zero byte and 3-byte length | 2.1 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.DIRECT_TCP.STREAM` | Frames split across writes and several frames in one write | 2.1 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.DIRECT_TCP.ZERO_BYTE` | A frame whose first byte is not zero disconnects | 2.1 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.DIRECT_TCP.MAX_LENGTH` | An oversized frame disconnects | 2.1, 3.3.5.2 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.SMB1.WILDCARD` | SMB_COM_NEGOTIATE with "SMB 2.???": DialectRevision 0x02FF | 3.3.5.3.1 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.SMB1.SMB2002` | SMB_COM_NEGOTIATE with only "SMB 2.002": DialectRevision 0x0202 | 3.3.5.3.2 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.SMB1.NO_SMB2` | SMB_COM_NEGOTIATE without an SMB2 dialect disconnects | 3.3.5.3 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.SMB1.AFTER_NEGOTIATE` | SMB_COM_NEGOTIATE after negotiation disconnects | 3.3.5.3 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.SMB1.WILDCARD_STATE` | A non-NEGOTIATE request after 0x02FF disconnects | 3.3.5.2.2 | - | - | - | - | - | Compliance-Transport x | Implemented |
| `TRANSPORT.NETBIOS` | NetBIOS over TCP session service (port 139) | 2.1 | - | - | - | - | - | Compliance-Transport x | Declined: The server listens for direct TCP only; a NetBIOS session request on that port disconnects. |
| `TRANSPORT.QUIC` | SMB over QUIC | 2.1 | - | - | - | - | - | Compliance-Transport n/i | Not implemented: No QUIC listener, so nothing reaches the server to check. |
| `TRANSPORT.RDMA` | SMB2 over RDMA (SMB Direct) | 2.1, [MS-SMBD] | - | - | - | - | - | Compliance-Transport n/i | Not implemented: No SMB Direct listener, so nothing reaches the server to check. |

## Authentication

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `NTLM.NEGOTIATE_MESSAGE` | NEGOTIATE_MESSAGE layout, OEM DomainName and Workstation, VERSION | [MS-NLMP] 2.2.1.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.CHALLENGE_MESSAGE` | CHALLENGE_MESSAGE equals the 4.2.4.3 example | [MS-NLMP] 2.2.1.2, 4.2.4.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.AUTHENTICATE_MESSAGE` | AUTHENTICATE_MESSAGE layout, Version and MIC fields, 4.2.4.3 example | [MS-NLMP] 2.2.1.3, 4.2.4.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.AV_PAIR` | AV_PAIR list and NTLMv2_CLIENT_CHALLENGE equal the 4.2.4.1.3 temp | [MS-NLMP] 2.2.2.1, 2.2.2.7, 4.2.4.1.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.VERSION` | VERSION field present in every message, zero and ignored without NTLMSSP_NEGOTIATE_VERSION | [MS-NLMP] 2.2.1.1, 2.2.1.2, 2.2.1.3, 2.2.2.10 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.NTOWF` | NTOWFv1 and NTOWFv2 equal the 4.2.2.1.2 and 4.2.4.1.1 vectors | [MS-NLMP] 3.3.1, 3.3.2, 4.2.2.1.2, 4.2.4.1.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.NTLMV2_RESPONSE` | NTLMv2 NTProofStr, LMv2 response and SessionBaseKey equal the 4.2.4 vectors | [MS-NLMP] 3.3.2, 4.2.4.1.2, 4.2.4.2 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.KEY_EXCHANGE` | EncryptedRandomSessionKey is RC4(KeyExchangeKey, ExportedSessionKey) as in 4.2.4.2.3 | [MS-NLMP] 3.1.5.1.2, 3.4.5.1, 4.2.4.2.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.MIC` | MIC is HMAC_MD5(ExportedSessionKey, NEGOTIATE, CHALLENGE, AUTHENTICATE with zero MIC) | [MS-NLMP] 3.1.5.1.2, 3.2.5.1.2 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.NEG_TOKEN_INIT` | NegTokenInit in the InitialContextToken wrapper, mechTypes, mechToken, mechListMIC | [RFC4178] 4.2.1, [RFC2743] 3.1, [MS-SPNG] 2.2.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.NEG_TOKEN_RESP` | NegTokenResp negState, supportedMech, responseToken, mechListMIC | [RFC4178] 4.2.2, [MS-SPNG] 2.2 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.SERVER_CHALLENGE` | Server CHALLENGE_MESSAGE flags, TargetName and fresh ServerChallenge | [MS-NLMP] 2.2.1.2, 3.2.5.1.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.SERVER_TARGET_INFO` | Server TargetInfo carries MsvAvNbComputerName, MsvAvNbDomainName and MsvAvTimestamp | [MS-NLMP] 2.2.2.1, 3.2.5.1.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.SERVER_VERSION` | Server sets the CHALLENGE Version when NTLMSSP_NEGOTIATE_VERSION is set | [MS-NLMP] 2.2.1.2, 2.2.2.10, 3.2.5.1.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.NTLMV2_SUCCESS` | NTLMv2 with MIC succeeds, signed final response, signed TREE_CONNECT | [MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.KEY_EXCH` | KEY_EXCH: the server signs with the client's ExportedSessionKey; without KEY_EXCH with the SessionBaseKey | [MS-NLMP] 3.1.5.1.2, 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.WRONG_PASSWORD` | Wrong password fails with STATUS_LOGON_FAILURE and removes the session | [MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5, 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.UNKNOWN_USER` | Unknown user fails with STATUS_LOGON_FAILURE | [MS-NLMP] 3.2.5.1.2, [MS-SMB2] 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.NTLMV1_REFUSED` | Correct NTLMv1 and NTLMv1 extended-session-security responses are refused (server policy) | [MS-NLMP] 3.2.5.1.2, 3.3.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.LM_REFUSED` | A correct LMv1-only response is refused (server policy) | [MS-NLMP] 3.2.5.1.2, 3.3.1 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.ANONYMOUS` | Anonymous AUTHENTICATE: SMB2_SESSION_FLAG_IS_NULL when allowed, STATUS_LOGON_FAILURE by default | [MS-NLMP] 3.2.5.1.2, [MS-SMB2] 2.2.6, 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.GUEST` | Guest when enabled: SMB2_SESSION_FLAG_IS_GUEST | [MS-SMB2] 2.2.6, 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.BAD_MIC` | AUTHENTICATE with MsvAvFlags MIC bit and a wrong MIC fails | [MS-NLMP] 3.2.5.1.2 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.SESSION_ID_MISMATCH` | Second leg with an unknown SessionId fails with STATUS_USER_SESSION_DELETED | [MS-SMB2] 3.3.5.5 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `NTLM.RAW_NTLMSSP` | Raw NTLMSSP without SPNEGO is answered in kind and succeeds | [MS-SMB2] 3.3.5.5.3 and its product note | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.SERVER_REPLY` | Server NegTokenResp: accept-incomplete with supportedMech NTLM, then accept-completed | [RFC4178] 4.2.2, [MS-SPNG] 3.2.5 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.MECH_LIST_MIC` | Server mechListMIC is the NTLM GSS_GetMIC over mechTypes | [RFC4178] 5, [MS-SPNG] 3.1.5.1, 3.2.5.1, [MS-NLMP] 3.4.4.2 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.BAD_MECH_LIST_MIC` | A wrong client mechListMIC terminates the negotiation | [RFC4178] 5 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.NO_COMMON_MECH` | NegTokenInit without NTLM fails the session setup | [RFC4178] 3.2, [MS-SMB2] 3.3.5.5.3 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `SPNEGO.NTLM_NOT_FIRST` | NTLM offered after Kerberos without an optimistic token: server selects NTLM and the exchange completes | [RFC4178] 3.2, 4.2.2, 5 | - | - | - | - | - | Compliance-NTLM x | Implemented |
| `KRB.SPNEGO_ONE_LEG` | SPNEGO Kerberos with the AP-REQ as optimistic mechToken completes in one leg; supportedMech is the initiator's Kerberos OID | [MS-SMB2] 3.3.5.5.3, [MS-SPNG] 3.2.5.1, [RFC4178] 3.2 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.ENCTYPES` | Tickets and session keys in aes256 and aes128 cts-hmac-sha1-96 and in aes256-cts-hmac-sha384-192 and aes128-cts-hmac-sha256-128 | [RFC3962], [RFC8009] | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.RAW_TOKEN` | A Kerberos initial context token without SPNEGO is accepted and answered with the bare AP-REP token | [RFC4121] 4.1 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.TWO_LEG` | Kerberos selected without an optimistic token: accept-incomplete with supportedMech, then the AP-REQ in the next leg | [RFC4178] 3.2, 4.2.2 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.AP_REP` | An AP-REP (key usage 12, ctime and cusec echoed) when mutual authentication is requested, none otherwise | [RFC4120] 3.2.4, [RFC4121] 4.1 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.SESSION_KEY` | Session.SessionKey is the GSS key (initiator subkey), its first 16 bytes below SMB 3.0, and signing works on both sides | [MS-SMB2] 3.3.5.5.3, 3.2.5.3.1 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.OPTIMISTIC_IGNORED` | An optimistic token for a mechanism the server did not select is ignored | [RFC4178] 3.2 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.INVALID_TOKEN` | An undecodable AP-REQ or a token that is not an AP-REQ: SEC_E_INVALID_TOKEN | [MS-SMB2] 3.3.5.5.3, [RFC4121] 4.1 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.BAD_INTEGRITY` | A modified ticket (KRB_AP_ERR_BAD_INTEGRITY): STATUS_LOGON_FAILURE | [MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.WRONG_KEY` | A ticket encrypted in another service key: STATUS_LOGON_FAILURE | [MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.SKEW` | An authenticator outside KerberosMaximumClockSkew (KRB_AP_ERR_SKEW): STATUS_LOGON_FAILURE | [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.REPLAY` | A replayed authenticator (KRB_AP_ERR_REPEAT), also across connections sharing the replay cache: STATUS_LOGON_FAILURE | [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.ETYPE_NOSUPP` | A ticket in an encryption type not implemented or not enabled: SEC_E_NO_CREDENTIALS | [MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.NO_KEY` | No service key for the principal or kvno (KRB_AP_ERR_NOKEY, KRB_AP_ERR_BADKEYVER): SEC_E_NO_CREDENTIALS | [MS-SMB2] 3.3.5.5.3, [RFC4120] 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.TICKET_TIME` | An expired, not yet valid or INVALID-flagged ticket: STATUS_LOGON_FAILURE | [RFC4120] 2.2, 3.2.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.STATUS.MAPPING_REFUSED` | A principal the host refuses to map: STATUS_LOGON_FAILURE | [MS-SMB2] 3.3.5.5.3 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.NEGOTIATE_HINT` | NEGOTIATE carries a NegTokenInit2 listing the mechanisms the server accepts when Kerberos is enabled | [MS-SPNG] 2.2.1, 3.2.5.2, [MS-SMB2] 3.3.5.4 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.OPTIONS` | Kerberos options validate their ranges and a Kerberos-only server needs an acceptor | OpenCifsServerOptions | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.CLIENT` | OpenCIFS.Client authenticates with a caller-supplied ticket, verifies the AP-REP and reauthenticates | [MS-SMB2] 3.2.4.2.3, 3.2.5.3.1 | - | - | - | - | - | Compliance-Kerberos x | Implemented |
| `KRB.MECH_LIST_MIC` | mechListMIC when Kerberos is not the initiator's first mechanism | [RFC4178] 5, [MS-SPNG] 3.1.5.1 | - | - | - | - | - | Compliance-Kerberos n/i | Not implemented: Kerberos is selected only when the initiator lists it first, so no MIC exchange happens; a later Kerberos selection gets no MIC. |

## Client

| Id | Requirement | Spec | 2.0.2 | 2.1 | 3.0 | 3.0.2 | 3.1.1 | Other suite | Support |
|---|---|---|:-:|:-:|:-:|:-:|:-:|---|---|
| `CLIENT.NEGOTIATE.DIALECTS` | NEGOTIATE is the first request, MessageId 0, offering exactly the pinned dialect | 3.2.4.2.2.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.NEGOTIATE.SECURITY_MODE` | NEGOTIATE SecurityMode is SIGNING_ENABLED plus SIGNING_REQUIRED when the client requires signing | 3.2.4.2.2.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.NEGOTIATE.CLIENT_GUID` | NEGOTIATE ClientGuid is the client's non-zero global GUID | 3.2.4.2.2.2 | - | x | x | x | x |  | Implemented |
| `CLIENT.NEGOTIATE.CAPABILITIES` | NEGOTIATE Capabilities: no 2.1/3.x bits on 2.0.2, at most DFS\|LEASING\|LARGE_MTU on 2.1, ENCRYPTION exactly when the client encrypts on 3.x | 2.2.3, 3.2.4.2.2.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.NEGOTIATE.CONTEXTS` | NEGOTIATE carries one SHA-512 preauth context with a salt, an encryption context and a signing context, 8-byte aligned | 2.2.3.1, 3.2.4.2.2.2 | - | - | - | - | x |  | Implemented |
| `CLIENT.NEGOTIATE.NO_CONTEXTS` | Below 3.1.1, NEGOTIATE has ClientStartTime 0 and no negotiate context list | 2.2.3 | x | x | x | x | - |  | Implemented |
| `CLIENT.HEADER.CREDIT_CHARGE` | CreditCharge is 0 on 2.0.2; on 2.1+ 1 per request and (size - 1) / 65536 + 1 for READ, WRITE, IOCTL and QUERY_DIRECTORY | 2.2.1.2, 3.1.5.2, 3.2.4.1.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.HEADER.MESSAGE_ID` | MessageIds start at 0, take the lowest free sequence numbers (a range per multi-credit request), are never reused and stay inside the granted window | 3.2.4.1.3, 3.2.4.1.6 | x | x | x | x | x |  | Implemented |
| `CLIENT.HEADER.CREDIT_REQUEST` | Every request asks for at least the credits it consumes, never 0 | 3.2.4.1.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.HEADER.SESSION_TREE_ID` | SessionId 0 on NEGOTIATE, Session.SessionId afterwards; TreeId of the tree on tree-scoped commands, 0 on ECHO | 2.2.1.2, 3.2.4.1.1 | x | x | x | x | x |  | Implemented |
| `CLIENT.SIGNING.REQUESTS` | Every request after SESSION_SETUP on a signing-required session has SMB2_FLAGS_SIGNED and a valid signature | 3.1.4.1, 3.2.4.1.1 | x | x | x | x | x |  | Implemented |
| `CLIENT.COMPOUND.RELATED` | Related compounds: 8-byte aligned members, NextCommand chain, RELATED_OPERATIONS after the first, FileId all ones after CREATE, each member signed | 3.2.4.1.4 | x | x | x | x | x |  | Implemented |
| `CLIENT.CANCEL` | CANCEL reuses the MessageId (and AsyncId after an interim response), consumes no sequence number, is signed, and the request completes STATUS_CANCELLED | 3.2.4.24 | x | x | x | x | x |  | Implemented |
| `CLIENT.VALIDATE_NEGOTIATE` | A signed FSCTL_VALIDATE_NEGOTIATE_INFO after the first TREE_CONNECT carries the NEGOTIATE's values; never sent on 2.x or 3.1.1 | 3.2.5.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.ENCRYPTION.REQUESTS` | On an encrypted session every request after SESSION_SETUP is in a TRANSFORM_HEADER with a fresh nonce and the right sizes, and not signed | 2.2.41, 3.1.4.3, 3.2.4.1.8 | - | - | x | x | x |  | Implemented |
| `CLIENT.LEASE.CONTEXT` | No lease on 2.0.2; SMB2_CREATE_REQUEST_LEASE on 2.1; SMB2_CREATE_REQUEST_LEASE_V2 with Epoch 0 on 3.x | 3.2.4.3.8 | x | x | x | x | x |  | Implemented |
| `CLIENT.DURABLE.CONTEXT` | DHnQ on 2.x, DH2Q with a new CreateGuid and Reserved 0 on 3.x, never both | 3.2.4.3.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.DIALECT_NOT_OFFERED` | A NEGOTIATE response selecting a dialect the client did not offer fails the connection and closes it | 3.2.5.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.PREAUTH_CONTEXT` | A 3.1.1 NEGOTIATE response with no preauth integrity context, or two, fails the connection | 3.2.5.2 | - | - | - | - | x |  | Implemented |
| `CLIENT.RESPONSE.CIPHER_ZERO` | Ciphers[0] = 0 leaves the connection without encryption, and the session runs signed and unencrypted | 3.2.5.2 | - | - | - | - | x |  | Implemented |
| `CLIENT.RESPONSE.UNSIGNED_SESSION_SETUP` | An unsigned final SESSION_SETUP response on 3.1.1 fails the authentication | 3.2.5.3.1 | - | - | - | - | x |  | Implemented |
| `CLIENT.RESPONSE.UNSIGNED` | An unsigned response on a signing-required session is discarded, not accepted | 3.2.5.1.3 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.BAD_SIGNATURE` | A response whose signature does not verify is discarded, not accepted | 3.2.5.1.3 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.PENDING` | An interim STATUS_PENDING response makes the request async; the final response completes it and both grants count | 3.2.5.1.4, 3.2.5.1.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.ZERO_CREDITS` | Responses that grant 0 credits are accepted and the client keeps using the credits it holds | 3.2.5.1.4 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.ERROR_BODY` | An error response with the StructureSize 9 ERROR body returns its status to the application and leaves the session usable | 2.2.2, 3.2.5.1 | x | x | x | x | x |  | Implemented |
| `CLIENT.RESPONSE.SESSION_EXPIRED` | STATUS_NETWORK_SESSION_EXPIRED makes the client reauthenticate the session and retry | 3.2.5.1.6 | x | x | x | x | x |  | Implemented |
| `CLIENT.DISPATCH.BREAK_DEFERRED` | An OPLOCK_BREAK notification that arrives while a request is in flight, or while an abandoned response is drained, is kept for the break waiter and never taken for a response | 3.2.5.1.2, 3.2.5.19 | x | x | x | x | x |  | Implemented |
| `CLIENT.DISPATCH.BREAK_ROUTING` | Pending oplock and lease break notifications each reach the waiter for their kind, whichever arrived first | 3.2.5.19.1, 3.2.5.19.2 | - | x | x | x | x |  | Implemented |
| `CLIENT.DISPATCH.DISCARD_UNMATCHED` | A MessageId 0xFFFFFFFFFFFFFFFF message that is not an OPLOCK_BREAK, and a response to no outstanding request, are discarded | 3.2.5.1.2 | x | x | x | x | x |  | Implemented |
| `CLIENT.DISPATCH.COMPOUND_PENDING` | A compound member answered with an interim STATUS_PENDING stays pending until its final asynchronous response | 3.2.5.1.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.LEASE.EPOCH_CREATE` | File.LeaseEpoch takes the Epoch of SMB2_CREATE_RESPONSE_LEASE_V2 when it advances; the same or an older epoch changes nothing | 3.2.4.3.8, 3.2.5.7.5 | - | - | x | x | x |  | Implemented |
| `CLIENT.LEASE.EPOCH_BREAK` | A Lease Break Notification is applied when NewEpoch advances File.LeaseEpoch and ignored (not acknowledged) when stale; a skipped epoch with the same state means purge | 2.2.23.2, 3.2.5.19.2 | - | - | x | x | x |  | Implemented |
| `CLIENT.LEASE.EPOCH_RECONNECT` | Reestablishing a leased durable open sends LeaseState = File.LeaseState and Epoch = File.LeaseEpoch | 2.2.13.2.10, 3.2.4.4 | - | - | x | x | x |  | Implemented |
| `CLIENT.LOGOFF.BOUNDED` | DisposeAsync and DisconnectAsync end the session in bounded time (DisconnectTimeoutMs, cancellation) when TREE_DISCONNECT or LOGOFF is not answered or the server is gone | 3.2.4.22, 3.2.4.23, 3.2.6.1 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.SIGNING_REQUIRED` | Against a signing-required server: negotiate the pinned dialect, session, tree, file I/O, info, directory, rename, delete, lock, compounds, notify, echo | 3.2.4, 3.2.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.ENCRYPTION_REQUIRED` | Against an encryption-required server: the same workload on an encrypted session with the negotiated cipher | 3.2.4.1.8, 3.2.5.3.1 | - | - | x | x | x |  | Implemented |
| `CLIENT.E2E.SAMBA` | The signed workload against Samba smbd pinned to the dialect | 3.2.4, 3.2.5 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.SAMBA_ENCRYPTED` | The encrypted workload against Samba smbd pinned to the dialect with smb encrypt = required | 3.2.4.1.8 | - | - | x | x | x |  | Implemented |
| `CLIENT.E2E.OPLOCK_BREAK` | A Batch oplock holder acknowledges an OPLOCK_BREAK caused by another client, which then opens the file | 3.2.5.19.1, 3.2.5.19.3 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.LEASE_BREAK` | A lease holder acknowledges a lease break caused by another client, which then opens the file | 3.2.5.19.2, 3.2.5.19.4 | - | x | x | x | x |  | Implemented |
| `CLIENT.E2E.CHANGE_NOTIFY` | CHANGE_NOTIFY completes with FILE_ACTION_ADDED when another client creates a file | 3.2.4.18, 3.2.5.16 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.PREVIOUS_VERSIONS` | FSCTL_SRV_ENUMERATE_SNAPSHOTS (count first, then the size the server asks for) and opens with SMB2_CREATE_TIMEWARP_TOKEN | 3.2.4.3, 3.2.4.20.1 | x | x | x | x | x |  | Implemented |
| `CLIENT.E2E.DURABLE_RECONNECT` | A durable open survives the loss of the transport and is reopened on a new connection with its data | 3.2.4.4, 3.2.4.3.5 | x | x | x | x | x |  | Implemented |

Legend: `x` covered by at least one case, `-` not applicable to that dialect, `MISSING` applicable and implemented but without a case, `n/i` applicable but not implemented.
