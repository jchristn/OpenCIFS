# Path containment and handle isolation

This page covers two guarantees. First, no client request reaches a host path outside a share's root. Second, the identifiers the server hands out (FileIds, TreeIds, SessionIds, durable handles) work only for the session, tree connect and connection that received them. It describes what the server checks, the status a client gets when a check fails, and what the checks do not cover. Resource limits and malformed input are covered in [limits.md](limits.md).

The suites that check all of this are `Hardening-PathNames`, `Hardening-Symlinks` and `Hardening-HandleIsolation` in `src/Test.Shared/Hardening`:

```
dotnet Test.Automated/bin/Release/net10.0/Test.Automated.dll --suite Hardening-PathNames,Hardening-Symlinks,Hardening-HandleIsolation --no-color
```

## Client names

Every name in a CREATE, a FileRenameInformation target or a QUERY_DIRECTORY pattern is normalized before it reaches an `IOpenCifsFileSystem`. A name that reaches the file system is share-relative, uses `\` separators, has no `.` or `..` components and no empty components, and every component is a valid [MS-FSCC] 2.1.5 file name.

| Name | Result | Source |
| --- | --- | --- |
| Starts with `\` or `/` (including `\\host\share\x`, `\\?\C:\x`, `\??\C:\x`) | CREATE: `STATUS_INVALID_PARAMETER`. Rename target: the leading separator is trimmed. | [MS-SMB2] 2.2.13, 3.3.5.9 |
| `.` and `..` components | Resolved before the lookup. `..` at the share root stays at the root, so `..\..\x` is `x`. | [MS-FSCC] 2.1.5.1; [MS-SMB2] 3.3.5.9 and footnote 304 |
| `/` inside a name | A separator, like `\`. It is replaced before `.` and `..` are resolved, so a host path component never contains it, on any host. | [MS-FSCC] 2.1.5.2 does not allow `/` in a component, so reading it as a separator removes no valid name |
| Empty component (`a\\b`, `a//b`) | `STATUS_OBJECT_NAME_INVALID` | [MS-FSCC] 2.1.5.1 |
| NUL, 0x01 to 0x1F, `" * < > ? \|` in a component | `STATUS_OBJECT_NAME_INVALID` | [MS-FSCC] 2.1.5.2; [MS-FSA] 2.1.5.1 |
| `:` (drive letters such as `C:\x`, named streams such as `f:s`, `f:s:$DATA`, `d::$INDEX_ALLOCATION`) | CREATE: `STATUS_OBJECT_NAME_INVALID`. Rename target: `STATUS_NOT_SUPPORTED`. No host file with a colon in its name is ever created. `f::$DATA` names the default stream of `f`. | [MS-FSCC] 2.1.5.3; [MS-FSA] 2.1.5.1; [MS-SMB2] 3.3.5.21.1 |
| Component longer than 255 characters | `STATUS_OBJECT_NAME_INVALID` | [MS-FSA] 2.1.5.1 |
| Path longer than the host allows (PATH_MAX) | The host refuses it, and the client gets `STATUS_ACCESS_DENIED`. The connection stays up. | Implementation-specific |
| Trailing dots or spaces (`.. `, `...`, `x.`) | Ordinary names, never parent references. On Windows the containment check below also catches any host-level trimming. | |
| FileRenameInformation or FileLinkInformation with a non-zero RootDirectory | `STATUS_INVALID_PARAMETER` | [MS-SMB2] 2.2.39, 3.3.5.21.1 |
| FileLinkInformation (hard links) | `STATUS_NOT_SUPPORTED`. The shipped file systems create no hard links. | [MS-SMB2] 3.3.5.21.1 |
| QUERY_DIRECTORY pattern with `\`, `/`, `:` or a control character | `STATUS_OBJECT_NAME_INVALID`. A pattern only matches entries of the directory being enumerated. | [MS-FSA] 2.1.5.6.3 |

The only IOCTL that takes a path is FSCTL_DFS_GET_REFERRALS. It matches the path against configured referrals and never passes it to a file system.

## Symbolic links in a local share

`OpenCifsServerLocalFileSystem` serves a directory on a host disk, and that directory can contain symbolic links (or, on Windows, junctions) that someone created on the host. [MS-SMB2] 3.3.5.9 is written for links the object store exposes to clients: such a link is never evaluated by the server, and an open through it fails with `STATUS_STOPPED_ON_SYMLINK` and a Symbolic Link Error Response ([MS-SMB2] 2.2.2.2.1). The local file system does not expose host links that way. It returns no reparse data, answers FSCTL_GET_REPARSE_POINT with `STATUS_NOT_SUPPORTED`, and does not report `FILE_ATTRIBUTE_REPARSE_POINT` for a link. A host link is therefore part of how the store finds an object, not an object clients can see. The policy is:

- **A link whose target resolves inside the share root is followed.** Clients see the entry it points at, as on a Samba share with `wide links = no`.
- **A path that resolves outside the share root is refused with `STATUS_ACCESS_DENIED`.** This covers a link anywhere in the path, a chain of links, a dangling link, and `..` after a link. To clients, an object outside the share is not part of the share's object store, so the result is the status for an object the caller may not open ([MS-FSA] 2.1.5.1). Nothing outside the root is created, opened, truncated, renamed over or deleted. A loop of links, or more than 40 links in one path, is refused the same way.
- **Directory enumeration omits links that leave the share,** so their targets' names, sizes and times are never reported.

There is no setting to change this. Choosing `STATUS_STOPPED_ON_SYMLINK` instead would mean returning the link target to the client and reporting every link as a reparse point everywhere. A client that then follows a target outside the share would leave the share on its own side, which adds nothing here.

How the check works: before every host call (lookup, open, create, rename source and target, delete, query and set information, enumeration, timestamp updates, and also calls made through an existing handle) the file system resolves the path the way the operating system will. It replaces every existing link component with its target and applies `..` to the path resolved so far. It then requires the result to be the resolved share root or below it. The root is resolved the same way, so a root reached through a link (macOS `/var` is a link to `/private/var`) compares correctly. The comparison is case-insensitive when the root's volume is case-insensitive (the default on macOS APFS and on Windows). A case variant of a link's name finds the same link, so it gets the same answer.

### Limits

- **Check and use are separate steps.** A process on the host that replaces a directory with a link between the check and the host call is not stopped. .NET has no portable way to open a path relative to a directory handle without following links (`openat` with `O_NOFOLLOW` on every component). SMB clients cannot create symbolic links through this server, so only someone with local access to the share's directory can win that race. Do not export a directory that untrusted local users can write to. A directory swapped after a client opened it is refused on the next call that uses its path. Reads and writes on an already open file go through the host handle, which still refers to the original file.
- **Hard links and mount points are not detected.** A hard link to a file outside the share, or a file system mounted below the root, is served like any other file or directory. Only the host administrator can create either.
- The root itself is trusted. If the configured root path is a link, the share is wherever that link points.

## Handle isolation

The server looks up every FileId in the open table of the session that sent the request, and checks the open's tree connect against the request's TreeId. The persistent and volatile halves must both match.

| Request | Result | Source |
| --- | --- | --- |
| READ, WRITE, FLUSH, LOCK, IOCTL, QUERY_INFO, SET_INFO, QUERY_DIRECTORY, CHANGE_NOTIFY or CLOSE with a FileId from another session (same or other user, same or other connection), another tree connect of the same session, after CLOSE, or with one half changed | `STATUS_FILE_CLOSED` | [MS-SMB2] 3.3.5.10 to 3.3.5.21 |
| Any request with a TreeId the session does not have (another session's, or after TREE_DISCONNECT) | `STATUS_NETWORK_NAME_DELETED` | [MS-SMB2] 3.3.5.2.11 |
| Any request with a SessionId the connection does not have (another connection's, or after LOGOFF) | `STATUS_USER_SESSION_DELETED` | [MS-SMB2] 3.3.5.2.9 |
| DHnC or DH2C of a durable open that another user created | `STATUS_ACCESS_DENIED`, and the open stays available to its owner | [MS-SMB2] 3.3.5.9.7 step 8, 3.3.5.9.12 |
| DH2C with a CreateGuid that is not the open's | `STATUS_OBJECT_NAME_NOT_FOUND` | [MS-SMB2] 3.3.5.9.12 |
| FSCTL_SRV_REQUEST_RESUME_KEY, FSCTL_SRV_COPYCHUNK, FSCTL_SRV_COPYCHUNK_WRITE | `STATUS_NOT_SUPPORTED`: server-side copy is not implemented, so a resume key cannot carry one session's open to another | [MS-SMB2] 3.3.5.15 |

Durable owners are compared by user name and domain. Two guest sessions, or two anonymous sessions, are the same principal and can reconnect each other's durable opens.

## Access checks on write paths

The server keeps the access each open was granted and checks it on every write path:

- WRITE needs FILE_WRITE_DATA or FILE_APPEND_DATA ([MS-SMB2] 3.3.5.13).
- SET_INFO FileEndOfFileInformation and FileAllocationInformation need FILE_WRITE_DATA.
- FileBasicInformation needs FILE_WRITE_ATTRIBUTES.
- FileRenameInformation and FileDispositionInformation need DELETE ([MS-SMB2] 3.3.5.21.1).
- READ needs FILE_READ_DATA ([MS-SMB2] 3.3.5.12).

LOCK has no access check ([MS-FSA] 2.1.5.8), so an open with only FILE_READ_ATTRIBUTES can lock a range. FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA, FSCTL_SET_REPARSE_POINT, FSCTL_DELETE_REPARSE_POINT and FSCTL_SET_OBJECT_ID are not implemented (`STATUS_NOT_SUPPORTED`) and change nothing.

The server has no share-level permissions: no read-only shares and no per-share ACLs. Every authenticated session, guest and anonymous sessions included (when `AllowGuest` or `AllowAnonymous` is on), is granted full access to every disk share (TREE_CONNECT MaximalAccess `0x001F01FF`). A host that needs read-only or per-user shares can refuse requests from `OpenCifsServerRequestCallbacks` (`TreeConnectCallback`, `CreateCallback`), or wrap the share's `IOpenCifsFileSystem` and fail the calls it does not allow.
