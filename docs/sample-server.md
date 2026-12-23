# Sample server: share access options

`Sample.OpenCifsServer` serves one share. These options decide who may connect to it and with which access. Each has a key of the same name in the JSON configuration file (`sample.opencifs.server.json`), and a command-line option overrides the file. The server applies them through `OpenCifsServerOptions.AllowGuest`, `MapUnknownUsersToGuest` and `ShareAuthorizer` ([security.md](security.md#share-level-authorization)).

| Option | JSON key | Default | Effect |
| --- | --- | --- | --- |
| `--read-only [true\|false]` | `ReadOnly` | `false` | Serve the share read-only: every session's TREE_CONNECT MaximalAccess is at most `0x001200A9`, so creates, writes, renames and deletes fail with `STATUS_ACCESS_DENIED`. A bare `--read-only` means `true`. |
| `--allow-guest <bool>` | `AllowGuest` | `false` | Accept the guest account (`Guest`, any password) as a guest session. |
| `--map-unknown-users-to-guest <bool>` | `MapUnknownUsersToGuest` | `false` | With `--allow-guest`, a user name the server does not know becomes a guest. |
| `--allow-anonymous <bool>` | `AllowAnonymous` | `false` | Accept anonymous (null) sessions. |
| `--guest-access none\|read-only\|read-write` | `GuestAccess` | `read-only` (`"ReadOnly"`) | What a guest session may do on the share. |
| `--anonymous-access none\|read-only\|read-write` | `AnonymousAccess` | `none` (`"None"`) | What an anonymous session may do on the share. IPC$ stays open to it. |

With `--read-only`, `--guest-access` and `--anonymous-access` are limited to `read-only`. The startup report prints the result on its `Share access` line, for example `Share access: authenticated=ReadOnly, guest=ReadOnly, anonymous=None`.

Guest and anonymous sessions have no session key, so they cannot sign or encrypt. They are refused while the server requires either, which the sample does by default; pass `--require-signing false --require-encryption-for-smb3 false` with them ([smb311-and-authentication.md](smb311-and-authentication.md#guest-and-anonymous-sessions)).

Examples:

```
# A read-only share for the configured account.
dotnet run --project src/Sample.OpenCifsServer -- --share-path /srv/archive --read-only

# Guests read, nobody else but the account writes.
dotnet run --project src/Sample.OpenCifsServer -- --share-path /srv/public \
    --require-signing false --require-encryption-for-smb3 false \
    --allow-guest true --map-unknown-users-to-guest true

# Guests write too, and anonymous sessions read.
dotnet run --project src/Sample.OpenCifsServer -- --share-path /srv/drop \
    --require-signing false --require-encryption-for-smb3 false \
    --allow-guest true --guest-access read-write \
    --allow-anonymous true --anonymous-access read-only
```

With smbclient against the first example, `get` works and `put` fails:

```
$ smbclient //127.0.0.1/share -p 4450 -U alice%Password123! -c 'get notes.txt; put local.txt'
getting file \notes.txt of size 120 as notes.txt
NT_STATUS_ACCESS_DENIED opening remote file \local.txt
```
