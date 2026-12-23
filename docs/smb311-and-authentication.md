# SMB 3.1.1 and authentication

This page describes the SMB 3.1.1 negotiation, signing, and encryption that OpenCIFS implements, the server's
credential and guest model, and the Windows client settings that matter when a Windows machine connects to an
OpenCIFS server.

## SMB 3.1.1 is the default

SMB 3.1.1 is the default maximum dialect for `OpenCifsClientOptions`, `OpenCifsServerOptions`, and both builders.
There is no opt-in. The former `EnableSmb311Preview` option, `WithSmb311Preview()` builder methods, and the sample
server's `--enable-smb311-preview` flag are removed. To stay below SMB 3.1.1, set `MaximumDialect` to `Smb302` (or lower).

### Negotiate contexts ([MS-SMB2] 2.2.3.1, 3.3.5.4)

When the server selects SMB 3.1.1 it processes the client's negotiate contexts like this:

| Context | Server behavior |
| --- | --- |
| `PREAUTH_INTEGRITY_CAPABILITIES` | Exactly one is required. A missing or duplicate context, or one shorter than its declared counts, fails with `STATUS_INVALID_PARAMETER`. SHA-512 must be offered, or the request fails with `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP` (`0xC05D0000`). The response carries SHA-512 and a fresh 32-byte salt. |
| `ENCRYPTION_CAPABILITIES` | A duplicate or malformed context fails with `STATUS_INVALID_PARAMETER`. The server picks the first cipher in its own preference order that the client offers: AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM (`OpenCifsServerOptions.EncryptionCiphers`). With no common cipher the response still carries the context, with cipher `0`. No response context is sent when the client sent none. |
| `SIGNING_CAPABILITIES` | A duplicate context, `SigningAlgorithmCount` 0, or a short context fails with `STATUS_INVALID_PARAMETER`. The server picks AES-GMAC, then AES-CMAC, then HMAC-SHA256 (`OpenCifsServerOptions.SigningAlgorithms`), and answers AES-CMAC when nothing is common. The response carries a signing context only when the client sent one. |
| `COMPRESSION_CAPABILITIES`, `RDMA_TRANSFORM_CAPABILITIES` | Not supported, so ignored with no response context. A duplicate still fails with `STATUS_INVALID_PARAMETER`. |
| `NETNAME_NEGOTIATE_CONTEXT_ID`, `TRANSPORT_CAPABILITIES`, unknown types | Ignored. |

Other NEGOTIATE rules:

- `DialectCount` 0 fails with `STATUS_INVALID_PARAMETER`.
- No common dialect fails with `STATUS_NOT_SUPPORTED`.
- A second NEGOTIATE on a negotiated connection terminates the connection without a reply.
- `SMB2_GLOBAL_CAP_ENCRYPTION` is set only for SMB 3.0 and 3.0.2, and only when the client set it. For SMB 3.1.1,
  encryption support is signalled by the cipher in the encryption context.
- `SMB2_FLAGS_PRIORITY_MASK` bits in SMB 3.1.1 request headers are accepted and ignored.

### Preauthentication integrity and keys ([MS-SMB2] 3.3.5.4, 3.3.5.5.3, 3.1.4.2)

- `Connection.PreauthIntegrityHashValue` is the SHA-512 chain over the NEGOTIATE request as received and the response
  as sent.
- Each session starts from that value and adds every SESSION_SETUP request, plus every response that returns
  `STATUS_MORE_PROCESSING_REQUIRED`. The final request completes the KDF context.
- Signing and application keys are 128 bits.
- For AES-256-GCM and AES-256-CCM, the cipher keys are 256 bits, derived from the full session key with `L` = 256.
- The KDF reproduces the Microsoft published vectors ("SMB 3.1.1 Encryption in Windows 10", Open Specifications blog),
  which the `Security-Smb311Vectors` Touchstone suite checks.
- AES-GMAC signing uses the [MS-SMB2] 3.1.4.1 nonce: MessageId, then bit 0 set for server-to-client messages and bit 1
  set for CANCEL.
- `FSCTL_VALIDATE_NEGOTIATE_INFO` is not used with SMB 3.1.1. The OpenCIFS client does not send it on 3.1.1, and the
  server terminates the connection if it is received there ([MS-SMB2] 3.3.5.15.12).

### Encryption required

With `RequireEncryptionForSmb3` (the default), SMB 3.x sessions are encrypted.

- If an SMB 3.x connection cannot encrypt (SMB 3.1.1 with cipher 0, or SMB 3.0.x without `SMB2_GLOBAL_CAP_ENCRYPTION`),
  SESSION_SETUP fails with `STATUS_ACCESS_DENIED` ([MS-SMB2] 3.3.5.5).
- AES-CCM and AES-GCM fall back to a portable implementation (NIST SP 800-38C and SP 800-38D, constant-time tag
  comparison) when the platform has no AEAD support. This applies, for example, to `AesCcm` on macOS. The fallback is
  checked against the NIST and RFC 3610 vectors, and against the platform implementation where one exists.

## Credentials

Only NTLMv2 is accepted. NTLMv1, NTLM2 session security, and LM-only responses fail with `STATUS_LOGON_FAILURE`. An
unknown user, a wrong password, a declined resolver lookup, and a resolver exception all return the same
`STATUS_LOGON_FAILURE` response. An unknown user is verified against a random decoy hash, so the work done is the same
in every case. NTLMv2 proofs are compared in constant time.

### Static accounts

`OpenCifsServerHost.RegisterAccount`, `OpenCifsServerHostBuilder.AddAccount`, and `OpenCifsServerBuilder.AddUser`
register user names. Only the NT one-way function value of the password is stored: MD4 of the UTF-16LE password,
[MS-NLMP] 3.3.2.

```csharp
OpenCifsServer server = new OpenCifsServerBuilder()
    .AddUser("alice", "Password123!", "WORKGROUP")
    .Build();
```

`OpenCifsServerStaticCredentialResolver` is the same store as a standalone `IOpenCifsCredentialResolver`
(`AddUser`, `AddUserNtHash`, `RemoveUser`, `Contains`). A user registered with an empty domain matches any domain.
User names are case-insensitive.

### Credential resolver

To look users up in a host-owned store, implement `IOpenCifsCredentialResolver` and pass it to `WithCredentialResolver`
or `OpenCifsServerOptions.CredentialResolver`. The resolver gets the user name, domain, and workstation, and returns
one of these:

- `OpenCifsServerCredential.FromNtHash(hash)`
- `OpenCifsServerCredential.FromPassword(password)`
- `null`, to decline the user.

Static accounts are checked first. The direct-TCP server calls the resolver before it dispatches the SESSION_SETUP
and before it takes the connection's setup gate, so a slow store holds up only the session being set up. Requests of
other connections and sessions keep running, so the resolver must be thread safe.

```csharp
public sealed class DirectoryResolver : IOpenCifsCredentialResolver
{
    public async ValueTask<OpenCifsServerCredential?> ResolveAsync(OpenCifsServerCredentialRequest request, CancellationToken cancellationToken = default)
    {
        byte[]? ntHash = await LookUpNtHashAsync(request.UserName, request.UserDomain, cancellationToken).ConfigureAwait(false);
        return ntHash == null ? null : OpenCifsServerCredential.FromNtHash(ntHash, principal: request.UserName);
    }
}
```

### Session identity

After authentication the server creates an `OpenCifsServerSessionIdentity`. It carries these values:

- `SessionId`, `UserName`, `UserDomain`, and `Workstation`
- `IsGuest`, `IsAnonymous`, and `HasSessionKey`
- `AuthenticationMechanism`
- the resolver's `Principal`

It is passed to the authenticated-session callback (`OpenCifsServerAuthenticatedSessionContext.Identity`) and the
tree-connect callback (`OpenCifsServerTreeConnectContext.Identity`), and it is available from
`OpenCifsServerHost.TryGetSessionIdentity`. If the authenticated-session callback returns a status, the session setup
fails with that status and no session is kept.

## Session reauthentication

### Server ([MS-SMB2] 3.3.5.5, 3.3.5.5.2, 3.3.5.5.3)

A SESSION_SETUP whose SessionId names a Valid session of the connection reauthenticates that session (3.3.5.5 step 6,
a SHOULD that Windows follows). The server has no session expiry, so Session.State Expired (step 5) never occurs.

- A leg with an initial GSS token (an SPNEGO NegTokenInit, or a raw NTLM NEGOTIATE_MESSAGE) starts a new exchange on
  the existing SessionId; any other leg continues it. Every `STATUS_MORE_PROCESSING_REQUIRED` response carries the same
  SessionId.
- The session stays Valid while the exchange runs: 3.3.5.5.2 moves only an Expired session to InProgress, so the
  session's other requests (READ, CREATE, ECHO, and so on) are processed as usual.
- On success the session keeps `Session.SessionKey` (3.3.5.5.2: "the existing Session.SessionKey will be retained";
  3.3.5.5.3 step 6 sets it only if it is NULL) and its signing, application, encryption and decryption keys (steps 7,
  8 and 11 apply only when "the request is not for session reauthentication"). Its opens and tree connects stay usable.
- The final response is signed with the existing signing key (step 12). On a signed session the intermediate
  responses are signed too, since their requests were (3.3.4.1.1). On an encrypting session the legs arrive encrypted
  and every response is encrypted with the existing key (3.3.4.1.4: "any response to a client request for which
  Request.IsEncrypted is TRUE").
- On SMB 3.1.1 the session preauthentication hash is not touched: 3.3.5.5.3 hashes the legs only when "this is not a
  session reauthentication request", and no key is derived from it again.
- The security context is kept. 3.3.5.5.3 step 3: "If Session.SecurityContext is not NULL ... no changes are
  necessary", and `Session.UserName` comes from that context. A reauthentication with another user's valid credentials
  therefore succeeds, and the session still acts as the user that established it (the tree-connect callback's
  `Identity` and the caller context are unchanged). The spec has no rule that refuses it for a Valid session; the
  `src_name` check that fails with `STATUS_NOT_SUPPORTED` applies to session binding only (3.3.5.5 step 4). The
  authenticated-session callback is not called again.
- If the authentication fails (for example `STATUS_LOGON_FAILURE` for a wrong password), the server removes the session,
  closes every open in it, frees its tree connects, and returns the error (3.3.5.5.3). Later requests on the SessionId
  fail with `STATUS_USER_SESSION_DELETED` (3.3.5.2.9). The error response is signed or encrypted with the removed
  session's keys when the request was.

### Client ([MS-SMB2] 3.2.4.2.3.1, 3.2.5.1.6, 3.2.5.3.2)

`OpenCifsClientConnection.ReauthenticateAsync(OpenCifsClientCredential? credential = null, CancellationToken)` (and
`TryReauthenticateAsync`) runs the SESSION_SETUP exchange on the session's SessionId with `PreviousSessionId` 0. Without
a credential it uses the one the session was authenticated with. The legs are signed with the existing signing key on a
session that requires signing (3.2.4.1.1) and encrypted on a session that encrypts (3.2.4.1.8); the session keys are not
regenerated (3.2.5.3.2).

When a response carries `STATUS_NETWORK_SESSION_EXPIRED`, the client reauthenticates the session with the remembered
credential and retries the request once with a new MessageId (3.2.5.1.6). A compound is retried when every response in
it has that status. If the reauthentication fails, the request fails with its status and the client terminates the
session: the server has already removed it (3.3.5.5.3), so the client closes the connection and its tree and open
handles become unusable.

## Guest and anonymous sessions

Both are off by default.

| Option | Effect |
| --- | --- |
| `AllowGuest` | The user named `GuestUserName` (default `Guest`; user names compare case-insensitively), with any password, gets a guest session. |
| `MapUnknownUsersToGuest` | With `AllowGuest`, a user the server does not know becomes a guest (Samba's `map to guest = bad user`). A known user with a wrong password still fails, and so does a resolver exception. |
| `AllowAnonymous` | An anonymous AUTHENTICATE (empty user name, empty NT response, empty or one-byte zero LM response, [MS-NLMP] 3.2.5.1.2) gets a null session. Without it, the request fails with `STATUS_LOGON_FAILURE`. |

Guest and anonymous sessions follow [MS-SMB2] 3.3.5.5.3 exactly:

- They have no session key, so no signing, encryption, or application keys.
- The final SESSION_SETUP response is not signed.
- `SessionFlags` is `SMB2_SESSION_FLAG_IS_GUEST` (0x0001) or `SMB2_SESSION_FLAG_IS_NULL` (0x0002).
- The session is refused with `STATUS_ACCESS_DENIED` when the server requires signing (`RequireSigning`, the default),
  when the client sets `SMB2_NEGOTIATE_SIGNING_REQUIRED`, or when SMB 3.x encryption is required
  (`RequireEncryptionForSmb3`, the default).

A guest-capable server therefore needs all three of these:

```csharp
OpenCifsServer server = new OpenCifsServerBuilder()
    .WithSigningRequired(false)
    .WithSmb3EncryptionRequired(false)
    .WithGuestAccess(allowGuest: true)
    .Build();
```

A session that is let in is not yet let into a share. Under the default share policy (`OpenCifsShareAccessPolicy.Default`) a guest connects to disk shares read-only (MaximalAccess `0x001200A9`) and an anonymous session is refused with `STATUS_ACCESS_DENIED` at TREE_CONNECT. IPC$ is open to both. To let guests write, or anonymous sessions read, give the server or the share a policy that says so; see [security.md](security.md#share-level-authorization):

```csharp
OpenCifsServer server = new OpenCifsServerBuilder()
    .WithSigningRequired(false)
    .WithSmb3EncryptionRequired(false)
    .WithGuestAccess(allowGuest: true, allowAnonymous: true)
    .WithShareAuthorizer(new OpenCifsShareAccessPolicy(
        OpenCifsShareAccessLevel.ReadWrite,
        OpenCifsShareAccessLevel.ReadWrite,
        OpenCifsShareAccessLevel.ReadOnly))
    .AddShare("public", share => share.UseLocalFileSystem("/srv/public"))
    .AddShare("archive", share => share.UseLocalFileSystem("/srv/archive").ReadOnly())
    .Build();
```

## Windows client settings for guest access

These settings were checked on 2026-12-21 against Microsoft Learn: "Enable insecure guest logons in SMB2 and SMB3 for
Windows client and Windows Server" (updated 2026-02-16) and "Control SMB signing behavior" (updated 2025-09-15).

- Windows 10 Enterprise, Pro for Workstations, and Education, Windows Server 2019 and later, and Windows 11 Pro since
  build 25267 refuse insecure guest logons by default, even when the server offers guest access.
- Windows 11 version 24H2 Enterprise, Pro, and Education require SMB signing for outbound and inbound connections by
  default. Windows Server 2025 requires outbound signing. Windows 11 24H2 Home requires neither. Required signing also
  blocks guest access, because a guest session has no key to sign with.

So a Windows 11 24H2 Pro client connects to an OpenCIFS guest share only after an administrator changes both settings.

To enable insecure guest logons:

- Group Policy: Computer Configuration\Administrative Templates\Network\Lanman Workstation\Enable insecure guest logons.
  Set it to Enabled.
- PowerShell: `Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force`

To stop requiring client signing:

- Group Policy: Computer Configuration\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft
  network client: Digitally sign communications (always). Set it to Disabled.
- PowerShell: `Set-SmbClientConfiguration -RequireSecuritySignature $false`

Microsoft recommends against both changes. The secure alternative is a real account: register a user with `AddUser`
or a resolver, and leave signing and encryption required. Windows 11 24H2 and later then connects with SMB 3.1.1,
signing, and encryption with no client changes.

## Tests

| Suite | Coverage |
| --- | --- |
| `Security-Aead` | NIST SP 800-38C, RFC 3610, and GCM specification vectors; the portable AES-CCM and AES-GCM against the platform implementations |
| `Security-Smb311Vectors` | Microsoft preauth hash, KDF, signing, and transform vectors (AES-128-GCM and AES-128-CCM), plus AES-256 and GMAC reference values |
| `Security-NegotiateContexts` | Every negotiate-context MUST, positive and malformed, with exact status codes |
| `Security-NegotiateDialects` | Unrecognized values in the NEGOTIATE and VALIDATE_NEGOTIATE_INFO Dialects arrays: ignored, greatest common dialect selected, STATUS_NOT_SUPPORTED when none is common. Repeated dialects, undefined SecurityMode bits, and an all-zero ClientGuid are accepted as received |
| `Security-SessionSetup` | Resolver, NTLMv1 and LM refusal, guest and anonymous policy, identity, and session preauth keys |
| `Security-Smb311Loopback` | OpenCIFS.Client against the direct-TCP server with each cipher and signing algorithm |
| `Security-DockerInterop` (tag `docker`) | smbclient `-m SMB3_11` with each encryption and signing algorithm, `mount.cifs vers=3.1.1,seal`, Python smbprotocol, and OpenCIFS.Client against Samba smbd restricted to each cipher and signing algorithm |

To skip the Docker suite, set `OPENCIFS_SKIP_DOCKER=1` or pass `--exclude-tag docker`.
