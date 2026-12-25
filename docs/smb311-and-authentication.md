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

The server accepts NTLMv2 and, when a Kerberos acceptor is configured, Kerberos (see [Kerberos](#kerberos)). NTLMv1, NTLM2 session security, and LM-only responses fail with `STATUS_LOGON_FAILURE`. An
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

## Kerberos

The server accepts Kerberos V5 (RFC 4120, RFC 4121, [MS-KILE]) inside SPNEGO ([MS-SPNG]) and as a bare Kerberos
initial context token. The Kerberos code is managed and has no dependencies: it does not use the system GSSAPI or
SSPI, it does not read `/etc/krb5.conf` or `/etc/krb5.keytab`, and the server never talks to a KDC. The host supplies
the service keys and decides who each client principal is.

### Enabling Kerberos

Set `OpenCifsServerOptions.KerberosAcceptor`, or call `OpenCifsServerBuilder.WithKerberos`, with an
`IOpenCifsKerberosAcceptor`:

```csharp
IReadOnlyList<KerberosKeytabEntry> keytab = KerberosKeytab.ReadFile("/etc/opencifs/cifs.keytab");
OpenCifsServerOptions options = new OpenCifsServerOptions
{
    KerberosAcceptor = new OpenCifsKerberosKeytabAcceptor(keytab, context =>
        context.ClientRealm == "EXAMPLE.TEST"
            ? new OpenCifsKerberosPrincipalMapping(context.ClientName.ToString(), "EXAMPLE", context.ClientPrincipal)
            : null)
};
```

The acceptor has two methods:

- `GetServiceKeysAsync(OpenCifsKerberosKeyRequest)` returns the keys for the service principal the ticket names
  (`ServiceRealm`, `ServiceName` such as `cifs/files.example.test`, `EncryptionType`, `KeyVersionNumber`). The request
  also carries the connection's endpoints and the SMB 3.1.1 NETNAME context. A host can therefore keep different keys
  per realm, per service name, or per virtual host.
- `MapPrincipalAsync(OpenCifsKerberosPrincipalContext)` turns the authenticated client (realm, name, ticket times and
  flags, authorization data) into an `OpenCifsKerberosPrincipalMapping`, which supplies the user name, domain, and
  principal of the `OpenCifsServerSessionIdentity`. Return `null` to refuse the client.

`OpenCifsKerberosKeytabAcceptor` serves keys from MIT keytab entries (`KerberosKeytab.Read` or `ReadFile` reads
formats 0x0501 and 0x0502). By default it maps `name@REALM` to user `name` in domain `REALM`. Both methods are
asynchronous and run before the SESSION_SETUP is processed, so a host can fetch keys from a remote store.

Keys are chosen per ticket, not per share. SESSION_SETUP comes before TREE_CONNECT ([MS-SMB2] 3.3.5.5), so the share
is not known when the ticket is checked. A host that needs different keys per share must give each share its own
service principal (a host name) and pick the key by `ServiceName`.

With `AuthenticationMechanism` left at `Ntlm` the server accepts both NTLM and Kerberos. With
`OpenCifsAuthenticationMechanism.Kerberos` it accepts Kerberos only; validation then requires an acceptor.

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `KerberosAcceptor` | `null` | Enables Kerberos. Without it, Kerberos is neither offered nor accepted. |
| `KerberosEncryptionTypes` | all four AES types | Ticket and session key encryption types the server accepts: aes256-cts-hmac-sha1-96 and aes128-cts-hmac-sha1-96 (RFC 3962), aes256-cts-hmac-sha384-192 and aes128-cts-hmac-sha256-128 (RFC 8009). DES, triple DES and RC4-HMAC are not implemented and cannot be listed. |
| `KerberosMaximumClockSkew` | 5 minutes | Allowed difference between the authenticator time and the server clock, and slack on the ticket start and end times (1 second to 1 day). |
| `KerberosReplayCache` | in-memory per options instance | Records accepted authenticators until they fall out of the skew window. Servers that share a service principal behind a load balancer should share one `IOpenCifsKerberosReplayCache`. |

### Exchange ([MS-SMB2] 3.3.5.5, 3.3.5.5.3)

- When Kerberos is enabled, the NEGOTIATE response carries a SPNEGO NegTokenInit2 ([MS-SPNG] 2.2.1, 3.2.5.2). It lists
  MS-KRB5 (1.2.840.48018.1.2.2), KRB5 (1.2.840.113554.1.2.2), and NTLM unless the server is Kerberos only. Without an
  acceptor the buffer stays empty, as before.
- The server selects the first mechanism in the client's list that it supports ([RFC4178] 3.2). If that is Kerberos
  and the optimistic mechToken is an AP-REQ, the session completes in one leg with STATUS_SUCCESS. The response is an
  accept-completed negTokenResp whose supportedMech is the client's OID and whose responseToken is the AP-REP. If the
  client sent no optimistic token, the server answers accept-incomplete with supportedMech Kerberos, and the AP-REQ
  follows in the next leg. An optimistic token for a mechanism the server did not select is ignored.
- A bare Kerberos token (RFC 4121 4.1, TOK_ID 01 00) is accepted as well, and the response is the bare AP-REP token.
- Validation (RFC 4120 3.2.3) covers these checks:
  - the protocol version and message type;
  - no user-to-user tickets;
  - a ticket encryption type that is enabled, and a service key for the realm, name, type and kvno;
  - ticket decryption (key usage 2) and authenticator decryption (key usage 11) with the session key;
  - the client name and realm in the authenticator match the ticket;
  - the INVALID ticket flag is not set;
  - the ticket start and end times, and the clock skew;
  - the replay cache;
  - the GSS checksum 0x8003 (RFC 4121 4.1.1);
  - the host's mapping.
- When the client requests mutual authentication (the AP option or the GSS flag), the server returns an AP-REP. It is
  encrypted with key usage 12, echoes ctime and cusec, and carries a sequence number but no acceptor subkey. The GSS
  session key is therefore the authenticator subkey, or the ticket session key when the client sent no subkey.
  Session.SessionKey is its first 16 bytes. The SMB 3.x KDF uses those 16 bytes, and AES-256 ciphers use the full key
  ([MS-SMB2] 3.3.5.5.3, 3.2.5.3.1). Below SMB 3.0 the signing key is those 16 bytes as well.
- Reauthentication with Kerberos on an existing session ([MS-SMB2] 3.3.5.5.2) works the same way and keeps the
  session's keys.

### Status codes

[MS-SMB2] 3.3.5.5.3 has the server return the error of the security subsystem. It says SEC_E_INVALID_TOKEN "SHOULD be
treated as GSS_S_DEFECTIVE_TOKEN" and SEC_E_NO_CREDENTIALS as GSS_S_NO_CRED, and that other errors are GSS_S_FAILURE.
OpenCIFS returns:

| Condition | Kerberos error | SESSION_SETUP status |
| --- | --- | --- |
| AP-REQ cannot be decoded, wrong pvno or msg-type, Kerberos token that is not an AP-REQ | KRB_AP_ERR_BADVERSION, KRB_AP_ERR_MSG_TYPE | `SEC_E_INVALID_TOKEN` (0x80090308) |
| Ticket encryption type not implemented or not in `KerberosEncryptionTypes` | KDC_ERR_ETYPE_NOSUPP | `SEC_E_NO_CREDENTIALS` (0x8009030E) |
| No key for the service principal, or none with the ticket's kvno | KRB_AP_ERR_NOKEY, KRB_AP_ERR_BADKEYVER | `SEC_E_NO_CREDENTIALS` |
| Ticket or authenticator does not decrypt (wrong service key, modified ticket) | KRB_AP_ERR_BAD_INTEGRITY, KRB_AP_ERR_MODIFIED | `STATUS_LOGON_FAILURE` |
| Authenticator outside `KerberosMaximumClockSkew` | KRB_AP_ERR_SKEW | `STATUS_LOGON_FAILURE` |
| Replayed authenticator | KRB_AP_ERR_REPEAT | `STATUS_LOGON_FAILURE` |
| Ticket expired, not yet valid, or flagged INVALID | KRB_AP_ERR_TKT_EXPIRED, KRB_AP_ERR_TKT_NYV | `STATUS_LOGON_FAILURE` |
| Client name in the authenticator differs from the ticket, user-to-user ticket, checksum other than 0x8003 | KRB_AP_ERR_BADMATCH, KRB_AP_ERR_METHOD, KRB_AP_ERR_INAPP_CKSUM | `STATUS_LOGON_FAILURE` |
| Host mapping returns `null` or the acceptor throws | | `STATUS_LOGON_FAILURE` |

Samba also returns STATUS_LOGON_FAILURE for every ticket failure. The server log names the Kerberos error.

### Limitations

- The server sends no mechListMIC for Kerberos. A MIC is needed only when the server selects a mechanism the client
  did not list first ([RFC4178] 5). OpenCIFS selects Kerberos only when the client lists it first, so the case does not
  arise. A client that lists NTLM first gets NTLM, which has its own MIC handling.
- No acceptor subkey, no KRB-ERROR tokens (failures are SMB statuses only), and no DCE-style or user-to-user
  exchanges.
- PAC and other authorization data are passed to the mapping as `AuthorizationData` without being verified or
  decoded.

### Client

`OpenCifsClientCredential` takes Kerberos as follows: set `AuthenticationMechanism` to
`OpenCifsAuthenticationMechanism.Kerberos` and `KerberosCredential` to a service ticket the caller already holds. The
client does not contact a KDC. A ticket can be read from an MIT credential cache:

```csharp
IReadOnlyList<KerberosCredential> cache = KerberosCredentialCache.ReadFile("/tmp/krb5cc_1000");
KerberosCredential? ticket = KerberosCredentialCache.FindServiceCredential(
    cache, new KerberosPrincipalName(KerberosPrincipalName.NameServiceInstance, new[] { "cifs", "files.example.test" }));
await client.AuthenticateAsync(new OpenCifsClientCredential
{
    UserName = "alice",
    UserDomain = "EXAMPLE.TEST",
    AuthenticationMechanism = OpenCifsAuthenticationMechanism.Kerberos,
    KerberosCredential = ticket
});
```

The client sends SPNEGO with MS-KRB5 and KRB5 and the AP-REQ as the optimistic token. The AP-REQ has a fresh random
subkey, the 0x8003 checksum, and mutual authentication requested. The client then requires and verifies the AP-REP
(key usage 12, ctime and cusec), and takes the acceptor subkey, or else its own subkey, as the session key. It also
handles a server that selects Kerberos in a second leg. `KerberosInitiatorContext` (OpenCIFS.Security) is the same
initiator for callers that build their own exchange. Getting tickets from a KDC (AS-REQ and TGS-REQ) is not in scope.
Use `kinit` and `kvno`, or another Kerberos client, to fill the cache.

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
| `Security-KerberosCryptography` | RFC 3961 n-fold, RFC 3962 and RFC 8009 string-to-key and encryption vectors, keytab and ticket codec round trips |
| `Compliance-Kerberos` | Kerberos SESSION_SETUP for each AES type, raw and two-leg exchanges, the AP-REP, every status in the table above, the NEGOTIATE hint, options, and OpenCIFS.Client at SMB 3.1.1 and 2.1 |
| `Security-KerberosDockerInterop` (tag `docker`) | An MIT KDC in Docker: `smbclient --use-kerberos=required` with a ticket of each AES type, a wrong service key (NT_STATUS_LOGON_FAILURE), OpenCIFS.Client with a ticket from an MIT credential cache, and `mount.cifs sec=krb5`. The mount case skips on kernels built without CONFIG_CIFS_UPCALL, which includes Docker Desktop's |
| `Security-SessionSetup` | Resolver, NTLMv1 and LM refusal, guest and anonymous policy, identity, and session preauth keys |
| `Security-Smb311Loopback` | OpenCIFS.Client against the direct-TCP server with each cipher and signing algorithm |
| `Security-DockerInterop` (tag `docker`) | smbclient `-m SMB3_11` with each encryption and signing algorithm, `mount.cifs vers=3.1.1,seal`, Python smbprotocol, and OpenCIFS.Client against Samba smbd restricted to each cipher and signing algorithm |

To skip the Docker suite, set `OPENCIFS_SKIP_DOCKER=1` or pass `--exclude-tag docker`.
