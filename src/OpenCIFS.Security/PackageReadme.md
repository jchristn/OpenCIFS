# OpenCIFS.Security

Security primitives for OpenCIFS: NTLMv2, Kerberos V5, SPNEGO, SMB signing, SMB3 encryption, preauthentication integrity, and SMB key derivation.

OpenCIFS 0.3.0 is alpha software: the public API can still change between 0.x releases.

## Scope

- NTLMv2 challenge, response, and MIC computation ([MS-NLMP]), with NTLMv1 and LM responses refused
- Kerberos V5 in managed code: AES-CTS-HMAC-SHA1-96 (RFC 3962) and AES-CTS-HMAC-SHA2 (RFC 8009) encryption and string-to-key, the AP-REQ and AP-REP messages and GSS-API framing (RFC 4120, RFC 4121), MIT keytab and credential cache readers, and an initiator (`KerberosInitiatorContext`) that works from a caller-supplied service ticket
- SPNEGO token encoding and mechanism negotiation ([RFC4178])
- SMB signing with HMAC-SHA256, AES-CMAC, and AES-GMAC ([MS-SMB2] 3.1.4.1)
- SMB3 transform encryption with AES-128-CCM, AES-128-GCM, AES-256-CCM, and AES-256-GCM, with portable managed AES-CCM and AES-GCM used where the platform has none (macOS)
- SHA-512 preauthentication integrity hashing and the SP800-108 key derivation for SMB 3.0 through 3.1.1

`OpenCIFS.Security` is an advanced dependency package. Most consumers should use it transitively through `OpenCIFS.Client` or `OpenCIFS.Server` instead of taking a direct dependency.

## Install

```powershell
dotnet add package OpenCIFS.Security
```

The implementations are checked against the NIST, RFC 3610, and Microsoft SMB 3.1.1 test vectors in the repository's `Security-*` suites. The Kerberos code is checked against the RFC 3961, RFC 3962 and RFC 8009 vectors and against an MIT KDC. It does not talk to a KDC; DES, triple DES and RC4-HMAC are not implemented.
