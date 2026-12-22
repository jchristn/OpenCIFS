namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Client entries of the compliance inventory: what [MS-SMB2] 3.2 requires of OpenCIFS.Client pinned to one dialect.
    /// </summary>
    internal static class ComplianceCatalogClient
    {
        internal static IEnumerable<ComplianceCatalogEntry> Entries()
        {
            List<ComplianceCatalogEntry> entries = new List<ComplianceCatalogEntry>();

            // Requests on the wire (recorded by a proxy between the client and the server).
            entries.Add(Entry("CLIENT.NEGOTIATE.DIALECTS", "NEGOTIATE is the first request, MessageId 0, offering exactly the pinned dialect", "3.2.4.2.2.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.NEGOTIATE.SECURITY_MODE", "NEGOTIATE SecurityMode is SIGNING_ENABLED plus SIGNING_REQUIRED when the client requires signing", "3.2.4.2.2.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.NEGOTIATE.CLIENT_GUID", "NEGOTIATE ClientGuid is the client's non-zero global GUID", "3.2.4.2.2.2", ComplianceCatalog.Smb21AndLater));
            entries.Add(Entry("CLIENT.NEGOTIATE.CAPABILITIES", "NEGOTIATE Capabilities: no 2.1/3.x bits on 2.0.2, at most DFS|LEASING|LARGE_MTU on 2.1, ENCRYPTION exactly when the client encrypts on 3.x", "2.2.3, 3.2.4.2.2.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.NEGOTIATE.CONTEXTS", "NEGOTIATE carries one SHA-512 preauth context with a salt, an encryption context and a signing context, 8-byte aligned", "2.2.3.1, 3.2.4.2.2.2", ComplianceCatalog.Smb311Only));
            entries.Add(Entry("CLIENT.NEGOTIATE.NO_CONTEXTS", "Below 3.1.1, NEGOTIATE has ClientStartTime 0 and no negotiate context list", "2.2.3", ComplianceCatalog.BelowSmb311));
            entries.Add(Entry("CLIENT.HEADER.CREDIT_CHARGE", "CreditCharge is 0 on 2.0.2; on 2.1+ 1 per request and (size - 1) / 65536 + 1 for READ, WRITE, IOCTL and QUERY_DIRECTORY", "2.2.1.2, 3.1.5.2, 3.2.4.1.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.HEADER.MESSAGE_ID", "MessageIds start at 0, take the lowest free sequence numbers (a range per multi-credit request), are never reused and stay inside the granted window", "3.2.4.1.3, 3.2.4.1.6", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.HEADER.CREDIT_REQUEST", "Every request asks for at least the credits it consumes, never 0", "3.2.4.1.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.HEADER.SESSION_TREE_ID", "SessionId 0 on NEGOTIATE, Session.SessionId afterwards; TreeId of the tree on tree-scoped commands, 0 on ECHO", "2.2.1.2, 3.2.4.1.1", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.SIGNING.REQUESTS", "Every request after SESSION_SETUP on a signing-required session has SMB2_FLAGS_SIGNED and a valid signature", "3.1.4.1, 3.2.4.1.1", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.COMPOUND.RELATED", "Related compounds: 8-byte aligned members, NextCommand chain, RELATED_OPERATIONS after the first, FileId all ones after CREATE, each member signed", "3.2.4.1.4", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.CANCEL", "CANCEL reuses the MessageId (and AsyncId after an interim response), consumes no sequence number, is signed, and the request completes STATUS_CANCELLED", "3.2.4.24", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.VALIDATE_NEGOTIATE", "A signed FSCTL_VALIDATE_NEGOTIATE_INFO after the first TREE_CONNECT carries the NEGOTIATE's values; never sent on 2.x or 3.1.1", "3.2.5.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.ENCRYPTION.REQUESTS", "On an encrypted session every request after SESSION_SETUP is in a TRANSFORM_HEADER with a fresh nonce and the right sizes, and not signed", "2.2.41, 3.1.4.3, 3.2.4.1.8", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.LEASE.CONTEXT", "No lease on 2.0.2; SMB2_CREATE_REQUEST_LEASE on 2.1; SMB2_CREATE_REQUEST_LEASE_V2 with Epoch 0 on 3.x", "3.2.4.3.8", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.DURABLE.CONTEXT", "DHnQ on 2.x, DH2Q with a new CreateGuid and Reserved 0 on 3.x, never both", "3.2.4.3.5", ComplianceCatalog.AllDialects));

            // Responses the client must reject or handle (a scripted server).
            entries.Add(Entry("CLIENT.RESPONSE.DIALECT_NOT_OFFERED", "A NEGOTIATE response selecting a dialect the client did not offer fails the connection and closes it", "3.2.5.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.RESPONSE.PREAUTH_CONTEXT", "A 3.1.1 NEGOTIATE response with no preauth integrity context, or two, fails the connection", "3.2.5.2", ComplianceCatalog.Smb311Only));
            entries.Add(Entry("CLIENT.RESPONSE.CIPHER_ZERO", "Ciphers[0] = 0 leaves the connection without encryption, and the session runs signed and unencrypted", "3.2.5.2", ComplianceCatalog.Smb311Only));
            entries.Add(Entry("CLIENT.RESPONSE.UNSIGNED_SESSION_SETUP", "An unsigned final SESSION_SETUP response on 3.1.1 fails the authentication", "3.2.5.3.1", ComplianceCatalog.Smb311Only));
            entries.Add(Entry("CLIENT.RESPONSE.UNSIGNED", "An unsigned response on a signing-required session is discarded, not accepted", "3.2.5.1.3", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.RESPONSE.BAD_SIGNATURE", "A response whose signature does not verify is discarded, not accepted", "3.2.5.1.3", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.RESPONSE.PENDING", "An interim STATUS_PENDING response makes the request async; the final response completes it and both grants count", "3.2.5.1.4, 3.2.5.1.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.RESPONSE.ZERO_CREDITS", "Responses that grant 0 credits are accepted and the client keeps using the credits it holds", "3.2.5.1.4", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.RESPONSE.ERROR_BODY", "An error response with the StructureSize 9 ERROR body returns its status to the application and leaves the session usable", "2.2.2, 3.2.5.1", ComplianceCatalog.AllDialects));
            entries.Add(new ComplianceCatalogEntry(
                "CLIENT.RESPONSE.SESSION_EXPIRED",
                ComplianceArea.Client,
                "STATUS_NETWORK_SESSION_EXPIRED makes the client reauthenticate the session and retry",
                "3.2.5.1.6",
                ComplianceCatalog.AllDialects,
                ComplianceSupport.NotImplemented,
                "OpenCIFS.Client has no session reauthentication; the request fails with the status."));

            // Response dispatch, lease epochs and the end of a session (a scripted server).
            entries.Add(Entry("CLIENT.DISPATCH.BREAK_DEFERRED", "An OPLOCK_BREAK notification that arrives while a request is in flight, or while an abandoned response is drained, is kept for the break waiter and never taken for a response", "3.2.5.1.2, 3.2.5.19", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.DISPATCH.BREAK_ROUTING", "Pending oplock and lease break notifications each reach the waiter for their kind, whichever arrived first", "3.2.5.19.1, 3.2.5.19.2", ComplianceCatalog.Smb21AndLater));
            entries.Add(Entry("CLIENT.DISPATCH.DISCARD_UNMATCHED", "A MessageId 0xFFFFFFFFFFFFFFFF message that is not an OPLOCK_BREAK, and a response to no outstanding request, are discarded", "3.2.5.1.2", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.DISPATCH.COMPOUND_PENDING", "A compound member answered with an interim STATUS_PENDING stays pending until its final asynchronous response", "3.2.5.1.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.LEASE.EPOCH_CREATE", "File.LeaseEpoch takes the Epoch of SMB2_CREATE_RESPONSE_LEASE_V2 when it advances; the same or an older epoch changes nothing", "3.2.4.3.8, 3.2.5.7.5", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.LEASE.EPOCH_BREAK", "A Lease Break Notification is applied when NewEpoch advances File.LeaseEpoch and ignored (not acknowledged) when stale; a skipped epoch with the same state means purge", "2.2.23.2, 3.2.5.19.2", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.LEASE.EPOCH_RECONNECT", "Reestablishing a leased durable open sends LeaseState = File.LeaseState and Epoch = File.LeaseEpoch", "2.2.13.2.10, 3.2.4.4", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.LOGOFF.BOUNDED", "DisposeAsync and DisconnectAsync end the session in bounded time (DisconnectTimeoutMs, cancellation) when TREE_DISCONNECT or LOGOFF is not answered or the server is gone", "3.2.4.22, 3.2.4.23, 3.2.6.1", ComplianceCatalog.AllDialects));

            // End to end, per dialect, against the in-process server and Samba in Docker.
            entries.Add(Entry("CLIENT.E2E.SIGNING_REQUIRED", "Against a signing-required server: negotiate the pinned dialect, session, tree, file I/O, info, directory, rename, delete, lock, compounds, notify, echo", "3.2.4, 3.2.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.E2E.ENCRYPTION_REQUIRED", "Against an encryption-required server: the same workload on an encrypted session with the negotiated cipher", "3.2.4.1.8, 3.2.5.3.1", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.E2E.SAMBA", "The signed workload against Samba smbd pinned to the dialect", "3.2.4, 3.2.5", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.E2E.SAMBA_ENCRYPTED", "The encrypted workload against Samba smbd pinned to the dialect with smb encrypt = required", "3.2.4.1.8", ComplianceCatalog.Smb3x));
            entries.Add(Entry("CLIENT.E2E.OPLOCK_BREAK", "A Batch oplock holder acknowledges an OPLOCK_BREAK caused by another client, which then opens the file", "3.2.5.19.1, 3.2.5.19.3", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.E2E.LEASE_BREAK", "A lease holder acknowledges a lease break caused by another client, which then opens the file", "3.2.5.19.2, 3.2.5.19.4", ComplianceCatalog.Smb21AndLater));
            entries.Add(Entry("CLIENT.E2E.CHANGE_NOTIFY", "CHANGE_NOTIFY completes with FILE_ACTION_ADDED when another client creates a file", "3.2.4.18, 3.2.5.16", ComplianceCatalog.AllDialects));
            entries.Add(Entry("CLIENT.E2E.DURABLE_RECONNECT", "A durable open survives the loss of the transport and is reopened on a new connection with its data", "3.2.4.4, 3.2.4.3.5", ComplianceCatalog.AllDialects));
            return entries;
        }

        private static ComplianceCatalogEntry Entry(string id, string title, string section, SmbDialect[] dialects)
        {
            return new ComplianceCatalogEntry(id, ComplianceArea.Client, title, section, dialects, ComplianceSupport.Implemented);
        }
    }
}
