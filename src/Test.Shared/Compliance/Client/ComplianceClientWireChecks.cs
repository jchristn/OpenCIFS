namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// What [MS-SMB2] 3.2.4 requires of the requests a client sends, checked against a
    /// <see cref="ComplianceClientCapture" />. Each check names the section it enforces in its failure message.
    /// </summary>
    internal static class ComplianceClientWireChecks
    {
        internal const ulong RelatedFileId = UInt64.MaxValue;
        internal const uint FsctlValidateNegotiateInfo = 0x00140204U;

        /// <summary>
        /// [MS-SMB2] 3.2.4.2.2.2: NEGOTIATE is the first request, uses MessageId 0, and its Dialects array is exactly
        /// the pinned dialect; StructureSize is 36.
        /// </summary>
        internal static void NegotiateDialects(ComplianceClientCapture capture)
        {
            ComplianceClientWireMessage negotiate = capture.Requests[0];
            TestAssertions.Equal(Smb2Command.Negotiate, negotiate.Command, "[MS-SMB2] 3.2.4.2.2.2: NEGOTIATE is the first request on the connection.");
            TestAssertions.Equal(0UL, negotiate.Header.MessageId, "[MS-SMB2] 3.2.4.2.2.2: NEGOTIATE takes sequence number 0.");
            TestAssertions.Equal((ushort)36, ComplianceReader.U16(negotiate.Body, 0, "StructureSize"), "[MS-SMB2] 2.2.3: StructureSize is 36.");
            ushort dialectCount = ComplianceReader.U16(negotiate.Body, 2, "DialectCount");
            TestAssertions.Equal((ushort)1, dialectCount, "[MS-SMB2] 3.2.4.2.2.2: a client pinned to one dialect offers one.");
            TestAssertions.Equal(ComplianceDialects.Revision(capture.Dialect), ComplianceReader.U16(negotiate.Body, 36, "Dialects[0]"), "[MS-SMB2] 3.2.4.2.2.2: the offered dialect is the pinned one.");
            TestAssertions.Equal<SmbDialect?>(capture.Dialect, capture.NegotiatedDialect, "The client reports the pinned dialect as negotiated.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.2.2.2: SecurityMode has SIGNING_ENABLED, and SIGNING_REQUIRED because the client requires
        /// signing; no other bit.
        /// </summary>
        internal static void NegotiateSecurityMode(ComplianceClientCapture capture)
        {
            ushort securityMode = ComplianceReader.U16(capture.FirstRequest(Smb2Command.Negotiate).Body, 4, "SecurityMode");
            TestAssertions.Equal((ushort)0x0003, securityMode, "[MS-SMB2] 3.2.4.2.2.2: RequireMessageSigning sets SIGNING_REQUIRED (with SIGNING_ENABLED) and nothing else.");
            TestAssertions.True(capture.SigningRequired, "Session.SigningRequired follows RequireMessageSigning ([MS-SMB2] 3.2.5.3.1).");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.2.2.2: from SMB 2.1 the ClientGuid is the client's global GUID, never zero.
        /// </summary>
        internal static void NegotiateClientGuid(ComplianceClientCapture capture)
        {
            Guid clientGuid = ComplianceReader.Guid(capture.FirstRequest(Smb2Command.Negotiate).Body, 12, "ClientGuid");
            TestAssertions.True(clientGuid != Guid.Empty, "[MS-SMB2] 3.2.4.2.2.2: a 2.1 or 3.x client sets ClientGuid to its global ClientGuid.");
        }

        /// <summary>
        /// [MS-SMB2] 2.2.3 and 3.2.4.2.2.2: Capabilities. 2.0.2 sends none of the 2.1/3.x bits; 2.1 sends only DFS,
        /// LEASING and LARGE_MTU; 3.x sends ENCRYPTION exactly when the client supports encryption and never
        /// NOTIFICATIONS below 3.1.1.
        /// </summary>
        internal static void NegotiateCapabilities(ComplianceClientCapture capture)
        {
            uint capabilities = ComplianceReader.U32(capture.FirstRequest(Smb2Command.Negotiate).Body, 8, "Capabilities");
            bool encryption = capture.Lane == ComplianceClientLane.InProcessEncrypted || capture.Lane == ComplianceClientLane.SambaEncrypted;

            if (capture.Dialect == SmbDialect.Smb2002)
            {
                TestAssertions.Equal(0U, capabilities & (ComplianceSteps.CapLargeMtu | ComplianceSteps.CapLeasing | ComplianceSteps.CapMultiChannel | ComplianceSteps.CapPersistentHandles | ComplianceSteps.CapDirectoryLeasing | ComplianceSteps.CapEncryption | ComplianceSteps.CapNotifications), "[MS-SMB2] 2.2.3: a 2.0.2 client offers no LARGE_MTU, LEASING or 3.x capability.");
                return;
            }

            if (capture.Dialect == SmbDialect.Smb21)
            {
                TestAssertions.Equal(0U, capabilities & ~(ComplianceSteps.CapDfs | ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu), "[MS-SMB2] 2.2.3: a 2.1 client offers at most DFS, LEASING and LARGE_MTU.");
                TestAssertions.True((capabilities & ComplianceSteps.CapLargeMtu) != 0, "The 2.1 client supports multi-credit requests, so it offers LARGE_MTU.");
                return;
            }

            TestAssertions.Equal(encryption, (capabilities & ComplianceSteps.CapEncryption) != 0, "[MS-SMB2] 3.2.4.2.2.2: SMB2_GLOBAL_CAP_ENCRYPTION exactly when the client supports encryption.");

            if (capture.Dialect != SmbDialect.Smb311)
            {
                TestAssertions.Equal(0U, capabilities & ComplianceSteps.CapNotifications, "[MS-SMB2] 2.2.3: NOTIFICATIONS belongs to 3.1.1.");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.2.2.2: a 3.1.1 NEGOTIATE carries an SMB2_PREAUTH_INTEGRITY_CAPABILITIES context with SHA-512
        /// and a salt, an SMB2_ENCRYPTION_CAPABILITIES context, and an SMB2_SIGNING_CAPABILITIES context, each 8-byte
        /// aligned (2.2.3.1).
        /// </summary>
        internal static void NegotiateContexts(ComplianceClientCapture capture)
        {
            byte[] body = capture.FirstRequest(Smb2Command.Negotiate).Body;
            uint contextOffset = ComplianceReader.U32(body, 28, "NegotiateContextOffset");
            ushort contextCount = ComplianceReader.U16(body, 32, "NegotiateContextCount");
            TestAssertions.True(contextCount >= 3, "[MS-SMB2] 3.2.4.2.2.2: preauth, encryption and signing contexts; got " + contextCount + ".");
            TestAssertions.Equal(0U, contextOffset % 8, "[MS-SMB2] 2.2.3: the first negotiate context is 8-byte aligned.");
            int position = (int)contextOffset - ComplianceHeader.Size;
            int preauthCount = 0;
            bool encryption = false;
            bool signing = false;

            for (int index = 0; index < contextCount; index++)
            {
                TestAssertions.Equal(0, (position + ComplianceHeader.Size) % 8, "[MS-SMB2] 2.2.3: every negotiate context starts 8-byte aligned.");
                ushort type = ComplianceReader.U16(body, position, "ContextType");
                ushort length = ComplianceReader.U16(body, position + 2, "DataLength");
                byte[] data = ComplianceReader.Slice(body, position + 8, length, "Data");

                if (type == ComplianceClientResponses.ContextPreauth)
                {
                    preauthCount++;
                    ushort hashCount = ComplianceReader.U16(data, 0, "HashAlgorithmCount");
                    ushort saltLength = ComplianceReader.U16(data, 2, "SaltLength");
                    TestAssertions.True(hashCount >= 1, "[MS-SMB2] 2.2.3.1.1: at least one hash algorithm.");
                    bool sha512 = false;

                    for (int hash = 0; hash < hashCount; hash++)
                    {
                        sha512 |= ComplianceReader.U16(data, 4 + (2 * hash), "HashAlgorithms") == 0x0001;
                    }

                    TestAssertions.True(sha512, "[MS-SMB2] 2.2.3.1.1: SHA-512 is offered.");
                    TestAssertions.True(saltLength > 0, "[MS-SMB2] 3.2.4.2.2.2: the Salt is random bytes generated for this request.");
                }
                else if (type == ComplianceClientResponses.ContextEncryption)
                {
                    encryption = ComplianceReader.U16(data, 0, "CipherCount") > 0;
                }
                else if (type == ComplianceClientResponses.ContextSigning)
                {
                    signing = ComplianceReader.U16(data, 0, "SigningAlgorithmCount") > 0;
                }

                position += 8 + length;
                position = ((position + ComplianceHeader.Size + 7) & ~7) - ComplianceHeader.Size;
            }

            TestAssertions.Equal(1, preauthCount, "[MS-SMB2] 3.2.4.2.2.2: exactly one SMB2_PREAUTH_INTEGRITY_CAPABILITIES context.");
            TestAssertions.True(encryption, "[MS-SMB2] 3.2.4.2.2.2: IsEncryptionSupported, so an SMB2_ENCRYPTION_CAPABILITIES context with ciphers.");
            TestAssertions.True(signing, "[MS-SMB2] 3.2.4.2.2.2: IsSigningCapabilitiesSupported, so an SMB2_SIGNING_CAPABILITIES context.");
        }

        /// <summary>
        /// [MS-SMB2] 2.2.3: without 0x0311 in Dialects the 8 bytes at offset 28 are ClientStartTime, which is 0, and no
        /// negotiate context follows the dialects.
        /// </summary>
        internal static void NegotiateClientStartTime(ComplianceClientCapture capture)
        {
            byte[] body = capture.FirstRequest(Smb2Command.Negotiate).Body;
            TestAssertions.Equal(0UL, ComplianceReader.U64(body, 28, "ClientStartTime"), "[MS-SMB2] 2.2.3: ClientStartTime is 0.");
            TestAssertions.Equal(38, body.Length, "[MS-SMB2] 2.2.3: no negotiate context list without 3.1.1; the body ends after the one dialect.");
        }

        /// <summary>
        /// [MS-SMB2] 2.2.1.2, 3.2.4.1.5, 3.1.5.2: CreditCharge is 0 on 2.0.2 (and before the multi-credit decision on
        /// NEGOTIATE); on 2.1 and later with LARGE_MTU it is 1 for every request and (max(send, expected) - 1) / 65536 +
        /// 1 for READ and WRITE, and at least that for IOCTL and QUERY_DIRECTORY.
        /// </summary>
        internal static void CreditCharge(ComplianceClientCapture capture)
        {
            bool sawMultiCredit = false;

            foreach (ComplianceClientWireMessage request in capture.Requests)
            {
                ushort charge = request.Header.CreditCharge;

                if (capture.Dialect == SmbDialect.Smb2002)
                {
                    TestAssertions.Equal((ushort)0, charge, "[MS-SMB2] 2.2.1.2: CreditCharge is reserved and 0 in SMB 2.0.2; " + request + ".");
                    continue;
                }

                if (request.Command == Smb2Command.Negotiate)
                {
                    TestAssertions.Equal((ushort)0, charge, "[MS-SMB2] 3.2.4.1.5: before NEGOTIATE completes SupportsMultiCredit is FALSE, so CreditCharge is 0.");
                    continue;
                }

                uint expected = ExpectedCharge(request);

                if (request.Command == Smb2Command.Read || request.Command == Smb2Command.Write)
                {
                    TestAssertions.Equal((ushort)expected, charge, "[MS-SMB2] 3.2.4.1.5, 3.1.5.2: READ/WRITE CreditCharge for " + request + ".");
                    sawMultiCredit |= expected > 1;
                }
                else if (request.Command == Smb2Command.Ioctl || request.Command == Smb2Command.QueryDirectory)
                {
                    TestAssertions.True(charge >= expected, "[MS-SMB2] 3.2.4.1.5: IOCTL/QUERY_DIRECTORY CreditCharge is at least " + expected + "; " + request + ".");
                }
                else
                {
                    TestAssertions.Equal((ushort)1, charge, "[MS-SMB2] 3.2.4.1.5: every other request has CreditCharge 1 on a multi-credit connection; " + request + ".");
                }
            }

            if (capture.Dialect >= SmbDialect.Smb21)
            {
                TestAssertions.True(sawMultiCredit, "The workload's large READ and WRITE must have been multi-credit requests on " + capture.Dialect + ".");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.3 and 3.2.4.1.6: MessageIds start at 0, every request except CANCEL takes the lowest
        /// unused identifiers (a multi-credit request a consecutive range of CreditCharge identifiers), none is reused,
        /// and each lies inside the window the server's grants opened.
        /// </summary>
        internal static void MessageIds(ComplianceClientCapture capture)
        {
            ulong next = 0;
            ulong windowEnd = 1;
            HashSet<ulong> used = new HashSet<ulong>();

            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest)
                {
                    if (message.Header.MessageId != UInt64.MaxValue)
                    {
                        windowEnd += message.Header.Credits;
                    }

                    continue;
                }

                if (message.Command == Smb2Command.Cancel)
                {
                    TestAssertions.True(used.Contains(message.Header.MessageId), "[MS-SMB2] 3.2.4.24: CANCEL reuses the MessageId of a request already sent; " + message + ".");
                    continue;
                }

                ulong span = Math.Max(1UL, message.Header.CreditCharge);
                TestAssertions.Equal(next, message.Header.MessageId, "[MS-SMB2] 3.2.4.1.6: the client uses the lowest available sequence number; " + message + ".");

                for (ulong id = message.Header.MessageId; id < message.Header.MessageId + span; id++)
                {
                    TestAssertions.True(used.Add(id), "[MS-SMB2] 3.2.4.1.6: sequence number " + id + " is used twice.");
                }

                TestAssertions.True(message.Header.MessageId + span <= windowEnd, "[MS-SMB2] 3.2.4.1.3: " + message + " lies outside the granted window (ends at " + windowEnd + ").");
                next = message.Header.MessageId + span;
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.2: every request except CANCEL asks for at least one credit, and a multi-credit request
        /// asks for at least the credits it consumes so the client never drains its window.
        /// </summary>
        internal static void CreditRequest(ComplianceClientCapture capture)
        {
            foreach (ComplianceClientWireMessage request in capture.Requests)
            {
                if (request.Command == Smb2Command.Cancel)
                {
                    continue;
                }

                TestAssertions.True(request.Header.Credits > 0, "[MS-SMB2] 3.2.4.1.2: CreditRequest is greater than 0; " + request + ".");
                TestAssertions.True(request.Header.Credits >= Math.Max((ushort)1, request.Header.CreditCharge), "[MS-SMB2] 3.2.4.1.2: CreditRequest covers the credits the request consumes; " + request + ".");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.1, 3.2.4.2.3, 3.2.4.2.4: NEGOTIATE carries SessionId 0; after SESSION_SETUP every request
        /// carries the session's id; tree-scoped commands carry the TreeId TREE_CONNECT returned (or rely on a related
        /// compound), and session-scoped ones carry 0. The ProtocolId and StructureSize of the header are fixed.
        /// </summary>
        internal static void SessionAndTreeIds(ComplianceClientCapture capture)
        {
            ulong sessionId = 0;
            uint treeId = 0;

            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest)
                {
                    if (message.Command == Smb2Command.SessionSetup && message.Header.SessionId != 0)
                    {
                        sessionId = message.Header.SessionId;
                    }

                    if (message.Command == Smb2Command.TreeConnect && message.Status == NtStatus.Success)
                    {
                        treeId = message.Header.TreeId;
                    }

                    continue;
                }

                TestAssertions.Equal(ComplianceHeader.ProtocolIdSmb2, message.Header.ProtocolId, "[MS-SMB2] 2.2.1: ProtocolId 0xFE 'SMB'.");
                TestAssertions.Equal((ushort)64, message.Header.StructureSize, "[MS-SMB2] 2.2.1: header StructureSize 64.");
                TestAssertions.Equal(0U, message.Header.Flags & ComplianceHeader.FlagServerToRedirector, "[MS-SMB2] 2.2.1.2: requests never set SERVER_TO_REDIR.");

                if (message.Command == Smb2Command.Negotiate)
                {
                    TestAssertions.Equal(0UL, message.Header.SessionId, "[MS-SMB2] 3.2.4.2.2: NEGOTIATE has SessionId 0.");
                    continue;
                }

                if (message.Command == Smb2Command.SessionSetup || sessionId == 0)
                {
                    continue;
                }

                bool related = (message.Header.Flags & ComplianceHeader.FlagRelatedOperations) != 0;

                if (!related)
                {
                    TestAssertions.Equal(sessionId, message.Header.SessionId, "[MS-SMB2] 3.2.4.1.1: requests carry Session.SessionId; " + message + ".");
                }

                if (IsTreeScoped(message.Command) && !related && !message.Header.IsAsync)
                {
                    TestAssertions.True(message.Header.TreeId != 0, "[MS-SMB2] 3.2.4.1.1: tree-scoped " + message.Command + " carries TreeConnect.TreeConnectId.");

                    if (capture.Lane == ComplianceClientLane.InProcessSigned || capture.Lane == ComplianceClientLane.InProcessEncrypted || treeId != 0)
                    {
                        TestAssertions.Equal(treeId, message.Header.TreeId, "[MS-SMB2] 3.2.4.1.1: TreeId is the one TREE_CONNECT returned; " + message + ".");
                    }
                }
                else if (message.Command == Smb2Command.Echo || message.Command == Smb2Command.Logoff)
                {
                    TestAssertions.Equal(0U, message.Header.TreeId, "[MS-SMB2] 2.2.1.2: " + message.Command + " is not tree-scoped, TreeId 0.");
                }
            }

            TestAssertions.True(sessionId != 0 && treeId != 0, "The capture holds a completed SESSION_SETUP and TREE_CONNECT.");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.1 and 3.1.4.1: on a session that requires signing (and does not encrypt) every request
        /// after SESSION_SETUP has SMB2_FLAGS_SIGNED and a signature that verifies with the session's signing key
        /// (HMAC-SHA256 on 2.x, AES-CMAC on 3.0/3.0.2, the negotiated algorithm on 3.1.1); the server accepted them all.
        /// </summary>
        internal static void SignedRequests(ComplianceClientCapture capture)
        {
            int signed = 0;
            bool authenticated = false;

            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest)
                {
                    if (message.Command == Smb2Command.SessionSetup && message.Status == NtStatus.Success)
                    {
                        authenticated = true;
                    }

                    continue;
                }

                if (!authenticated || message.Command == Smb2Command.SessionSetup || message.Command == Smb2Command.Negotiate)
                {
                    continue;
                }

                TestAssertions.True(message.Header.IsSigned, "[MS-SMB2] 3.2.4.1.1: SMB2_FLAGS_SIGNED on every request of a session that requires signing; " + message + ".");
                TestAssertions.Equal<bool?>(true, message.SignatureValid, "[MS-SMB2] 3.1.4.1: the signature verifies with the session's signing key; " + message + ".");
                signed++;
            }

            TestAssertions.True(signed > 20, "The workload must have sent signed requests; got " + signed + ".");

            if (capture.Dialect == SmbDialect.Smb311)
            {
                TestAssertions.True(capture.NegotiatedSigningAlgorithm.HasValue, "On 3.1.1 the client reports the signing algorithm the server selected.");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.4: a related chain has NextCommand pointing at 8-byte aligned headers, the last NextCommand
        /// 0, SMB2_FLAGS_RELATED_OPERATIONS on every request but the first, and FileId {0xFFFFFFFFFFFFFFFF,
        /// 0xFFFFFFFFFFFFFFFF} on operations compounded after CREATE; each member is signed on its own.
        /// </summary>
        internal static void RelatedCompounds(ComplianceClientCapture capture)
        {
            int chains = 0;

            foreach (ComplianceClientWireMessage message in capture.Requests)
            {
                if (message.CountInFrame < 2)
                {
                    continue;
                }

                TestAssertions.Equal(0, message.OffsetInFrame % 8, "[MS-SMB2] 3.2.4.1.4: compounded requests are 8-byte aligned; " + message + ".");
                bool last = message.IndexInFrame == message.CountInFrame - 1;
                TestAssertions.Equal(last, message.Header.NextCommand == 0, "[MS-SMB2] 3.2.4.1.4: NextCommand is 0 only on the last request; " + message + ".");

                if (!last)
                {
                    TestAssertions.Equal(0U, message.Header.NextCommand % 8, "[MS-SMB2] 3.2.4.1.4: NextCommand points at an 8-byte aligned header.");
                }

                bool related = (message.Header.Flags & ComplianceHeader.FlagRelatedOperations) != 0;

                if (message.IndexInFrame == 0)
                {
                    TestAssertions.False(related, "[MS-SMB2] 3.2.4.1.4: the first request of a related chain does not set RELATED_OPERATIONS.");
                    TestAssertions.Equal(Smb2Command.Create, message.Command, "The workload's related chains start with CREATE.");
                    chains++;
                    continue;
                }

                TestAssertions.True(related, "[MS-SMB2] 3.2.4.1.4: every later request of a related chain sets RELATED_OPERATIONS; " + message + ".");
                int fileIdOffset = FileIdOffset(message.Command);

                if (fileIdOffset >= 0)
                {
                    TestAssertions.Equal(RelatedFileId, ComplianceReader.U64(message.Body, fileIdOffset, "FileId.Persistent"), "[MS-SMB2] 3.2.4.1.4: FileId.Persistent after CREATE is 0xFFFFFFFFFFFFFFFF; " + message + ".");
                    TestAssertions.Equal(RelatedFileId, ComplianceReader.U64(message.Body, fileIdOffset + 8, "FileId.Volatile"), "[MS-SMB2] 3.2.4.1.4: FileId.Volatile after CREATE is 0xFFFFFFFFFFFFFFFF; " + message + ".");
                }

                if (capture.Lane == ComplianceClientLane.InProcessSigned || capture.Lane == ComplianceClientLane.SambaSigned)
                {
                    TestAssertions.Equal<bool?>(true, message.SignatureValid, "[MS-SMB2] 3.1.4.1: each compounded request is signed on its own; " + message + ".");
                }
            }

            TestAssertions.True(chains >= 3, "The workload sends three related chains; saw " + chains + ".");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.24: CANCEL carries the MessageId of the request it cancels, SMB2_FLAGS_ASYNC_COMMAND and the
        /// AsyncId when the interim response gave one, consumes no sequence number (CreditCharge 0, or 1 on a
        /// multi-credit connection per 3.2.4.1.5) and is signed like other requests; the cancelled request then
        /// completes with STATUS_CANCELLED.
        /// </summary>
        internal static void Cancel(ComplianceClientCapture capture)
        {
            List<ComplianceClientWireMessage> cancels = capture.RequestsOf(Smb2Command.Cancel);
            TestAssertions.True(cancels.Count >= 1, "The workload cancels a pending CHANGE_NOTIFY, so the client sends CANCEL." + Environment.NewLine + capture.Describe());

            foreach (ComplianceClientWireMessage cancel in cancels)
            {
                ComplianceClientWireMessage? target = null;
                ComplianceClientWireMessage? interim = null;

                foreach (ComplianceClientWireMessage message in capture.Messages)
                {
                    if (message.Frame.Sequence >= cancel.Frame.Sequence)
                    {
                        break;
                    }

                    if (message.Header.MessageId != cancel.Header.MessageId)
                    {
                        continue;
                    }

                    if (message.IsRequest)
                    {
                        target = message;
                    }
                    else if (message.Status == NtStatus.Pending && message.Header.IsAsync)
                    {
                        interim = message;
                    }
                }

                TestAssertions.True(target != null, "[MS-SMB2] 3.2.4.24: CANCEL's MessageId names a request sent earlier; " + cancel + ".");
                TestAssertions.Equal(cancel.Header.SessionId, target!.Header.SessionId, "[MS-SMB2] 3.2.4.24: CANCEL carries the cancelled request's SessionId.");

                if (interim != null)
                {
                    TestAssertions.True(cancel.Header.IsAsync, "[MS-SMB2] 3.2.4.24: after an interim response CANCEL sets SMB2_FLAGS_ASYNC_COMMAND.");
                    TestAssertions.Equal(interim.Header.AsyncId, cancel.Header.AsyncId, "[MS-SMB2] 3.2.4.24: CANCEL carries the interim response's AsyncId.");
                }

                ushort expectedCharge = capture.Dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)1;
                TestAssertions.Equal(expectedCharge, cancel.Header.CreditCharge, "[MS-SMB2] 3.2.4.1.5: CANCEL's CreditCharge.");
                TestAssertions.Equal(4, cancel.Body.Length, "[MS-SMB2] 2.2.30: the CANCEL body is StructureSize 4 and Reserved.");
                TestAssertions.Equal((ushort)4, ComplianceReader.U16(cancel.Body, 0, "StructureSize"), "[MS-SMB2] 2.2.30: StructureSize 4.");

                if (!cancel.WasEncrypted)
                {
                    TestAssertions.True(cancel.Header.IsSigned, "[MS-SMB2] 3.2.4.1.1: CANCEL on a signed session is signed.");
                    TestAssertions.Equal<bool?>(true, cancel.SignatureValid, "[MS-SMB2] 3.1.4.1: CANCEL's signature verifies (GMAC nonces mark it as CANCEL).");
                }

                bool completed = false;

                foreach (ComplianceClientWireMessage message in capture.Messages)
                {
                    if (!message.IsRequest && message.Frame.Sequence > cancel.Frame.Sequence && message.Header.MessageId == cancel.Header.MessageId && message.Status != NtStatus.Pending)
                    {
                        completed = message.Status == NtStatus.Cancelled;
                        break;
                    }
                }

                TestAssertions.True(completed, "The cancelled CHANGE_NOTIFY completes with STATUS_CANCELLED.");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.5.5: on 3.0 and 3.0.2 the first TREE_CONNECT is followed by a signed FSCTL_VALIDATE_NEGOTIATE_INFO
        /// IOCTL on that tree with FileId all ones, IS_FSCTL, MaxOutputResponse 24, and the NEGOTIATE's Capabilities,
        /// ClientGuid, SecurityMode and Dialects; on 2.x and 3.1.1 the client never sends it.
        /// </summary>
        internal static void ValidateNegotiate(ComplianceClientCapture capture)
        {
            List<ComplianceClientWireMessage> validations = new List<ComplianceClientWireMessage>();

            foreach (ComplianceClientWireMessage ioctl in capture.RequestsOf(Smb2Command.Ioctl))
            {
                if (ComplianceReader.U32(ioctl.Body, 4, "CtlCode") == FsctlValidateNegotiateInfo)
                {
                    validations.Add(ioctl);
                }
            }

            if (capture.Dialect != SmbDialect.Smb30 && capture.Dialect != SmbDialect.Smb302)
            {
                TestAssertions.Equal(0, validations.Count, "[MS-SMB2] 3.2.5.5: VALIDATE_NEGOTIATE_INFO is sent only on 3.0 and 3.0.2.");
                return;
            }

            TestAssertions.Equal(1, validations.Count, "[MS-SMB2] 3.2.5.5: one VALIDATE_NEGOTIATE_INFO after the first TREE_CONNECT.");
            ComplianceClientWireMessage validation = validations[0];
            ComplianceClientWireMessage treeConnectResponse = FirstResponse(capture, Smb2Command.TreeConnect);
            TestAssertions.Equal(treeConnectResponse.Header.TreeId, validation.Header.TreeId, "[MS-SMB2] 3.2.5.5: the TreeId is TreeConnect.TreeConnectId.");
            TestAssertions.Equal(RelatedFileId, ComplianceReader.U64(validation.Body, 8, "FileId.Persistent"), "[MS-SMB2] 3.2.5.5: FileId is all ones.");
            TestAssertions.Equal(RelatedFileId, ComplianceReader.U64(validation.Body, 16, "FileId.Volatile"), "[MS-SMB2] 3.2.5.5: FileId is all ones.");
            TestAssertions.Equal(0U, ComplianceReader.U32(validation.Body, 32, "MaxInputResponse"), "[MS-SMB2] 3.2.5.5: MaxInputResponse 0.");
            TestAssertions.Equal(0U, ComplianceReader.U32(validation.Body, 40, "OutputCount"), "[MS-SMB2] 3.2.5.5: OutputCount 0.");
            TestAssertions.Equal(24U, ComplianceReader.U32(validation.Body, 44, "MaxOutputResponse"), "[MS-SMB2] 3.2.5.5: MaxOutputResponse is the 24-byte VALIDATE_NEGOTIATE_INFO response size.");
            TestAssertions.Equal(1U, ComplianceReader.U32(validation.Body, 48, "Flags"), "[MS-SMB2] 3.2.5.5: Flags SMB2_0_IOCTL_IS_FSCTL.");

            if (!validation.WasEncrypted)
            {
                TestAssertions.Equal<bool?>(true, validation.SignatureValid, "[MS-SMB2] 3.2.5.5: the request MUST be signed.");
            }

            uint inputOffset = ComplianceReader.U32(validation.Body, 24, "InputOffset");
            uint inputCount = ComplianceReader.U32(validation.Body, 28, "InputCount");
            byte[] input = ComplianceReader.Slice(validation.Body, (int)inputOffset - ComplianceHeader.Size, (int)inputCount, "VALIDATE_NEGOTIATE_INFO");
            byte[] negotiate = capture.FirstRequest(Smb2Command.Negotiate).Body;
            TestAssertions.Equal(ComplianceReader.U32(negotiate, 8, "Capabilities"), ComplianceReader.U32(input, 0, "Capabilities"), "[MS-SMB2] 3.2.5.5: Capabilities is Connection.ClientCapabilities.");
            TestAssertions.Equal(ComplianceReader.Guid(negotiate, 12, "ClientGuid"), ComplianceReader.Guid(input, 4, "Guid"), "[MS-SMB2] 3.2.5.5: Guid is Connection.ClientGuid.");
            TestAssertions.Equal(ComplianceReader.U16(negotiate, 4, "SecurityMode"), ComplianceReader.U16(input, 20, "SecurityMode"), "[MS-SMB2] 3.2.5.5: SecurityMode is Connection.ClientSecurityMode.");
            TestAssertions.Equal((ushort)1, ComplianceReader.U16(input, 22, "DialectCount"), "[MS-SMB2] 3.2.5.5: the offered dialects, one here.");
            TestAssertions.Equal(ComplianceDialects.Revision(capture.Dialect), ComplianceReader.U16(input, 24, "Dialects[0]"), "[MS-SMB2] 3.2.5.5: Dialects is Connection.OfferedDialects.");
            ComplianceClientWireMessage response = ResponseTo(capture, validation);
            TestAssertions.Equal(NtStatus.Success, response.Status, "The server validates the negotiation.");
            TestAssertions.True(capture.SecureNegotiateValidated, "The client records the validation ([MS-SMB2] 3.2.5.14.12).");
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.1.8 and 3.1.4.3: on an encrypted session every request after SESSION_SETUP goes in an SMB2
        /// TRANSFORM_HEADER with ProtocolId 0xFD 'SMB', Flags/EncryptionAlgorithm 0x0001, the session's SessionId,
        /// OriginalMessageSize equal to the plaintext, and a nonce never reused; NEGOTIATE and SESSION_SETUP stay plain.
        /// The decrypted requests are not signed (the transform authenticates them).
        /// </summary>
        internal static void EncryptedRequests(ComplianceClientCapture capture)
        {
            TestAssertions.True(capture.SessionEncrypted, "The server requires encryption, so the client reports an encrypted session ([MS-SMB2] 3.2.5.3.1).");
            HashSet<string> nonces = new HashSet<string>(StringComparer.Ordinal);
            bool authenticated = false;
            int encrypted = 0;
            ulong sessionId = 0;
            Dictionary<long, int> plaintextLengths = new Dictionary<long, int>();

            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (message.IsRequest)
                {
                    plaintextLengths[message.Frame.Sequence] = (plaintextLengths.TryGetValue(message.Frame.Sequence, out int sum) ? sum : 0) + message.Raw.Length;
                }
            }

            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest)
                {
                    if (message.Command == Smb2Command.SessionSetup && message.Status == NtStatus.Success)
                    {
                        authenticated = true;
                        sessionId = message.Header.SessionId;
                    }

                    continue;
                }

                if (message.Command == Smb2Command.Negotiate || message.Command == Smb2Command.SessionSetup)
                {
                    TestAssertions.False(message.WasEncrypted, "[MS-SMB2] 3.2.4.1.8: NEGOTIATE and SESSION_SETUP are never encrypted.");
                    continue;
                }

                if (!authenticated)
                {
                    continue;
                }

                TestAssertions.True(message.WasEncrypted, "[MS-SMB2] 3.2.4.1.8: every request of an encrypted session is encrypted; " + message + ".");
                ComplianceClientTransformInfo transform = message.Transform!;
                TestAssertions.Equal(ComplianceClientTransformInfo.ProtocolIdTransform, transform.ProtocolId, "[MS-SMB2] 2.2.41: ProtocolId 0xFD 'SMB'.");
                TestAssertions.Equal((ushort)0x0001, transform.Flags, "[MS-SMB2] 2.2.41: Flags/EncryptionAlgorithm is 0x0001.");
                TestAssertions.Equal(sessionId, transform.SessionId, "[MS-SMB2] 3.1.4.3: the transform names the session.");
                TestAssertions.Equal((uint)plaintextLengths[message.Frame.Sequence], transform.OriginalMessageSize, "[MS-SMB2] 2.2.41: OriginalMessageSize is the plaintext length.");
                TestAssertions.Equal(transform.EncryptedLength, (int)transform.OriginalMessageSize, "[MS-SMB2] 3.1.4.3: AES-CCM/GCM ciphertext is as long as the plaintext.");
                TestAssertions.Equal(sessionId, message.Header.SessionId, "[MS-SMB2] 3.2.5.1.1.1: the inner header's SessionId matches the transform.");

                if (message.IndexInFrame == 0)
                {
                    TestAssertions.True(nonces.Add(Convert.ToHexString(transform.Nonce)), "[MS-SMB2] 3.1.4.3: a nonce is never reused with the same key.");
                    bool gcm = capture.NegotiatedCipher == SmbCipherAlgorithmId.Aes128Gcm || capture.NegotiatedCipher == SmbCipherAlgorithmId.Aes256Gcm;
                    int nonceLength = gcm ? 12 : 11;

                    for (int index = nonceLength; index < transform.Nonce.Length; index++)
                    {
                        TestAssertions.Equal((byte)0, transform.Nonce[index], "[MS-SMB2] 2.2.41: the " + (gcm ? "GCM" : "CCM") + " nonce is " + nonceLength + " bytes and the rest of the 16-byte field is 0.");
                    }
                }

                TestAssertions.False(message.Header.IsSigned, "[MS-SMB2] 3.2.4.1.1: an encrypted request is not also signed.");
                encrypted++;
            }

            TestAssertions.True(encrypted > 20, "The workload must have sent encrypted requests; got " + encrypted + ".");

            if (capture.Dialect == SmbDialect.Smb311)
            {
                TestAssertions.True(capture.NegotiatedCipher.HasValue, "On 3.1.1 the client reports the cipher the server selected.");
            }
            else
            {
                // [MS-SMB2] 3.1.4.3: below 3.1.1 Connection.CipherId is not negotiated and AES-128-CCM is used.
                TestAssertions.True(!capture.NegotiatedCipher.HasValue || capture.NegotiatedCipher.Value == SmbCipherAlgorithmId.Aes128Ccm, "[MS-SMB2] 3.1.4.3: 3.0 and 3.0.2 use AES-128-CCM; got " + capture.NegotiatedCipher + ".");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.3.8: a 2.0.2 client sends no lease at all (the request fails locally with
        /// STATUS_NOT_SUPPORTED); a 2.1 client sends SMB2_CREATE_REQUEST_LEASE (32 bytes) with RequestedOplockLevel
        /// LEASE; a 3.x client sends SMB2_CREATE_REQUEST_LEASE_V2 (52 bytes) with Epoch 0.
        /// </summary>
        internal static void LeaseContexts(ComplianceClientCapture capture)
        {
            int leases = 0;

            foreach (ComplianceClientWireMessage create in capture.RequestsOf(Smb2Command.Create))
            {
                byte oplock = create.Body[3];
                byte[]? lease = CreateContext(create, "RqLs");

                if (capture.Dialect == SmbDialect.Smb2002)
                {
                    TestAssertions.True(lease == null && oplock != 0xFF, "[MS-SMB2] 3.2.4.3.8: a 2.0.2 client never requests a lease; " + create + ".");
                    continue;
                }

                if (lease == null)
                {
                    TestAssertions.True(oplock != 0xFF, "[MS-SMB2] 3.2.4.3.8: RequestedOplockLevel LEASE comes with a lease context.");
                    continue;
                }

                leases++;
                TestAssertions.Equal((byte)0xFF, oplock, "[MS-SMB2] 3.2.4.3.8: a lease request has RequestedOplockLevel SMB2_OPLOCK_LEVEL_LEASE.");

                if (capture.Dialect == SmbDialect.Smb21)
                {
                    TestAssertions.Equal(32, lease.Length, "[MS-SMB2] 3.2.4.3.8: SMB 2.1 attaches SMB2_CREATE_REQUEST_LEASE (2.2.13.2.8).");
                }
                else
                {
                    TestAssertions.Equal(52, lease.Length, "[MS-SMB2] 3.2.4.3.8: SMB 3.x attaches SMB2_CREATE_REQUEST_LEASE_V2 (2.2.13.2.10).");
                    TestAssertions.Equal((ushort)0, ComplianceReader.U16(lease, 48, "Epoch"), "[MS-SMB2] 3.2.4.3.8: Epoch SHOULD be 0.");
                }
            }

            if (capture.Dialect != SmbDialect.Smb2002)
            {
                TestAssertions.True(leases >= 1, "The workload requests a lease on 2.1 and later.");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.2.4.3.5: a durable request is SMB2_CREATE_DURABLE_HANDLE_REQUEST ("DHnQ", 16 zero bytes) on 2.x and
        /// SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 ("DH2Q") with a newly generated CreateGuid and Reserved 0 on 3.x, never
        /// both.
        /// </summary>
        internal static void DurableContexts(ComplianceClientCapture capture)
        {
            int durable = 0;

            foreach (ComplianceClientWireMessage create in capture.RequestsOf(Smb2Command.Create))
            {
                byte[]? v1 = CreateContext(create, "DHnQ");
                byte[]? v2 = CreateContext(create, "DH2Q");

                if (v1 == null && v2 == null)
                {
                    continue;
                }

                durable++;
                TestAssertions.False(v1 != null && v2 != null, "[MS-SMB2] 3.2.4.3.5: one durable context, not both.");

                if (capture.Dialect < SmbDialect.Smb30)
                {
                    TestAssertions.True(v1 != null, "[MS-SMB2] 3.2.4.3.5: below 3.x the client sends SMB2_CREATE_DURABLE_HANDLE_REQUEST.");
                    TestAssertions.Equal(16, v1!.Length, "[MS-SMB2] 2.2.13.2.3: DurableRequest is 16 bytes.");
                }
                else
                {
                    TestAssertions.True(v2 != null, "[MS-SMB2] 3.2.4.3.5: on 3.x the client sends SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2.");
                    TestAssertions.Equal(32, v2!.Length, "[MS-SMB2] 2.2.13.2.11: the V2 request is 32 bytes.");
                    TestAssertions.Equal(0UL, ComplianceReader.U64(v2, 8, "Reserved"), "[MS-SMB2] 3.2.4.3.5: Reserved MUST be 0.");
                    TestAssertions.True(ComplianceReader.Guid(v2, 16, "CreateGuid") != Guid.Empty, "[MS-SMB2] 3.2.4.3.5: CreateGuid is a newly generated GUID.");
                }
            }

            TestAssertions.True(durable >= 1, "The workload requests a durable handle.");
        }

        internal static ComplianceClientWireMessage FirstResponse(ComplianceClientCapture capture, Smb2Command command)
        {
            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest && message.Command == command)
                {
                    return message;
                }
            }

            throw new ComplianceWireException("No " + command + " response in the capture.");
        }

        internal static ComplianceClientWireMessage ResponseTo(ComplianceClientCapture capture, ComplianceClientWireMessage request)
        {
            foreach (ComplianceClientWireMessage message in capture.Messages)
            {
                if (!message.IsRequest && message.Frame.Sequence > request.Frame.Sequence && message.Header.MessageId == request.Header.MessageId && message.Status != NtStatus.Pending)
                {
                    return message;
                }
            }

            throw new ComplianceWireException("No response to " + request + ".");
        }

        /// <summary>
        /// The Data of the create context named <paramref name="name" /> in a CREATE request ([MS-SMB2] 2.2.13.2), or
        /// <c>null</c>.
        /// </summary>
        internal static byte[]? CreateContext(ComplianceClientWireMessage create, string name)
        {
            uint offset = ComplianceReader.U32(create.Body, 48, "CreateContextsOffset");
            uint length = ComplianceReader.U32(create.Body, 52, "CreateContextsLength");

            if (length == 0)
            {
                return null;
            }

            int position = (int)offset - ComplianceHeader.Size;

            while (true)
            {
                uint next = ComplianceReader.U32(create.Body, position, "Next");
                ushort nameOffset = ComplianceReader.U16(create.Body, position + 4, "NameOffset");
                ushort nameLength = ComplianceReader.U16(create.Body, position + 6, "NameLength");
                ushort dataOffset = ComplianceReader.U16(create.Body, position + 10, "DataOffset");
                uint dataLength = ComplianceReader.U32(create.Body, position + 12, "DataLength");
                string contextName = System.Text.Encoding.ASCII.GetString(ComplianceReader.Slice(create.Body, position + nameOffset, nameLength, "Name"));

                if (string.Equals(contextName, name, StringComparison.Ordinal))
                {
                    return ComplianceReader.Slice(create.Body, position + dataOffset, (int)dataLength, "Data");
                }

                if (next == 0)
                {
                    return null;
                }

                position += (int)next;
            }
        }

        private static uint ExpectedCharge(ComplianceClientWireMessage request)
        {
            uint size;

            switch (request.Command)
            {
                case Smb2Command.Read:
                    size = ComplianceReader.U32(request.Body, 4, "Length");
                    break;
                case Smb2Command.Write:
                    size = ComplianceReader.U32(request.Body, 4, "Length");
                    break;
                case Smb2Command.Ioctl:
                    size = Math.Max(ComplianceReader.U32(request.Body, 28, "InputCount"), ComplianceReader.U32(request.Body, 44, "MaxOutputResponse"));
                    break;
                case Smb2Command.QueryDirectory:
                    size = ComplianceReader.U32(request.Body, 28, "OutputBufferLength");
                    break;
                default:
                    return 1;
            }

            // [MS-SMB2] 3.1.5.2: CreditCharge = (max(SendPayloadSize, ExpectedResponsePayloadSize) - 1) / 65536 + 1.
            return size == 0 ? 1U : ((size - 1) / 65536U) + 1U;
        }

        private static bool IsTreeScoped(Smb2Command command)
        {
            switch (command)
            {
                case Smb2Command.Create:
                case Smb2Command.Close:
                case Smb2Command.Flush:
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Lock:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryDirectory:
                case Smb2Command.ChangeNotify:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                case Smb2Command.TreeDisconnect:
                    return true;
                default:
                    return false;
            }
        }

        private static int FileIdOffset(Smb2Command command)
        {
            switch (command)
            {
                case Smb2Command.Read:
                case Smb2Command.Write:
                    return 16;
                case Smb2Command.Flush:
                case Smb2Command.Close:
                case Smb2Command.Ioctl:
                    return 8;
                case Smb2Command.QueryInfo:
                    return 24;
                case Smb2Command.SetInfo:
                    return 16;
                default:
                    return -1;
            }
        }
    }
}
