namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Scripted-server steps past SESSION_SETUP for the client dispatch, lease epoch and logoff cases: a NEGOTIATE whose
    /// ServerGuid the script knows (so it can answer FSCTL_VALIDATE_NEGOTIATE_INFO on 3.0 and 3.0.2), TREE_CONNECT,
    /// CREATE with oplock or lease contexts, unsolicited break notifications and compound responses.
    /// </summary>
    internal static class ComplianceClientScriptSteps
    {
        internal const ulong SessionId = 0x0000400000000031UL;
        internal const uint TreeId = 0x00000007U;
        internal const ulong NotificationMessageId = UInt64.MaxValue;

        private const uint FsctlValidateNegotiateInfo = 0x00140204U;

        /// <summary>
        /// NEGOTIATE and SESSION_SETUP as a real server of <paramref name="dialect" /> answers them, then TREE_CONNECT
        /// (and on 3.0 / 3.0.2 the signed FSCTL_VALIDATE_NEGOTIATE_INFO, [MS-SMB2] 3.2.5.5) when <paramref name="tree" />.
        /// </summary>
        internal static async Task SetupAsync(ComplianceClientFakeConnection connection, SmbDialect dialect, bool tree, CancellationToken token, ushort finalCredits = 16)
        {
            Guid serverGuid = Guid.NewGuid();
            ushort securityMode = ComplianceSteps.SigningEnabled | ComplianceSteps.SigningRequired;
            uint capabilities = Capabilities(dialect);
            List<ComplianceNegotiateContext>? contexts = null;

            if (dialect == SmbDialect.Smb311)
            {
                contexts = new List<ComplianceNegotiateContext>
                {
                    ComplianceClientResponses.PreauthContext(),
                    ComplianceClientResponses.EncryptionContext(0x0002),
                    ComplianceClientResponses.SigningContext(0x0001)
                };
            }

            ComplianceClientWireMessage negotiate = await connection.ExpectAsync(Smb2Command.Negotiate, token).ConfigureAwait(false);
            await connection.RespondAsync(negotiate, 0, ComplianceClientResponses.Negotiate(ComplianceDialects.Revision(dialect), securityMode, capabilities, serverGuid, 1048576, contexts), token).ConfigureAwait(false);
            await connection.SessionSetupAsync(token, SessionId, finalCredits: finalCredits).ConfigureAwait(false);

            if (!tree)
            {
                return;
            }

            ComplianceClientWireMessage treeConnect = await connection.ExpectAsync(Smb2Command.TreeConnect, token).ConfigureAwait(false);
            await connection.RespondAsync(treeConnect, 0, ComplianceClientResponses.TreeConnect(0), token, credits: 8, sign: true, sessionId: SessionId, treeId: TreeId).ConfigureAwait(false);

            if (dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302)
            {
                ComplianceClientWireMessage ioctl = await connection.ExpectAsync(Smb2Command.Ioctl, token).ConfigureAwait(false);
                byte[] output = new ValidateNegotiateInfoResponse
                {
                    Capabilities = (Smb2GlobalCapabilities)capabilities,
                    ServerGuid = serverGuid,
                    SecurityMode = (Smb2SecurityMode)securityMode,
                    Dialect = dialect
                }.ToByteArray();
                byte[] body = new Smb2IoctlResponse
                {
                    CtlCode = FsctlValidateNegotiateInfo,
                    PersistentFileId = UInt64.MaxValue,
                    VolatileFileId = UInt64.MaxValue,
                    OutputBuffer = output
                }.ToByteArray();
                await connection.RespondAsync(ioctl, 0, body, token, sign: true, sessionId: SessionId).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Receive a CREATE and answer it with the FileId, oplock level and create contexts given ([MS-SMB2] 2.2.14).
        /// </summary>
        internal static async Task<ComplianceClientWireMessage> CreateAsync(
            ComplianceClientFakeConnection connection,
            ulong fileId,
            Smb2OplockLevel oplockLevel,
            IReadOnlyList<Smb2CreateContext>? contexts,
            CancellationToken token)
        {
            ComplianceClientWireMessage create = await connection.ExpectAsync(Smb2Command.Create, token).ConfigureAwait(false);
            await connection.RespondAsync(create, 0, CreateBody(fileId, oplockLevel, contexts), token, credits: 4, sign: true, sessionId: SessionId).ConfigureAwait(false);
            return create;
        }

        internal static byte[] CreateBody(ulong fileId, Smb2OplockLevel oplockLevel, IReadOnlyList<Smb2CreateContext>? contexts)
        {
            return new Smb2CreateResponse
            {
                OplockLevel = oplockLevel,
                CreateAction = Smb2CreateAction.Created,
                FileAttributes = FileAttributes.Archive,
                PersistentFileId = fileId,
                VolatileFileId = fileId,
                CreateContexts = contexts == null || contexts.Count == 0 ? Array.Empty<byte>() : Smb2CreateContextCodec.Encode(contexts)
            }.ToByteArray();
        }

        /// <summary>
        /// SMB2_CREATE_RESPONSE_LEASE_V2 ([MS-SMB2] 2.2.14.2.11) with the given state and epoch.
        /// </summary>
        internal static Smb2CreateContext LeaseV2(byte[] leaseKey, Smb2LeaseState state, ushort epoch)
        {
            return new Smb2CreateResponseLeaseV2Context
            {
                LeaseKey = leaseKey,
                LeaseState = state,
                Epoch = epoch
            }.ToCreateContext();
        }

        /// <summary>
        /// SMB2_CREATE_RESPONSE_LEASE ([MS-SMB2] 2.2.14.2.10) with the given state.
        /// </summary>
        internal static Smb2CreateContext LeaseV1(byte[] leaseKey, Smb2LeaseState state)
        {
            return new Smb2CreateResponseLeaseContext
            {
                LeaseKey = leaseKey,
                LeaseState = state
            }.ToCreateContext();
        }

        /// <summary>
        /// The lease response context a server of <paramref name="dialect" /> sends.
        /// </summary>
        internal static Smb2CreateContext Lease(SmbDialect dialect, byte[] leaseKey, Smb2LeaseState state, ushort epoch)
        {
            return ComplianceDialects.IsSmb3(dialect) ? LeaseV2(leaseKey, state, epoch) : LeaseV1(leaseKey, state);
        }

        /// <summary>
        /// SMB2 Oplock Break Notification ([MS-SMB2] 2.2.23.1), MessageId 0xFFFFFFFFFFFFFFFF.
        /// </summary>
        internal static Task SendOplockBreakAsync(ComplianceClientFakeConnection connection, ulong fileId, Smb2OplockLevel newLevel, CancellationToken token)
        {
            byte[] body = new Smb2OplockBreakNotification
            {
                OplockLevel = newLevel,
                PersistentFileId = fileId,
                VolatileFileId = fileId
            }.ToByteArray();
            return connection.SendMessageAsync(NotificationHeader(Smb2Command.OplockBreak), body, token);
        }

        /// <summary>
        /// SMB2 Lease Break Notification ([MS-SMB2] 2.2.23.2), MessageId 0xFFFFFFFFFFFFFFFF.
        /// </summary>
        internal static Task SendLeaseBreakAsync(
            ComplianceClientFakeConnection connection,
            byte[] leaseKey,
            Smb2LeaseState current,
            Smb2LeaseState next,
            ushort newEpoch,
            bool ackRequired,
            CancellationToken token)
        {
            byte[] body = new Smb2LeaseBreakNotification
            {
                NewEpoch = newEpoch,
                Flags = ackRequired ? Smb2LeaseBreakNotificationFlags.AcknowledgmentRequired : Smb2LeaseBreakNotificationFlags.None,
                LeaseKey = leaseKey,
                CurrentLeaseState = current,
                NewLeaseState = next
            }.ToByteArray();
            return connection.SendMessageAsync(NotificationHeader(Smb2Command.OplockBreak), body, token);
        }

        /// <summary>
        /// A header for an unsolicited server message ([MS-SMB2] 3.3.4.6 / 3.3.4.7): MessageId 0xFFFFFFFFFFFFFFFF,
        /// SessionId 0, TreeId 0, not signed.
        /// </summary>
        internal static ComplianceHeader NotificationHeader(Smb2Command command)
        {
            return new ComplianceHeader
            {
                CreditCharge = 0,
                Status = 0,
                Command = (ushort)command,
                Credits = 0,
                Flags = ComplianceHeader.FlagServerToRedirector,
                MessageId = NotificationMessageId,
                SessionId = 0,
                TreeId = 0
            };
        }

        /// <summary>
        /// Receive the client's Oplock Break Acknowledgment (2.2.24.1) and answer it with an Oplock Break Response
        /// (2.2.25.1); returns the acknowledged level.
        /// </summary>
        internal static async Task<Smb2OplockLevel> AcknowledgeOplockBreakAsync(ComplianceClientFakeConnection connection, CancellationToken token)
        {
            ComplianceClientWireMessage ack = await connection.ExpectAsync(Smb2Command.OplockBreak, token).ConfigureAwait(false);

            if (ComplianceReader.U16(ack.Body, 0, "StructureSize") != 24)
            {
                throw new ComplianceWireException("Expected an Oplock Break Acknowledgment (StructureSize 24); the client sent " + ack + ".");
            }

            Smb2OplockBreakAcknowledgment request = Smb2OplockBreakAcknowledgment.ReadFrom(ack.Body);
            byte[] body = new Smb2OplockBreakResponse
            {
                OplockLevel = request.OplockLevel,
                PersistentFileId = request.PersistentFileId,
                VolatileFileId = request.VolatileFileId
            }.ToByteArray();
            await connection.RespondAsync(ack, 0, body, token, sign: true, sessionId: SessionId).ConfigureAwait(false);
            return request.OplockLevel;
        }

        /// <summary>
        /// Receive the client's Lease Break Acknowledgment (2.2.24.2) and answer it with a Lease Break Response
        /// (2.2.25.2); returns the acknowledged lease state.
        /// </summary>
        internal static async Task<Smb2LeaseState> AcknowledgeLeaseBreakAsync(ComplianceClientFakeConnection connection, CancellationToken token)
        {
            ComplianceClientWireMessage ack = await connection.ExpectAsync(Smb2Command.OplockBreak, token).ConfigureAwait(false);

            if (ComplianceReader.U16(ack.Body, 0, "StructureSize") != 36)
            {
                throw new ComplianceWireException("Expected a Lease Break Acknowledgment (StructureSize 36); the client sent " + ack + ".");
            }

            Smb2LeaseBreakAcknowledgment request = Smb2LeaseBreakAcknowledgment.ReadFrom(ack.Body);
            byte[] body = new Smb2LeaseBreakResponse
            {
                LeaseKey = request.LeaseKey,
                LeaseState = request.LeaseState
            }.ToByteArray();
            await connection.RespondAsync(ack, 0, body, token, sign: true, sessionId: SessionId).ConfigureAwait(false);
            return request.LeaseState;
        }

        /// <summary>
        /// Epoch of the SMB2_CREATE_REQUEST_LEASE_V2 context (2.2.13.2.10) of a CREATE request, or <c>null</c> without one.
        /// </summary>
        internal static ushort? RequestLeaseEpoch(ComplianceClientWireMessage create)
        {
            byte[]? lease = ComplianceClientWireChecks.CreateContext(create, "RqLs");
            return lease == null || lease.Length < 52 ? null : ComplianceReader.U16(lease, 48, "Epoch");
        }

        /// <summary>
        /// LeaseState of the lease context of a CREATE request, or <c>null</c> without one.
        /// </summary>
        internal static Smb2LeaseState? RequestLeaseState(ComplianceClientWireMessage create)
        {
            byte[]? lease = ComplianceClientWireChecks.CreateContext(create, "RqLs");
            return lease == null || lease.Length < 20 ? null : (Smb2LeaseState)ComplianceReader.U32(lease, 16, "LeaseState");
        }

        /// <summary>
        /// Send the responses to a compound request in one frame ([MS-SMB2] 3.3.4.1.3): each message 8-byte aligned,
        /// NextCommand chaining them, SMB2_FLAGS_RELATED_OPERATIONS mirrored from the request, and each message signed
        /// on its own unless it is an interim response.
        /// </summary>
        internal static Task SendCompoundAsync(ComplianceClientFakeConnection connection, IReadOnlyList<ComplianceClientCompoundReply> replies, CancellationToken token)
        {
            List<byte[]> messages = new List<byte[]>();

            for (int index = 0; index < replies.Count; index++)
            {
                ComplianceClientCompoundReply reply = replies[index];
                bool last = index == replies.Count - 1;
                int length = ComplianceHeader.Size + reply.Body.Length;
                int padded = last ? length : (length + 7) & ~7;
                ComplianceHeader header = new ComplianceHeader
                {
                    CreditCharge = reply.Request.Header.CreditCharge,
                    Status = reply.Status,
                    Command = reply.Request.Header.Command,
                    Credits = reply.Credits,
                    Flags = ComplianceHeader.FlagServerToRedirector | (reply.Request.Header.Flags & ComplianceHeader.FlagRelatedOperations),
                    NextCommand = last ? 0U : (uint)padded,
                    MessageId = reply.Request.Header.MessageId,
                    SessionId = SessionId,
                    TreeId = reply.Request.Header.TreeId
                };

                if (reply.AsyncId.HasValue)
                {
                    header.Flags |= ComplianceHeader.FlagAsyncCommand;
                    header.AsyncId = reply.AsyncId.Value;
                }

                bool sign = reply.Status != (uint)NtStatus.Pending;

                if (sign)
                {
                    header.Flags |= ComplianceHeader.FlagSigned;
                }

                byte[] message = new byte[padded];
                header.WriteTo(message);
                Buffer.BlockCopy(reply.Body, 0, message, ComplianceHeader.Size, reply.Body.Length);

                if (sign)
                {
                    if (!connection.Decoder.TryGetSession(SessionId, out ComplianceSession? session) || session == null)
                    {
                        throw new ComplianceWireException("No keys for the compound response's session.");
                    }

                    byte[] signature = ComplianceConnection.ComputeSignature(session, message, header.MessageId, isServerToClient: true, isCancel: false);
                    Buffer.BlockCopy(signature, 0, message, 48, 16);
                }

                messages.Add(message);
            }

            int total = 0;

            foreach (byte[] message in messages)
            {
                total += message.Length;
            }

            byte[] frame = new byte[total];
            int offset = 0;

            foreach (byte[] message in messages)
            {
                Buffer.BlockCopy(message, 0, frame, offset, message.Length);
                offset += message.Length;
            }

            return connection.SendFrameAsync(frame, token);
        }

        private static uint Capabilities(SmbDialect dialect)
        {
            uint capabilities = 0;

            if (dialect >= SmbDialect.Smb21)
            {
                capabilities |= ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu;
            }

            if (dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302)
            {
                capabilities |= ComplianceSteps.CapEncryption;
            }

            return capabilities;
        }
    }
}
