namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    public sealed partial class OpenCifsServerHost
    {
        private const ushort ErrorResponseStructureSize = 9;
        private const ushort IoctlResponseStructureSize = 49;
        private const uint FsctlSrvCopyChunk = 0x001440F2;
        private const uint FsctlSrvCopyChunkWrite = 0x001480F2;

        /// <summary>
        /// [MS-SMB2] 3.3.4.4: a response that reports a failure carries the SMB2 ERROR response (2.2.2) after its
        /// header, not the command's own response structure. The statuses that are not failures for a command keep
        /// the command's response: STATUS_MORE_PROCESSING_REQUIRED for SESSION_SETUP, STATUS_BUFFER_OVERFLOW for
        /// QUERY_INFO, IOCTL and named-pipe READ, STATUS_INVALID_PARAMETER for an FSCTL_SRV_COPYCHUNK response that
        /// carries an SRV_COPYCHUNK_RESPONSE, and STATUS_NOTIFY_ENUM_DIR for CHANGE_NOTIFY. A payload that is already
        /// an ERROR response keeps its error data.
        /// </summary>
        private Smb2CompoundPacket NormalizeErrorResponses(Smb2CompoundPacket responsePacket)
        {
            bool changed = false;
            List<Smb2CompoundPacketEntry> entries = new List<Smb2CompoundPacketEntry>(responsePacket.Entries.Count);

            for (int index = 0; index < responsePacket.Entries.Count; index++)
            {
                Smb2CompoundPacketEntry entry = responsePacket.Entries[index];

                if (!RequiresErrorResponse(entry))
                {
                    entries.Add(entry);
                    continue;
                }

                changed = true;
                entries.Add(new Smb2CompoundPacketEntry(entry.Header, CreateErrorResponseBody(entry)));
            }

            return changed ? new Smb2CompoundPacket(entries) : responsePacket;
        }

        /// <summary>
        /// The ERROR response body for a failed request ([MS-SMB2] 2.2.2). A QUERY_INFO that fails with
        /// STATUS_INFO_LENGTH_MISMATCH on a 3.1.1 connection carries one error context with ErrorDataLength 0 and
        /// ErrorId 0, so ByteCount is 8 ([MS-SMB2] 3.3.5.20.1, 3.3.5.20.2); a QUERY_INFO that fails with
        /// STATUS_BUFFER_TOO_SMALL carries the required size ([MS-SMB2] 3.3.5.20.3); every other error has ByteCount 0.
        /// </summary>
        private byte[] CreateErrorResponseBody(Smb2CompoundPacketEntry entry)
        {
            Smb2Header header = entry.Header;

            if (header.Command == Smb2Command.QueryInfo && header.Status == NtStatus.BufferTooSmall)
            {
                return CreateBufferTooSmallErrorBody(entry.Payload);
            }

            if (header.Command == Smb2Command.QueryInfo && header.Status == NtStatus.InfoLengthMismatch && _NegotiatedDialect == SmbDialect.Smb311)
            {
                byte[] body = new byte[16];
                BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0, 2), 9);
                body[2] = 1;
                BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4, 4), 8);
                return body;
            }

            return new Smb2ErrorResponse().ToByteArray();
        }

        /// <summary>
        /// Record that a request entry failed verification before dispatch; it is answered with an ERROR response
        /// carrying <paramref name="status" /> ([MS-SMB2] 3.3.5.2.4). Packets read by the direct-TCP server are
        /// answered; a host driven directly by an application throws, as before.
        /// </summary>
        private void FailRequestEntry(Smb2Header requestHeader, NtStatus status)
        {
            RequestContext context = CurrentRequest;

            // An application that validates packets itself (not through the direct-TCP server) keeps the exception.
            if (!context.AllowAsync)
            {
                throw new ProtocolValidationException("The SMB2 request failed header verification with " + status + " ([MS-SMB2] 3.3.5.2.4).", "requestPacket");
            }

            context.FailedEntries ??= new Dictionary<ulong, NtStatus>();
            context.FailedEntries[requestHeader.MessageId] = status;
        }

        /// <summary>
        /// The ERROR response for an entry that failed verification before dispatch. The request's MessageId is
        /// consumed and credits are granted as for any response ([MS-SMB2] 3.3.4.4); the response is not signed,
        /// because the request was not verified.
        /// </summary>
        private bool TryCreateFailedRequestEntry(Smb2Header requestHeader, out Smb2CompoundPacketEntry? failedEntry)
        {
            failedEntry = null;
            Dictionary<ulong, NtStatus>? failedEntries = CurrentRequest.FailedEntries;

            if (failedEntries == null || !failedEntries.TryGetValue(requestHeader.MessageId, out NtStatus status))
            {
                return false;
            }

            Smb2Header unsignedHeader = CloneHeader(requestHeader);
            unsignedHeader.Flags &= ~Smb2HeaderFlags.Signed;
            ValidateAndAcceptRequestHeader(unsignedHeader, unsignedHeader.Command, unsignedHeader.SessionId, unsignedHeader.TreeId, unsignedHeader.Flags);
            failedEntry = new Smb2CompoundPacketEntry(CreateResponseHeader(unsignedHeader, status), new Smb2ErrorResponse().ToByteArray());
            return true;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.2.6: a request that does not conform to the structures of section 2 fails with
        /// STATUS_INVALID_PARAMETER. Header failures that are not about the request structure (the sequence window,
        /// the connection state) still disconnect, before the request was accepted.
        /// </summary>
        private async Task<Smb2CompoundPacketEntry> HandleWellFormedOrFailAsync(Smb2CompoundPacketEntry requestEntry, CancellationToken cancellationToken)
        {
            try
            {
                return await HandleCompoundRequestEntryCoreAsync(requestEntry, cancellationToken).ConfigureAwait(false);
            }
            catch (ProtocolEncodingException exception)
            {
                WriteDiagnostic("Request " + requestEntry.Header.Command + " failed with STATUS_INVALID_PARAMETER: " + exception.Message);
                return CreateMalformedRequestEntry(requestEntry.Header, requireAccepted: false);
            }
            catch (ProtocolValidationException exception) when (!CurrentRequest.MustDisconnect && IsPendingRequest(requestEntry.Header.MessageId))
            {
                WriteDiagnostic("Request " + requestEntry.Header.Command + " failed with STATUS_INVALID_PARAMETER: " + exception.Message);
                return CreateMalformedRequestEntry(requestEntry.Header, requireAccepted: true);
            }
        }

        /// <summary>
        /// An exception that ends the connection without a response, for the conditions the specification answers by
        /// disconnecting.
        /// </summary>
        private ProtocolValidationException TerminateConnection(string message)
        {
            CurrentRequest.MustDisconnect = true;
            return new ProtocolValidationException(message, "request");
        }

        private bool IsPendingRequest(ulong messageId)
        {
            lock (_ConnectionSync)
            {
                return _PendingRequests.ContainsKey(messageId);
            }
        }

        private Smb2CompoundPacketEntry CreateMalformedRequestEntry(Smb2Header requestHeader, bool requireAccepted)
        {
            Smb2Header header = CloneHeader(requestHeader);

            if (!requireAccepted && !IsPendingRequest(header.MessageId))
            {
                ValidateAndAcceptRequestHeader(header, header.Command, header.SessionId, header.TreeId, header.Flags);
            }

            return new Smb2CompoundPacketEntry(CreateResponseHeader(header, NtStatus.InvalidParameter), new Smb2ErrorResponse().ToByteArray());
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.2.9 and 3.3.5.2.11: a request whose SessionId is not in Connection.SessionTable fails with
        /// STATUS_USER_SESSION_DELETED, and one whose TreeId is not in Session.TreeConnectTable fails with
        /// STATUS_NETWORK_NAME_DELETED. ECHO verifies the session only when it is signed, or unencrypted with a nonzero
        /// SessionId ([MS-SMB2] 3.3.5.17).
        /// </summary>
        private bool TryFailSessionOrTreeVerification(Smb2Header requestHeader, out Smb2CompoundPacketEntry? failedEntry)
        {
            failedEntry = null;
            Smb2Command command = requestHeader.Command;
            bool verifySession;

            switch (command)
            {
                case Smb2Command.Logoff:
                case Smb2Command.TreeConnect:
                case Smb2Command.TreeDisconnect:
                case Smb2Command.Create:
                case Smb2Command.Close:
                case Smb2Command.Flush:
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Lock:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryDirectory:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                case Smb2Command.OplockBreak:
                    verifySession = true;
                    break;
                case Smb2Command.Echo:
                    verifySession = (requestHeader.Flags & Smb2HeaderFlags.Signed) != 0 || (!CurrentRequest.Encrypted && requestHeader.SessionId != 0);
                    break;
                default:
                    verifySession = false;
                    break;
            }

            if (!verifySession)
            {
                return false;
            }

            if (!_Sessions.TryGetValue(requestHeader.SessionId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                failedEntry = CreateVerificationFailureEntry(requestHeader, NtStatus.UserSessionDeleted);
                return true;
            }

            // [MS-SMB2] 3.3.5.2.9: on an SMB 3.x session with Session.EncryptData, a request that did not arrive in a
            // TRANSFORM_HEADER fails with STATUS_ACCESS_DENIED (on 3.0 and 3.0.2 because RejectUnencryptedAccess is TRUE
            // whenever the server sets EncryptData).
            if (CurrentRequest.AllowAsync &&
                !CurrentRequest.Encrypted &&
                sessionRecord.EncryptData &&
                sessionRecord.State.IsAuthenticated &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb30)
            {
                failedEntry = CreateVerificationFailureEntry(requestHeader, NtStatus.AccessDenied);
                return true;
            }

            bool verifyTree = command != Smb2Command.Logoff &&
                command != Smb2Command.TreeConnect &&
                command != Smb2Command.Echo &&
                command != Smb2Command.OplockBreak;

            if (verifyTree && sessionRecord.State.IsAuthenticated && !sessionRecord.Trees.ContainsKey(requestHeader.TreeId))
            {
                failedEntry = CreateVerificationFailureEntry(requestHeader, NtStatus.NetworkNameDeleted);
                return true;
            }

            return false;
        }

        private Smb2CompoundPacketEntry CreateVerificationFailureEntry(Smb2Header requestHeader, NtStatus status)
        {
            Smb2Header header = CloneHeader(requestHeader);
            ValidateAndAcceptRequestHeader(header, header.Command, header.SessionId, header.TreeId, header.Flags);
            return new Smb2CompoundPacketEntry(CreateResponseHeader(header, status), new Smb2ErrorResponse().ToByteArray());
        }

        private static bool RequiresErrorResponse(Smb2CompoundPacketEntry entry)
        {
            NtStatus status = entry.Header.Status;

            // Success-severity codes (STATUS_PENDING, STATUS_NOTIFY_CLEANUP, STATUS_NOTIFY_ENUM_DIR) are not failures.
            if (((uint)status >> 30) == 0)
            {
                return false;
            }

            // A payload that is already an ERROR response is kept, with its error data. QUERY_INFO, QUERY_DIRECTORY,
            // CHANGE_NOTIFY and SESSION_SETUP responses also have StructureSize 9, so theirs are always rebuilt.
            if (entry.Payload.Length >= 2 && BinaryPrimitives.ReadUInt16LittleEndian(entry.Payload) == ErrorResponseStructureSize && !HasNineByteResponse(entry.Header.Command))
            {
                return false;
            }

            switch (entry.Header.Command)
            {
                case Smb2Command.SessionSetup:
                    return status != NtStatus.MoreProcessingRequired;
                case Smb2Command.QueryInfo:
                case Smb2Command.Read:
                    return status != NtStatus.BufferOverflow;
                case Smb2Command.Ioctl:
                    // [MS-SMB2] 3.3.5.15.6.1, 3.3.5.15.6.2: a failed server-side copy that has its SRV_COPYCHUNK_RESPONSE
                    // keeps the IOCTL response; its other failures are ERROR responses.
                    return status != NtStatus.BufferOverflow && !IsCopyChunkResponse(entry.Payload);
                case Smb2Command.ChangeNotify:
                    return status != NtStatus.NotifyEnumDir;
                default:
                    return true;
            }
        }

        private static bool HasNineByteResponse(Smb2Command command)
        {
            return command == Smb2Command.QueryInfo || command == Smb2Command.QueryDirectory || command == Smb2Command.ChangeNotify || command == Smb2Command.SessionSetup;
        }

        private static bool IsCopyChunkResponse(byte[] payload)
        {
            if (payload.Length < 8 || BinaryPrimitives.ReadUInt16LittleEndian(payload) != IoctlResponseStructureSize)
            {
                return false;
            }

            uint ctlCode = BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(4, 4));
            return (ctlCode == FsctlSrvCopyChunk || ctlCode == FsctlSrvCopyChunkWrite) &&
                payload.Length >= IoctlResponseOutputCountOffset + 4 &&
                BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(IoctlResponseOutputCountOffset, 4)) == CopyChunkResponseLength;
        }
    }
}
