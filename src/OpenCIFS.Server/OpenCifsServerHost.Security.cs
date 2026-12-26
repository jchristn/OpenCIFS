namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    public sealed partial class OpenCifsServerHost
    {
        private const int BufferTooSmallErrorDataLength = 4;

        /// <summary>
        /// QUERY_INFO with InfoType SMB2_0_INFO_SECURITY ([MS-SMB2] 3.3.5.20.3, [MS-FSA] 2.1.5.14). A store without
        /// security fails it with STATUS_INVALID_DEVICE_REQUEST; READ_CONTROL (owner, group, label, DACL) and
        /// ACCESS_SYSTEM_SECURITY (SACL) are checked against Open.GrantedAccess; the descriptor holds the parts the
        /// AdditionalInformation flags name, unknown flags ignored. A zero or insufficient OutputBufferLength fails with
        /// STATUS_BUFFER_TOO_SMALL and the required size as error data, never with a partial descriptor.
        /// </summary>
        private async Task<OpenCifsServerOperationResult<Smb2QueryInfoResponse>> HandleQuerySecurityAsync(ServerOpenRecord openRecord, Smb2QueryInfoRequest request, CancellationToken cancellationToken)
        {
            if (openRecord.FileSystem is not IOpenCifsFileSystemSecurity security)
            {
                // [MS-FSA] 2.1.5.14: "If the object store does not implement security, the operation MUST be failed
                // with STATUS_INVALID_DEVICE_REQUEST."
                return CreateOperationResult(NtStatus.InvalidDeviceRequest, new Smb2QueryInfoResponse());
            }

            SecurityInformationFlags flags = SelfRelativeSecurityDescriptor.Normalize((SecurityInformationFlags)request.AdditionalInformation);

            if (!OpenCifsServerRequestChecks.CanQuerySecurity(openRecord.GrantedAccess, (uint)flags))
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2QueryInfoResponse());
            }

            byte[] descriptor;

            try
            {
                byte[]? stored = await security.GetSecurityDescriptorAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
                descriptor = stored == null
                    ? SelfRelativeSecurityDescriptor.CreateEmptyDescriptorBytes()
                    : SelfRelativeSecurityDescriptor.Parse(stored).Select(flags);
            }
            catch (ProtocolEncodingException exception)
            {
                WriteDiagnostic("The file system returned a security descriptor that is not valid for '" + openRecord.RelativePath + "': " + exception.Message);
                return CreateOperationResult(NtStatus.InvalidSecurityDescr, new Smb2QueryInfoResponse());
            }
            catch (Exception exception) when (IsStorageException(exception))
            {
                return CreateOperationResult(MapStorageException(exception), new Smb2QueryInfoResponse());
            }

            if (request.OutputBufferLength < (uint)descriptor.Length)
            {
                // [MS-SMB2] 3.3.5.20.3: the required size travels in the ERROR response (CreateErrorResponseBody).
                byte[] requiredLength = new byte[BufferTooSmallErrorDataLength];
                BinaryPrimitives.WriteUInt32LittleEndian(requiredLength, (uint)descriptor.Length);
                return CreateOperationResult(NtStatus.BufferTooSmall, new Smb2QueryInfoResponse { OutputBuffer = requiredLength });
            }

            Smb2QueryInfoResponse response = new Smb2QueryInfoResponse
            {
                OutputBuffer = descriptor
            };
            Smb2QueryInfoResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// SET_INFO with InfoType SMB2_0_INFO_SECURITY ([MS-SMB2] 3.3.5.21.3, [MS-FSA] 2.1.5.17). Steps 1 to 6 check
        /// Open.GrantedAccess (step 3, WRITE_OWNER for owner, group and label, only when the store supports
        /// security); step 7 calls the store, which fails with STATUS_INVALID_DEVICE_REQUEST when it does not implement
        /// security. A descriptor that is not valid fails with STATUS_INVALID_SECURITY_DESCR; OWNER without an owner
        /// SID, or another part on a file whose descriptor has no owner, with STATUS_INVALID_OWNER.
        /// </summary>
        private async Task<NtStatus> ApplySetSecurityAsync(ServerOpenRecord openRecord, Smb2SetInfoRequest request, CancellationToken cancellationToken)
        {
            IOpenCifsFileSystemSecurity? security = openRecord.FileSystem as IOpenCifsFileSystemSecurity;
            SecurityInformationFlags flags = SelfRelativeSecurityDescriptor.Normalize((SecurityInformationFlags)request.AdditionalInformation);

            if (!OpenCifsServerRequestChecks.CanSetSecurity(openRecord.GrantedAccess, (uint)flags, security != null))
            {
                return NtStatus.AccessDenied;
            }

            if (security == null)
            {
                // [MS-FSA] 2.1.5.17: "If the object store does not implement security, the operation MUST be failed with
                // STATUS_INVALID_DEVICE_REQUEST."
                return NtStatus.InvalidDeviceRequest;
            }

            if (openRecord.SnapshotTimestampUtc.HasValue)
            {
                // [MS-FSA] 2.1.1.1: a snapshot is a read-only volume.
                return NtStatus.MediaWriteProtected;
            }

            SelfRelativeSecurityDescriptor input;

            try
            {
                input = SelfRelativeSecurityDescriptor.Parse(request.Buffer);
            }
            catch (ProtocolEncodingException exception)
            {
                WriteDiagnostic("SET_INFO security descriptor for '" + openRecord.RelativePath + "' is not valid: " + exception.Message);
                return NtStatus.InvalidSecurityDescr;
            }

            SecurityInformationFlags parts = flags & SelfRelativeSecurityDescriptor.DescriptorParts;

            if (parts == SecurityInformationFlags.None)
            {
                // Only ATTRIBUTE or SCOPE (or nothing [MS-SMB2] 2.2.39 specifies): [MS-FSA] 2.1.5.17 stores no such part.
                return NtStatus.Success;
            }

            if ((parts & SecurityInformationFlags.Owner) != 0 && input.Owner == null)
            {
                // [MS-FSA] 2.1.5.17: "If InputBuffer.OwnerSid is not present, the operation MUST be failed with
                // STATUS_INVALID_OWNER."
                return NtStatus.InvalidOwner;
            }

            byte[]? stored = await security.GetSecurityDescriptorAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
            SelfRelativeSecurityDescriptor current;

            try
            {
                current = stored == null ? new SelfRelativeSecurityDescriptor() : SelfRelativeSecurityDescriptor.Parse(stored);
            }
            catch (ProtocolEncodingException exception)
            {
                WriteDiagnostic("The file system returned a security descriptor that is not valid for '" + openRecord.RelativePath + "': " + exception.Message);
                return NtStatus.InvalidSecurityDescr;
            }

            if ((parts & SecurityInformationFlags.Owner) == 0 && current.Owner == null)
            {
                // [MS-FSA] 2.1.5.17: "If Open.File.SecurityDescriptor.Owner is NULL, the operation MUST be failed with
                // STATUS_INVALID_OWNER."
                return NtStatus.InvalidOwner;
            }

            // [MS-FSA] 2.1.4.12: SET_SECURITY breaks other opens' handle caching.
            await BreakForOperationAsync(openRecord, Smb2LeaseState.HandleCaching, cancellationToken).ConfigureAwait(false);
            byte[] merged = current.Apply(input, parts).ToByteArray();
            await security.SetSecurityDescriptorAsync(openRecord.CallerContext!, openRecord.Handle!, merged, cancellationToken).ConfigureAwait(false);
            FileNotifyChangeFilter filter = FileNotifyChangeFilter.Security;

            if (!openRecord.IsDirectory)
            {
                // [MS-FSA] 2.1.5.17: a file that is not a directory gets FILE_ATTRIBUTE_ARCHIVE and a new LastChangeTime.
                OpenCifsFileInformation information = await openRecord.FileSystem!.GetInformationAsync(openRecord.CallerContext!, openRecord.Handle!, cancellationToken).ConfigureAwait(false);
                OpenCifsFileBasicInformationChange change = new OpenCifsFileBasicInformationChange();

                if ((information.FileAttributes & ProtocolFileAttributes.Archive) == 0)
                {
                    change.FileAttributes = (information.FileAttributes & ~ProtocolFileAttributes.Normal) | ProtocolFileAttributes.Archive;
                    filter |= FileNotifyChangeFilter.Attributes;
                }

                if (!openRecord.SuppressChangeTimeUpdates)
                {
                    change.ChangeTimeUtc = DateTime.UtcNow;
                }

                if (!change.IsEmpty)
                {
                    await openRecord.FileSystem!.SetBasicInformationAsync(openRecord.CallerContext!, openRecord.Handle!, change, cancellationToken).ConfigureAwait(false);
                }
            }

            PublishModifiedNotification(openRecord.FullPath, filter);
            return NtStatus.Success;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.9.2: the descriptor of an SMB2_CREATE_SD_BUFFER context, for a file the CREATE may create on a
        /// store that implements security. The context is ignored for an existing file and on a store without security
        /// (SHOULD, note 329). A descriptor that is not valid fails the CREATE with STATUS_INVALID_SECURITY_DESCR.
        /// </summary>
        private static NtStatus PrepareCreateSecurityDescriptor(IOpenCifsFileSystem fileSystem, byte[]? contextData, bool exists, out byte[]? securityDescriptor)
        {
            securityDescriptor = null;

            if (contextData == null || exists || fileSystem is not IOpenCifsFileSystemSecurity)
            {
                return NtStatus.Success;
            }

            try
            {
                SelfRelativeSecurityDescriptor parsed = SelfRelativeSecurityDescriptor.Parse(contextData);
                parsed.Control &= ~(SecurityDescriptorControl.DaclAutoInheritRequired | SecurityDescriptorControl.SaclAutoInheritRequired | SecurityDescriptorControl.DaclTrusted | SecurityDescriptorControl.ServerSecurity);
                securityDescriptor = parsed.ToByteArray();
                return NtStatus.Success;
            }
            catch (ProtocolEncodingException)
            {
                return NtStatus.InvalidSecurityDescr;
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.20.3: the ERROR response of a security query that does not fit carries the required size,
        /// as an SMB2_ERROR_CONTEXT (ErrorDataLength 4, ErrorId 0) on SMB 3.1.1 (ByteCount 12) and as the 4-byte value
        /// itself below 3.1.1 (ByteCount 4).
        /// </summary>
        private byte[] CreateBufferTooSmallErrorBody(byte[] queryInfoPayload)
        {
            // Smb2QueryInfoResponse: StructureSize, OutputBufferOffset, OutputBufferLength, then the 4-byte size.
            uint requiredLength = queryInfoPayload.Length >= 12 ? BinaryPrimitives.ReadUInt32LittleEndian(queryInfoPayload.AsSpan(8, 4)) : 0U;

            if (_NegotiatedDialect == SmbDialect.Smb311)
            {
                byte[] context = new byte[12];
                BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(0, 4), BufferTooSmallErrorDataLength);
                BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(8, 4), requiredLength);
                return new Smb2ErrorResponse { ErrorContextCount = 1, ErrorData = context }.ToByteArray();
            }

            byte[] data = new byte[BufferTooSmallErrorDataLength];
            BinaryPrimitives.WriteUInt32LittleEndian(data, requiredLength);
            return new Smb2ErrorResponse { ErrorData = data }.ToByteArray();
        }
    }
}
