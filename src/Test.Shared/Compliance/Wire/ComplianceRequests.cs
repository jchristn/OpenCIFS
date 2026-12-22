namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;

    /// <summary>
    /// Request bodies encoded by hand from the [MS-SMB2] 2.2 layouts. Offsets are from the start of the SMB2 header.
    /// The library's own encoders are checked against these in the encoding cases, so the two never share a bug.
    /// </summary>
    internal static class ComplianceRequests
    {
        internal const uint GenericRead = 0x80000000U;
        internal const uint GenericWrite = 0x40000000U;
        internal const uint GenericAll = 0x10000000U;
        internal const uint MaximumAllowed = 0x02000000U;
        internal const uint Delete = 0x00010000U;
        internal const uint Synchronize = 0x00100000U;
        internal const uint ReadControl = 0x00020000U;
        internal const uint FileReadData = 0x00000001U;
        internal const uint FileWriteData = 0x00000002U;
        internal const uint FileAppendData = 0x00000004U;
        internal const uint FileReadEa = 0x00000008U;
        internal const uint FileReadAttributes = 0x00000080U;
        internal const uint FileWriteAttributes = 0x00000100U;
        internal const uint FileListDirectory = 0x00000001U;
        internal const uint ShareAll = 0x00000007U;
        internal const uint ShareNone = 0x00000000U;
        internal const uint DispositionSupersede = 0;
        internal const uint DispositionOpen = 1;
        internal const uint DispositionCreate = 2;
        internal const uint DispositionOpenIf = 3;
        internal const uint DispositionOverwrite = 4;
        internal const uint DispositionOverwriteIf = 5;
        internal const uint OptionDirectoryFile = 0x00000001U;
        internal const uint OptionNonDirectoryFile = 0x00000040U;
        internal const uint OptionDeleteOnClose = 0x00001000U;
        internal const uint AttributeNormal = 0x00000080U;
        internal const uint AttributeDirectory = 0x00000010U;
        internal const byte OplockNone = 0x00;
        internal const byte OplockLevelII = 0x01;
        internal const byte OplockExclusive = 0x08;
        internal const byte OplockBatch = 0x09;
        internal const byte OplockLease = 0xFF;
        internal const uint ImpersonationImpersonation = 2;

        internal static ushort DialectValue(OpenCIFS.Protocol.SmbDialect dialect)
        {
            switch (dialect)
            {
                case OpenCIFS.Protocol.SmbDialect.Smb2002:
                    return 0x0202;
                case OpenCIFS.Protocol.SmbDialect.Smb21:
                    return 0x0210;
                case OpenCIFS.Protocol.SmbDialect.Smb30:
                    return 0x0300;
                case OpenCIFS.Protocol.SmbDialect.Smb302:
                    return 0x0302;
                case OpenCIFS.Protocol.SmbDialect.Smb311:
                    return 0x0311;
                default:
                    throw new ArgumentOutOfRangeException(nameof(dialect), "SMB1 has no SMB2 dialect revision.");
            }
        }

        /// <summary>
        /// SMB2 NEGOTIATE request ([MS-SMB2] 2.2.3). Contexts are written only when the dialect list contains 0x0311 or
        /// <paramref name="forceContexts" /> is set.
        /// </summary>
        internal static byte[] Negotiate(
            IReadOnlyList<ushort> dialects,
            ushort securityMode,
            uint capabilities,
            Guid clientGuid,
            IReadOnlyList<ComplianceNegotiateContext>? contexts,
            bool forceContexts = false,
            ushort? dialectCountOverride = null,
            ushort structureSize = 36)
        {
            bool withContexts = contexts != null && (forceContexts || Contains(dialects, 0x0311));
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U16(dialectCountOverride ?? (ushort)dialects.Count).U16(securityMode).U16(0).U32(capabilities).Guid(clientGuid);
            int contextOffsetPosition = writer.Length;
            writer.U32(0).U16(0).U16(0);

            for (int index = 0; index < dialects.Count; index++)
            {
                writer.U16(dialects[index]);
            }

            if (withContexts)
            {
                writer.Align(8);
                writer.PatchU32(contextOffsetPosition, (uint)ComplianceWriter.HeaderOffset(writer.Length));
                writer.PatchU16(contextOffsetPosition + 4, (ushort)contexts!.Count);

                for (int index = 0; index < contexts.Count; index++)
                {
                    if (index > 0)
                    {
                        writer.Align(8);
                    }

                    writer.U16(contexts[index].ContextType).U16((ushort)contexts[index].Data.Length).U32(0).Bytes(contexts[index].Data);
                }
            }

            return writer.ToArray();
        }

        internal static ComplianceNegotiateContext PreauthContext(byte[]? salt = null, params ushort[] hashAlgorithms)
        {
            byte[] saltBytes = salt ?? Guid.NewGuid().ToByteArray();
            ushort[] algorithms = hashAlgorithms.Length == 0 ? new ushort[] { 0x0001 } : hashAlgorithms;
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16((ushort)algorithms.Length).U16((ushort)saltBytes.Length);

            for (int index = 0; index < algorithms.Length; index++)
            {
                writer.U16(algorithms[index]);
            }

            writer.Bytes(saltBytes);
            return new ComplianceNegotiateContext(0x0001, writer.ToArray());
        }

        internal static ComplianceNegotiateContext EncryptionContext(params ushort[] ciphers)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16((ushort)ciphers.Length);

            for (int index = 0; index < ciphers.Length; index++)
            {
                writer.U16(ciphers[index]);
            }

            return new ComplianceNegotiateContext(0x0002, writer.ToArray());
        }

        internal static ComplianceNegotiateContext SigningContext(params ushort[] algorithms)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16((ushort)algorithms.Length);

            for (int index = 0; index < algorithms.Length; index++)
            {
                writer.U16(algorithms[index]);
            }

            return new ComplianceNegotiateContext(0x0008, writer.ToArray());
        }

        internal static ComplianceNegotiateContext CompressionContext(params ushort[] algorithms)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16((ushort)algorithms.Length).U16(0).U32(0);

            for (int index = 0; index < algorithms.Length; index++)
            {
                writer.U16(algorithms[index]);
            }

            return new ComplianceNegotiateContext(0x0003, writer.ToArray());
        }

        internal static ComplianceNegotiateContext NetnameContext(string name)
        {
            return new ComplianceNegotiateContext(0x0005, Encoding.Unicode.GetBytes(name));
        }

        internal static ComplianceNegotiateContext TransportContext(uint flags)
        {
            return new ComplianceNegotiateContext(0x0006, BitConverter.GetBytes(flags));
        }

        internal static ComplianceNegotiateContext RdmaTransformContext(params ushort[] transforms)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16((ushort)transforms.Length).U16(0).U32(0);

            for (int index = 0; index < transforms.Length; index++)
            {
                writer.U16(transforms[index]);
            }

            return new ComplianceNegotiateContext(0x0007, writer.ToArray());
        }

        /// <summary>
        /// SMB2 SESSION_SETUP request ([MS-SMB2] 2.2.5).
        /// </summary>
        internal static byte[] SessionSetup(byte flags, byte securityMode, uint capabilities, ulong previousSessionId, byte[] securityBuffer, ushort structureSize = 25)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(flags).U8(securityMode).U32(capabilities).U32(0);
            writer.U16((ushort)ComplianceWriter.HeaderOffset(24)).U16((ushort)securityBuffer.Length).U64(previousSessionId);
            writer.Bytes(securityBuffer);
            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 LOGOFF, TREE_DISCONNECT, ECHO and CANCEL requests: StructureSize 4 and two reserved bytes ([MS-SMB2]
        /// 2.2.7, 2.2.11, 2.2.28, 2.2.30).
        /// </summary>
        internal static byte[] Empty4(ushort structureSize = 4)
        {
            return new ComplianceWriter().U16(structureSize).U16(0).ToArray();
        }

        /// <summary>
        /// SMB2 TREE_CONNECT request ([MS-SMB2] 2.2.9) without the 3.1.1 extension.
        /// </summary>
        internal static byte[] TreeConnect(string path, ushort flags = 0, ushort structureSize = 9)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(path);
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U16(flags).U16((ushort)ComplianceWriter.HeaderOffset(8)).U16((ushort)pathBytes.Length).Bytes(pathBytes);
            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 CREATE request ([MS-SMB2] 2.2.13). Contexts are chained with 8-byte alignment ([MS-SMB2] 2.2.13.2).
        /// </summary>
        internal static byte[] Create(
            string name,
            uint desiredAccess,
            uint shareAccess,
            uint disposition,
            uint options,
            uint attributes = AttributeNormal,
            byte oplock = OplockNone,
            uint impersonation = ImpersonationImpersonation,
            IReadOnlyList<ComplianceCreateContext>? contexts = null,
            ushort structureSize = 57)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(name);
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(0).U8(oplock).U32(impersonation).U64(0).U64(0);
            writer.U32(desiredAccess).U32(attributes).U32(shareAccess).U32(disposition).U32(options);
            writer.U16((ushort)ComplianceWriter.HeaderOffset(56)).U16((ushort)nameBytes.Length);
            int contextsPosition = writer.Length;
            writer.U32(0).U32(0);
            writer.Bytes(nameBytes);

            if (nameBytes.Length == 0)
            {
                // The Buffer is at least one byte ([MS-SMB2] 2.2.13).
                writer.U8(0);
            }

            if (contexts != null && contexts.Count > 0)
            {
                writer.Align(8);
                int start = writer.Length;
                byte[] chain = EncodeCreateContexts(contexts);
                writer.Bytes(chain);
                writer.PatchU32(contextsPosition, (uint)ComplianceWriter.HeaderOffset(start));
                writer.PatchU32(contextsPosition + 4, (uint)chain.Length);
            }

            return writer.ToArray();
        }

        internal static byte[] EncodeCreateContexts(IReadOnlyList<ComplianceCreateContext> contexts)
        {
            ComplianceWriter writer = new ComplianceWriter();

            for (int index = 0; index < contexts.Count; index++)
            {
                int start = writer.Length;
                byte[] nameBytes = Encoding.Latin1.GetBytes(contexts[index].Name);
                byte[] data = contexts[index].Data;
                int dataOffset = data.Length == 0 ? 0 : Align8(16 + nameBytes.Length);
                writer.U32(0).U16(16).U16((ushort)nameBytes.Length).U16(0).U16((ushort)dataOffset).U32((uint)data.Length);
                writer.Bytes(nameBytes);

                if (data.Length > 0)
                {
                    while (writer.Length - start < dataOffset)
                    {
                        writer.U8(0);
                    }

                    writer.Bytes(data);
                }

                if (index < contexts.Count - 1)
                {
                    writer.Align(8);
                    writer.PatchU32(start, (uint)(writer.Length - start));
                }
            }

            return writer.ToArray();
        }

        /// <summary>
        /// SMB2_CREATE_REQUEST_LEASE ([MS-SMB2] 2.2.13.2.8), 32 bytes.
        /// </summary>
        internal static ComplianceCreateContext LeaseV1(Guid leaseKey, uint leaseState)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.Guid(leaseKey).U32(leaseState).U32(0).U64(0);
            return new ComplianceCreateContext("RqLs", writer.ToArray());
        }

        /// <summary>
        /// SMB2_CREATE_REQUEST_LEASE_V2 ([MS-SMB2] 2.2.13.2.10), 52 bytes.
        /// </summary>
        internal static ComplianceCreateContext LeaseV2(Guid leaseKey, uint leaseState, Guid parentLeaseKey, uint flags = 0, ushort epoch = 0)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.Guid(leaseKey).U32(leaseState).U32(flags).U64(0).Guid(parentLeaseKey).U16(epoch).U16(0);
            return new ComplianceCreateContext("RqLs", writer.ToArray());
        }

        /// <summary>
        /// SMB2_CREATE_DURABLE_HANDLE_REQUEST ([MS-SMB2] 2.2.13.2.3), 16 reserved bytes.
        /// </summary>
        internal static ComplianceCreateContext DurableV1Request()
        {
            return new ComplianceCreateContext("DHnQ", new byte[16]);
        }

        /// <summary>
        /// SMB2_CREATE_DURABLE_HANDLE_RECONNECT ([MS-SMB2] 2.2.13.2.4): the 16-byte file ID.
        /// </summary>
        internal static ComplianceCreateContext DurableV1Reconnect(ulong persistentFileId, ulong volatileFileId)
        {
            return new ComplianceCreateContext("DHnC", new ComplianceWriter().U64(persistentFileId).U64(volatileFileId).ToArray());
        }

        /// <summary>
        /// SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 ([MS-SMB2] 2.2.13.2.11), 32 bytes.
        /// </summary>
        internal static ComplianceCreateContext DurableV2Request(Guid createGuid, uint timeout, uint flags)
        {
            return new ComplianceCreateContext("DH2Q", new ComplianceWriter().U32(timeout).U32(flags).U64(0).Guid(createGuid).ToArray());
        }

        /// <summary>
        /// SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 ([MS-SMB2] 2.2.13.2.12), 36 bytes.
        /// </summary>
        internal static ComplianceCreateContext DurableV2Reconnect(ulong persistentFileId, ulong volatileFileId, Guid createGuid, uint flags)
        {
            return new ComplianceCreateContext("DH2C", new ComplianceWriter().U64(persistentFileId).U64(volatileFileId).Guid(createGuid).U32(flags).ToArray());
        }

        internal static byte[] Close(ulong persistentFileId, ulong volatileFileId, ushort flags = 0, ushort structureSize = 24)
        {
            return new ComplianceWriter().U16(structureSize).U16(flags).U32(0).U64(persistentFileId).U64(volatileFileId).ToArray();
        }

        internal static byte[] Flush(ulong persistentFileId, ulong volatileFileId, ushort structureSize = 24)
        {
            return new ComplianceWriter().U16(structureSize).U16(0).U32(0).U64(persistentFileId).U64(volatileFileId).ToArray();
        }

        /// <summary>
        /// SMB2 READ request ([MS-SMB2] 2.2.19); the Buffer is one zero byte.
        /// </summary>
        internal static byte[] Read(ulong persistentFileId, ulong volatileFileId, ulong offset, uint length, uint minimumCount = 0, byte flags = 0, uint channel = 0, ushort structureSize = 49)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(0x50).U8(flags).U32(length).U64(offset).U64(persistentFileId).U64(volatileFileId);
            writer.U32(minimumCount).U32(channel).U32(0).U16(0).U16(0).U8(0);
            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 WRITE request ([MS-SMB2] 2.2.21).
        /// </summary>
        internal static byte[] Write(ulong persistentFileId, ulong volatileFileId, ulong offset, byte[] data, uint flags = 0, uint channel = 0, ushort structureSize = 49)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U16((ushort)ComplianceWriter.HeaderOffset(48)).U32((uint)data.Length).U64(offset).U64(persistentFileId).U64(volatileFileId);
            writer.U32(channel).U32(0).U16(0).U16(0).U32(flags).Bytes(data);
            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 LOCK request ([MS-SMB2] 2.2.26) with one or more SMB2_LOCK_ELEMENT entries.
        /// </summary>
        internal static byte[] Lock(ulong persistentFileId, ulong volatileFileId, uint lockSequence, IReadOnlyList<ComplianceLockElement> locks, ushort structureSize = 48, ushort? lockCountOverride = null)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U16(lockCountOverride ?? (ushort)locks.Count).U32(lockSequence).U64(persistentFileId).U64(volatileFileId);

            for (int index = 0; index < locks.Count; index++)
            {
                writer.U64(locks[index].Offset).U64(locks[index].Length).U32(locks[index].Flags).U32(0);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 IOCTL request ([MS-SMB2] 2.2.31).
        /// </summary>
        internal static byte[] Ioctl(uint ctlCode, ulong persistentFileId, ulong volatileFileId, byte[] input, uint maxOutputResponse, uint flags = 0x00000001U, uint maxInputResponse = 0, ushort structureSize = 57)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U16(0).U32(ctlCode).U64(persistentFileId).U64(volatileFileId);
            writer.U32(input.Length == 0 ? 0U : (uint)ComplianceWriter.HeaderOffset(56)).U32((uint)input.Length).U32(maxInputResponse);
            writer.U32(0).U32(0).U32(maxOutputResponse).U32(flags).U32(0);
            writer.Bytes(input);
            return writer.ToArray();
        }

        /// <summary>
        /// VALIDATE_NEGOTIATE_INFO input ([MS-SMB2] 2.2.31.4).
        /// </summary>
        internal static byte[] ValidateNegotiateInfo(uint capabilities, Guid clientGuid, ushort securityMode, IReadOnlyList<ushort> dialects)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U32(capabilities).Guid(clientGuid).U16(securityMode).U16((ushort)dialects.Count);

            for (int index = 0; index < dialects.Count; index++)
            {
                writer.U16(dialects[index]);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 QUERY_DIRECTORY request ([MS-SMB2] 2.2.33).
        /// </summary>
        internal static byte[] QueryDirectory(ulong persistentFileId, ulong volatileFileId, byte informationClass, byte flags, string pattern, uint outputBufferLength, uint fileIndex = 0, ushort structureSize = 33)
        {
            byte[] patternBytes = Encoding.Unicode.GetBytes(pattern);
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(informationClass).U8(flags).U32(fileIndex).U64(persistentFileId).U64(volatileFileId);
            writer.U16(patternBytes.Length == 0 ? (ushort)0 : (ushort)ComplianceWriter.HeaderOffset(32)).U16((ushort)patternBytes.Length).U32(outputBufferLength);
            writer.Bytes(patternBytes);

            if (patternBytes.Length == 0)
            {
                writer.U8(0);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 CHANGE_NOTIFY request ([MS-SMB2] 2.2.35).
        /// </summary>
        internal static byte[] ChangeNotify(ulong persistentFileId, ulong volatileFileId, ushort flags, uint outputBufferLength, uint completionFilter, ushort structureSize = 32)
        {
            return new ComplianceWriter().U16(structureSize).U16(flags).U32(outputBufferLength).U64(persistentFileId).U64(volatileFileId).U32(completionFilter).U32(0).ToArray();
        }

        /// <summary>
        /// SMB2 QUERY_INFO request ([MS-SMB2] 2.2.37).
        /// </summary>
        internal static byte[] QueryInfo(byte infoType, byte informationClass, ulong persistentFileId, ulong volatileFileId, uint outputBufferLength, uint additionalInformation = 0, uint flags = 0, byte[]? input = null, ushort structureSize = 41)
        {
            byte[] inputBytes = input ?? Array.Empty<byte>();
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(infoType).U8(informationClass).U32(outputBufferLength);
            writer.U16(inputBytes.Length == 0 ? (ushort)0 : (ushort)ComplianceWriter.HeaderOffset(40)).U16(0).U32((uint)inputBytes.Length);
            writer.U32(additionalInformation).U32(flags).U64(persistentFileId).U64(volatileFileId);
            writer.Bytes(inputBytes);

            if (inputBytes.Length == 0)
            {
                writer.U8(0);
            }

            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 SET_INFO request ([MS-SMB2] 2.2.39).
        /// </summary>
        internal static byte[] SetInfo(byte infoType, byte informationClass, ulong persistentFileId, ulong volatileFileId, byte[] buffer, uint additionalInformation = 0, ushort structureSize = 33)
        {
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(structureSize).U8(infoType).U8(informationClass).U32((uint)buffer.Length).U16((ushort)ComplianceWriter.HeaderOffset(32)).U16(0);
            writer.U32(additionalInformation).U64(persistentFileId).U64(volatileFileId).Bytes(buffer);
            return writer.ToArray();
        }

        /// <summary>
        /// SMB2 OPLOCK_BREAK acknowledgment ([MS-SMB2] 2.2.24.1), 24 bytes.
        /// </summary>
        internal static byte[] OplockBreakAck(ulong persistentFileId, ulong volatileFileId, byte oplockLevel, ushort structureSize = 24)
        {
            return new ComplianceWriter().U16(structureSize).U8(oplockLevel).U8(0).U32(0).U64(persistentFileId).U64(volatileFileId).ToArray();
        }

        /// <summary>
        /// SMB2 lease break acknowledgment ([MS-SMB2] 2.2.24.2), 36 bytes.
        /// </summary>
        internal static byte[] LeaseBreakAck(Guid leaseKey, uint leaseState, ushort structureSize = 36)
        {
            return new ComplianceWriter().U16(structureSize).U16(0).U32(0).Guid(leaseKey).U32(leaseState).U64(0).ToArray();
        }

        private static int Align8(int value)
        {
            return (value + 7) & ~7;
        }

        private static bool Contains(IReadOnlyList<ushort> values, ushort value)
        {
            for (int index = 0; index < values.Count; index++)
            {
                if (values[index] == value)
                {
                    return true;
                }
            }

            return false;
        }
    }
}
