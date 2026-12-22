namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using OpenCIFS.Security;

    /// <summary>
    /// Hand-encoded SMB2 response bodies ([MS-SMB2] 2.2) for the scripted server, built with
    /// <see cref="ComplianceWriter" /> so a case can put any value, valid or not, in any field.
    /// </summary>
    internal static class ComplianceClientResponses
    {
        internal const ushort ContextPreauth = 0x0001;
        internal const ushort ContextEncryption = 0x0002;
        internal const ushort ContextSigning = 0x0008;

        /// <summary>
        /// SMB2 NEGOTIATE response ([MS-SMB2] 2.2.4) with an SPNEGO negTokenInit offering NTLM and, when given, a
        /// negotiate context list (each context 8-byte aligned from the start of the SMB2 header).
        /// </summary>
        internal static byte[] Negotiate(ushort dialectRevision, ushort securityMode, uint capabilities, Guid serverGuid, uint maxSize, IReadOnlyList<ComplianceNegotiateContext>? contexts)
        {
            byte[] securityBuffer = SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm }
            });
            ComplianceWriter writer = new ComplianceWriter();
            writer.U16(65).U16(securityMode).U16(dialectRevision).U16((ushort)(contexts?.Count ?? 0));
            writer.Guid(serverGuid).U32(capabilities).U32(maxSize).U32(maxSize).U32(maxSize);
            writer.U64((ulong)DateTime.UtcNow.ToFileTimeUtc()).U64(0);
            writer.U16((ushort)ComplianceWriter.HeaderOffset(64)).U16((ushort)securityBuffer.Length);
            int contextOffsetPosition = writer.Length;
            writer.U32(0);
            writer.Bytes(securityBuffer);

            if (contexts != null && contexts.Count > 0)
            {
                writer.Align(8);
                writer.PatchU32(contextOffsetPosition, (uint)ComplianceWriter.HeaderOffset(writer.Length));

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

        internal static ComplianceNegotiateContext PreauthContext()
        {
            byte[] salt = new byte[32];
            RandomNumberGenerator.Fill(salt);
            ComplianceWriter writer = new ComplianceWriter().U16(1).U16(32).U16(0x0001).Bytes(salt);
            return new ComplianceNegotiateContext(ContextPreauth, writer.ToArray());
        }

        internal static ComplianceNegotiateContext EncryptionContext(ushort cipher)
        {
            return new ComplianceNegotiateContext(ContextEncryption, new ComplianceWriter().U16(1).U16(cipher).ToArray());
        }

        internal static ComplianceNegotiateContext SigningContext(ushort algorithm)
        {
            return new ComplianceNegotiateContext(ContextSigning, new ComplianceWriter().U16(1).U16(algorithm).ToArray());
        }

        /// <summary>
        /// SMB2 SESSION_SETUP response ([MS-SMB2] 2.2.6).
        /// </summary>
        internal static byte[] SessionSetup(ushort sessionFlags, byte[] securityBuffer)
        {
            return new ComplianceWriter().U16(9).U16(sessionFlags).U16((ushort)ComplianceWriter.HeaderOffset(8)).U16((ushort)securityBuffer.Length).Bytes(securityBuffer).ToArray();
        }

        /// <summary>
        /// SMB2 TREE_CONNECT response ([MS-SMB2] 2.2.10) for a disk share with full access.
        /// </summary>
        internal static byte[] TreeConnect(uint shareFlags)
        {
            return new ComplianceWriter().U16(16).U8(0x01).U8(0).U32(shareFlags).U32(0).U32(0x001F01FFU).ToArray();
        }

        /// <summary>
        /// SMB2 ECHO response ([MS-SMB2] 2.2.29).
        /// </summary>
        internal static byte[] Echo()
        {
            return new ComplianceWriter().U16(4).U16(0).ToArray();
        }

        /// <summary>
        /// SMB2 ERROR response ([MS-SMB2] 2.2.2): StructureSize 9, no error contexts, ByteCount 0 and the one byte of
        /// ErrorData the structure requires.
        /// </summary>
        internal static byte[] Error()
        {
            return new ComplianceWriter().U16(9).U8(0).U8(0).U32(0).U8(0).ToArray();
        }
    }
}
