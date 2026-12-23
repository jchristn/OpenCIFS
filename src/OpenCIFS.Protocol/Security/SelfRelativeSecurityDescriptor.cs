namespace OpenCIFS.Protocol
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;

    /// <summary>
    /// A SECURITY_DESCRIPTOR in self-relative format ([MS-DTYP] 2.4.6): the owner and group SIDs ([MS-DTYP] 2.4.2.2)
    /// and the system and discretionary ACLs ([MS-DTYP] 2.4.5), kept as their wire bytes. <see cref="Parse" />
    /// validates a descriptor received from a client, <see cref="Select" /> builds the descriptor a query returns
    /// ([MS-FSA] 2.1.5.14), and <see cref="Apply" /> merges the parts a set names ([MS-FSA] 2.1.5.17).
    /// </summary>
    /// <remarks>
    /// Instances are not thread safe; the byte arrays they expose are not copied.
    /// </remarks>
    public sealed class SelfRelativeSecurityDescriptor
    {
        /// <summary>
        /// Size of the fixed part of a self-relative descriptor (Revision, Sbz1, Control and the four offsets):
        /// sizeof(SECURITY_DESCRIPTOR_RELATIVE) in [MS-FSA] 2.1.5.14. 20 bytes.
        /// </summary>
        public const int HeaderLength = 20;

        /// <summary>
        /// The only Revision [MS-DTYP] 2.4.6 defines: 1.
        /// </summary>
        public const byte Revision = 1;

        /// <summary>
        /// SYSTEM_MANDATORY_LABEL_ACE_TYPE ([MS-DTYP] 2.4.4.1): 0x11.
        /// </summary>
        public const byte SystemMandatoryLabelAceType = 0x11;

        /// <summary>
        /// The parts [MS-FSA] 2.1.5.14 and 2.1.5.17 read and write: owner, group, DACL, SACL and label.
        /// </summary>
        public const SecurityInformationFlags DescriptorParts = SecurityInformationFlags.Owner | SecurityInformationFlags.Group | SecurityInformationFlags.Dacl | SecurityInformationFlags.Sacl | SecurityInformationFlags.Label;

        private const int SidFixedLength = 8;
        private const int MaximumSubAuthorityCount = 15;
        private const int AclHeaderLength = 8;
        private const int AceHeaderLength = 4;
        private const byte AclRevision = 2;
        private const byte AclRevisionDs = 4;

        private const SecurityDescriptorControl DaclControl = SecurityDescriptorControl.DaclPresent | SecurityDescriptorControl.DaclDefaulted | SecurityDescriptorControl.DaclProtected | SecurityDescriptorControl.DaclAutoInherited;
        private const SecurityDescriptorControl SaclControl = SecurityDescriptorControl.SaclPresent | SecurityDescriptorControl.SaclDefaulted | SecurityDescriptorControl.SaclProtected | SecurityDescriptorControl.SaclAutoInherited;

        /// <summary>
        /// Control flags. <see cref="SecurityDescriptorControl.SelfRelative" /> is always set on the wire.
        /// Default: <see cref="SecurityDescriptorControl.SelfRelative" />.
        /// </summary>
        public SecurityDescriptorControl Control { get; set; } = SecurityDescriptorControl.SelfRelative;

        /// <summary>
        /// Owner SID bytes ([MS-DTYP] 2.4.2.2), or <c>null</c> when the descriptor has no owner.
        /// </summary>
        public byte[]? Owner { get; set; }

        /// <summary>
        /// Primary group SID bytes, or <c>null</c> when the descriptor has no group.
        /// </summary>
        public byte[]? Group { get; set; }

        /// <summary>
        /// System ACL bytes ([MS-DTYP] 2.4.5), exactly AclSize long, or <c>null</c>. Meaningful only when
        /// <see cref="SecurityDescriptorControl.SaclPresent" /> is set.
        /// </summary>
        public byte[]? Sacl { get; set; }

        /// <summary>
        /// Discretionary ACL bytes, exactly AclSize long, or <c>null</c>. With
        /// <see cref="SecurityDescriptorControl.DaclPresent" /> set, <c>null</c> is a NULL DACL.
        /// </summary>
        public byte[]? Dacl { get; set; }

        /// <summary>
        /// Parse and validate a self-relative security descriptor. Revision must be 1, the Self-Relative bit must be
        /// set, every non-zero offset must point past the fixed part and inside the buffer, every SID must have
        /// Revision 1 and at most 15 subauthorities ([MS-DTYP] 2.4.2.2), and every present ACL must have AclRevision
        /// 2 or 4, fit the buffer, and hold AceCount ACEs whose AceSize is a non-zero multiple of 4 inside AclSize, with
        /// a valid SID in each ACE type that carries one at offset 8 ([MS-DTYP] 2.4.4, 2.4.5).
        /// </summary>
        /// <param name="buffer">Descriptor bytes.</param>
        /// <returns>The descriptor.</returns>
        /// <exception cref="ProtocolEncodingException">Thrown when the descriptor is not valid.</exception>
        public static SelfRelativeSecurityDescriptor Parse(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length < HeaderLength)
            {
                throw new ProtocolEncodingException("A self-relative security descriptor is at least 20 bytes; got " + buffer.Length + ".");
            }

            if (buffer[0] != Revision)
            {
                throw new ProtocolEncodingException("The security descriptor Revision must be 1 ([MS-DTYP] 2.4.6); got " + buffer[0] + ".");
            }

            SecurityDescriptorControl control = (SecurityDescriptorControl)BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(2, 2));

            if ((control & SecurityDescriptorControl.SelfRelative) == 0)
            {
                throw new ProtocolEncodingException("The security descriptor does not have the Self-Relative bit set ([MS-DTYP] 2.4.6).");
            }

            uint ownerOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(4, 4));
            uint groupOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(8, 4));
            uint saclOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(12, 4));
            uint daclOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(16, 4));

            SelfRelativeSecurityDescriptor descriptor = new SelfRelativeSecurityDescriptor
            {
                Control = control,
                Owner = ownerOffset == 0 ? null : ReadSid(buffer, ownerOffset, "owner"),
                Group = groupOffset == 0 ? null : ReadSid(buffer, groupOffset, "group")
            };

            if ((control & SecurityDescriptorControl.SaclPresent) != 0 && saclOffset != 0)
            {
                descriptor.Sacl = ReadAcl(buffer, saclOffset, "SACL");
            }

            if ((control & SecurityDescriptorControl.DaclPresent) != 0 && daclOffset != 0)
            {
                descriptor.Dacl = ReadAcl(buffer, daclOffset, "DACL");
            }

            return descriptor;
        }

        /// <summary>
        /// Expand BACKUP_SECURITY_INFORMATION to every descriptor part and drop the flags a server ignores
        /// ([MS-SMB2] 3.3.5.20.3, 3.3.5.21.3).
        /// </summary>
        /// <param name="flags">AdditionalInformation of the request.</param>
        /// <returns>The specified flags, with BACKUP expanded.</returns>
        public static SecurityInformationFlags Normalize(SecurityInformationFlags flags)
        {
            SecurityInformationFlags specified = flags & SecurityInformationFlags.AllSpecified;

            if ((specified & SecurityInformationFlags.Backup) != 0)
            {
                specified |= DescriptorParts | SecurityInformationFlags.Attribute | SecurityInformationFlags.Scope;
            }

            return specified;
        }

        /// <summary>
        /// The self-relative descriptor of a file whose security descriptor is empty ([MS-FSA] 2.1.5.14): Revision 1,
        /// the Self-Relative bit, every other field zero.
        /// </summary>
        /// <returns>The 20-byte descriptor.</returns>
        public static byte[] CreateEmptyDescriptorBytes()
        {
            byte[] buffer = new byte[HeaderLength];
            buffer[0] = Revision;
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(2, 2), (ushort)SecurityDescriptorControl.SelfRelative);
            return buffer;
        }

        /// <summary>
        /// Serialize the whole descriptor: the fixed part, then the owner, group, DACL and SACL, each on a 4-byte
        /// boundary. A DACL or SACL is written only when its Present bit is set.
        /// </summary>
        /// <returns>Descriptor bytes.</returns>
        public byte[] ToByteArray()
        {
            SecurityDescriptorControl control = Control | SecurityDescriptorControl.SelfRelative;
            byte[]? dacl = (control & SecurityDescriptorControl.DaclPresent) != 0 ? Dacl : null;
            byte[]? sacl = (control & SecurityDescriptorControl.SaclPresent) != 0 ? Sacl : null;
            int length = HeaderLength + Align(Owner) + Align(Group) + Align(dacl) + Align(sacl);
            byte[] buffer = new byte[length];
            buffer[0] = Revision;
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(2, 2), (ushort)control);
            int next = HeaderLength;
            next = WritePart(buffer, 4, Owner, next);
            next = WritePart(buffer, 8, Group, next);
            next = WritePart(buffer, 16, dacl, next);
            WritePart(buffer, 12, sacl, next);
            return buffer;
        }

        /// <summary>
        /// The number of bytes <see cref="Select" /> returns for <paramref name="flags" /> (ByteCount in [MS-FSA]
        /// 2.1.5.14).
        /// </summary>
        /// <param name="flags">Normalized SecurityInformation (see <see cref="Normalize" />).</param>
        /// <returns>Required buffer size in bytes.</returns>
        public int GetSelectedLength(SecurityInformationFlags flags)
        {
            int byteCount = HeaderLength;

            if ((flags & SecurityInformationFlags.Owner) != 0 && Owner != null)
            {
                byteCount += BlockAlign(Owner.Length);
            }

            if ((flags & SecurityInformationFlags.Group) != 0 && Group != null)
            {
                byteCount += BlockAlign(Group.Length);
            }

            if ((flags & SecurityInformationFlags.Dacl) != 0 && (Control & SecurityDescriptorControl.DaclPresent) != 0 && Dacl != null)
            {
                byteCount += BlockAlign(Dacl.Length);
            }

            byteCount += GetSelectedSaclLength(flags);
            return byteCount;
        }

        /// <summary>
        /// Build the descriptor a query returns ([MS-FSA] 2.1.5.14): Revision 1 and the Self-Relative bit, then the
        /// owner (with OD), the group (with GD), the DACL (with DP, DD, PD and DI) and the SACL (with SP, SD, PS and
        /// SI) that <paramref name="flags" /> name. SACL without LABEL returns only the ACEs that are not mandatory
        /// labels, LABEL without SACL only the mandatory label ACEs, and both the whole SACL.
        /// </summary>
        /// <param name="flags">Normalized SecurityInformation (see <see cref="Normalize" />).</param>
        /// <returns>Descriptor bytes, <see cref="GetSelectedLength" /> long.</returns>
        public byte[] Select(SecurityInformationFlags flags)
        {
            byte[] buffer = new byte[GetSelectedLength(flags)];
            buffer[0] = Revision;
            SecurityDescriptorControl control = SecurityDescriptorControl.SelfRelative;
            int next = HeaderLength;

            if ((flags & SecurityInformationFlags.Owner) != 0 && Owner != null)
            {
                next = WritePart(buffer, 4, Owner, next);
                control |= Control & SecurityDescriptorControl.OwnerDefaulted;
            }

            if ((flags & SecurityInformationFlags.Group) != 0 && Group != null)
            {
                next = WritePart(buffer, 8, Group, next);
                control |= Control & SecurityDescriptorControl.GroupDefaulted;
            }

            if ((flags & SecurityInformationFlags.Dacl) != 0)
            {
                control |= Control & DaclControl;

                if ((Control & SecurityDescriptorControl.DaclPresent) != 0 && Dacl != null)
                {
                    next = WritePart(buffer, 16, Dacl, next);
                }
            }

            bool wantSacl = (flags & SecurityInformationFlags.Sacl) != 0;
            bool wantLabel = (flags & SecurityInformationFlags.Label) != 0;

            if (wantSacl || wantLabel)
            {
                control |= Control & SaclControl;

                if ((Control & SecurityDescriptorControl.SaclPresent) != 0 && Sacl != null)
                {
                    byte[] sacl = wantSacl && wantLabel ? Sacl : FilterAces(Sacl, keepLabels: !wantSacl);
                    sacl.CopyTo(buffer, next);
                    BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(12, 4), (uint)next);
                }
            }

            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(2, 2), (ushort)control);
            return buffer;
        }

        /// <summary>
        /// Merge the parts of <paramref name="input" /> that <paramref name="flags" /> name into a copy of this
        /// descriptor, as a SET_INFO SMB2_0_INFO_SECURITY does ([MS-FSA] 2.1.5.17, [MS-DTYP] 2.4.6). OWNER replaces
        /// the owner and OD, GROUP the group and GD, DACL the DACL and DP, DD, PD and DI. SACL replaces the ACEs that
        /// are not mandatory labels and LABEL the mandatory label ACEs; with both, the whole SACL and SP, SD, PS and
        /// SI are replaced. The request-only bits DC, SC, DT and SS are not kept.
        /// </summary>
        /// <param name="input">Descriptor from the request.</param>
        /// <param name="flags">Normalized SecurityInformation (see <see cref="Normalize" />).</param>
        /// <returns>The merged descriptor.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="input" /> is null.</exception>
        public SelfRelativeSecurityDescriptor Apply(SelfRelativeSecurityDescriptor input, SecurityInformationFlags flags)
        {
            ArgumentNullException.ThrowIfNull(input);
            SelfRelativeSecurityDescriptor result = new SelfRelativeSecurityDescriptor
            {
                Control = Control & (SecurityDescriptorControl.OwnerDefaulted | SecurityDescriptorControl.GroupDefaulted | DaclControl | SaclControl),
                Owner = Owner,
                Group = Group,
                Dacl = Dacl,
                Sacl = Sacl
            };

            if ((flags & SecurityInformationFlags.Owner) != 0)
            {
                result.Owner = input.Owner;
                result.Control = (result.Control & ~SecurityDescriptorControl.OwnerDefaulted) | (input.Control & SecurityDescriptorControl.OwnerDefaulted);
            }

            if ((flags & SecurityInformationFlags.Group) != 0)
            {
                result.Group = input.Group;
                result.Control = (result.Control & ~SecurityDescriptorControl.GroupDefaulted) | (input.Control & SecurityDescriptorControl.GroupDefaulted);
            }

            if ((flags & SecurityInformationFlags.Dacl) != 0)
            {
                result.Control = (result.Control & ~DaclControl) | (input.Control & DaclControl);
                result.Dacl = (input.Control & SecurityDescriptorControl.DaclPresent) != 0 ? input.Dacl : null;
            }

            bool setSacl = (flags & SecurityInformationFlags.Sacl) != 0;
            bool setLabel = (flags & SecurityInformationFlags.Label) != 0;

            if (setSacl && setLabel)
            {
                result.Control = (result.Control & ~SaclControl) | (input.Control & SaclControl);
                result.Sacl = (input.Control & SecurityDescriptorControl.SaclPresent) != 0 ? input.Sacl : null;
            }
            else if (setSacl || setLabel)
            {
                byte[]? current = (result.Control & SecurityDescriptorControl.SaclPresent) != 0 ? result.Sacl : null;
                byte[]? incoming = (input.Control & SecurityDescriptorControl.SaclPresent) != 0 ? input.Sacl : null;

                // SACL takes the audit ACEs from the input and keeps the stored labels; LABEL the reverse.
                byte[]? audit = setSacl ? incoming : current;
                byte[]? labels = setLabel ? incoming : current;
                byte[]? merged = MergeAces(audit, labels);

                if (setSacl)
                {
                    result.Control = (result.Control & ~SaclControl) | (input.Control & SaclControl);
                }

                if (merged != null)
                {
                    result.Control |= SecurityDescriptorControl.SaclPresent;
                }

                result.Sacl = merged;
            }

            return result;
        }

        private int GetSelectedSaclLength(SecurityInformationFlags flags)
        {
            bool wantSacl = (flags & SecurityInformationFlags.Sacl) != 0;
            bool wantLabel = (flags & SecurityInformationFlags.Label) != 0;

            if ((!wantSacl && !wantLabel) || (Control & SecurityDescriptorControl.SaclPresent) == 0 || Sacl == null)
            {
                return 0;
            }

            if (wantSacl && wantLabel)
            {
                return BlockAlign(Sacl.Length);
            }

            int labelBytes = 0;
            int ownBytes = 0;

            foreach (int aceOffset in EnumerateAces(Sacl))
            {
                int aceSize = BinaryPrimitives.ReadUInt16LittleEndian(Sacl.AsSpan(aceOffset + 2, 2));

                if (Sacl[aceOffset] == SystemMandatoryLabelAceType)
                {
                    labelBytes += aceSize;
                }
                else
                {
                    ownBytes += aceSize;
                }
            }

            // [MS-FSA] 2.1.5.14: SaclLength = BlockAlign(AclSize, 4) less the label ACEs; MaclLength =
            // BlockAlign(sizeof(ACL), 4) plus the label ACEs.
            return wantSacl ? BlockAlign(Sacl.Length) - labelBytes : BlockAlign(AclHeaderLength) + labelBytes;
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.14.1: copy the ACL header, then only the label ACEs (CopyAudit FALSE) or only the others
        /// (CopyAudit TRUE), setting AceCount and AclSize to what was copied.
        /// </summary>
        private static byte[] FilterAces(byte[] acl, bool keepLabels)
        {
            List<int> kept = new List<int>();
            int size = AclHeaderLength;

            foreach (int aceOffset in EnumerateAces(acl))
            {
                if ((acl[aceOffset] == SystemMandatoryLabelAceType) == keepLabels)
                {
                    kept.Add(aceOffset);
                    size += BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(aceOffset + 2, 2));
                }
            }

            byte[] result = new byte[size];
            acl.AsSpan(0, AclHeaderLength).CopyTo(result);
            int next = AclHeaderLength;

            for (int index = 0; index < kept.Count; index++)
            {
                int aceSize = BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(kept[index] + 2, 2));
                acl.AsSpan(kept[index], aceSize).CopyTo(result.AsSpan(next));
                next += aceSize;
            }

            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2, 2), (ushort)size);
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(4, 2), (ushort)kept.Count);
            return result;
        }

        private static byte[]? MergeAces(byte[]? auditSource, byte[]? labelSource)
        {
            if (auditSource == null && labelSource == null)
            {
                return null;
            }

            byte[]? audit = auditSource == null ? null : FilterAces(auditSource, keepLabels: false);
            byte[]? labels = labelSource == null ? null : FilterAces(labelSource, keepLabels: true);

            if (audit == null)
            {
                return labels;
            }

            if (labels == null)
            {
                return audit;
            }

            int labelAceBytes = labels.Length - AclHeaderLength;
            byte[] result = new byte[audit.Length + labelAceBytes];
            audit.CopyTo(result, 0);
            labels.AsSpan(AclHeaderLength).CopyTo(result.AsSpan(audit.Length));
            result[0] = Math.Max(audit[0], labels[0]);
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2, 2), (ushort)result.Length);
            ushort count = (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(audit.AsSpan(4, 2)) + BinaryPrimitives.ReadUInt16LittleEndian(labels.AsSpan(4, 2)));
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(4, 2), count);
            return result;
        }

        private static IEnumerable<int> EnumerateAces(byte[] acl)
        {
            int count = BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(4, 2));
            int offset = AclHeaderLength;

            for (int index = 0; index < count; index++)
            {
                yield return offset;
                offset += BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(offset + 2, 2));
            }
        }

        private static byte[] ReadSid(ReadOnlySpan<byte> buffer, uint offset, string part)
        {
            if (offset < HeaderLength || offset > buffer.Length - SidFixedLength)
            {
                throw new ProtocolEncodingException("The security descriptor " + part + " offset " + offset + " is outside the descriptor.");
            }

            int length = ValidateSid(buffer.Slice((int)offset), part);
            return buffer.Slice((int)offset, length).ToArray();
        }

        private static int ValidateSid(ReadOnlySpan<byte> sid, string part)
        {
            if (sid.Length < SidFixedLength)
            {
                throw new ProtocolEncodingException("The " + part + " SID is truncated.");
            }

            if (sid[0] != 1)
            {
                throw new ProtocolEncodingException("The " + part + " SID Revision must be 1 ([MS-DTYP] 2.4.2.2); got " + sid[0] + ".");
            }

            int subAuthorityCount = sid[1];

            if (subAuthorityCount > MaximumSubAuthorityCount)
            {
                throw new ProtocolEncodingException("The " + part + " SID has " + subAuthorityCount + " subauthorities; the maximum is 15 ([MS-DTYP] 2.4.2.2).");
            }

            int length = SidFixedLength + (4 * subAuthorityCount);

            if (length > sid.Length)
            {
                throw new ProtocolEncodingException("The " + part + " SID is truncated.");
            }

            return length;
        }

        private static byte[] ReadAcl(ReadOnlySpan<byte> buffer, uint offset, string part)
        {
            if (offset < HeaderLength || offset > buffer.Length - AclHeaderLength)
            {
                throw new ProtocolEncodingException("The security descriptor " + part + " offset " + offset + " is outside the descriptor.");
            }

            ReadOnlySpan<byte> acl = buffer.Slice((int)offset);
            byte revision = acl[0];

            if (revision != AclRevision && revision != AclRevisionDs)
            {
                throw new ProtocolEncodingException("The " + part + " AclRevision must be 2 or 4 ([MS-DTYP] 2.4.5); got " + revision + ".");
            }

            int aclSize = BinaryPrimitives.ReadUInt16LittleEndian(acl.Slice(2, 2));
            int aceCount = BinaryPrimitives.ReadUInt16LittleEndian(acl.Slice(4, 2));

            if (aclSize < AclHeaderLength || aclSize > acl.Length)
            {
                throw new ProtocolEncodingException("The " + part + " AclSize " + aclSize + " does not fit the descriptor.");
            }

            int aceOffset = AclHeaderLength;

            for (int index = 0; index < aceCount; index++)
            {
                if (aceOffset > aclSize - AceHeaderLength)
                {
                    throw new ProtocolEncodingException("The " + part + " ACE " + index + " is outside AclSize.");
                }

                int aceSize = BinaryPrimitives.ReadUInt16LittleEndian(acl.Slice(aceOffset + 2, 2));

                if (aceSize < AceHeaderLength || (aceSize % 4) != 0 || aceSize > aclSize - aceOffset)
                {
                    throw new ProtocolEncodingException("The " + part + " ACE " + index + " AceSize " + aceSize + " is not a multiple of 4 inside AclSize ([MS-DTYP] 2.4.4.1).");
                }

                if (HasSidAtOffsetEight(acl[aceOffset]))
                {
                    if (aceSize < AceHeaderLength + 4 + SidFixedLength)
                    {
                        throw new ProtocolEncodingException("The " + part + " ACE " + index + " is too small for its SID.");
                    }

                    ValidateSid(acl.Slice(aceOffset + AceHeaderLength + 4, aceSize - AceHeaderLength - 4), part + " ACE " + index);
                }

                aceOffset += aceSize;
            }

            return acl.Slice(0, aclSize).ToArray();
        }

        private static bool HasSidAtOffsetEight(byte aceType)
        {
            // [MS-DTYP] 2.4.4.2 to 2.4.4.17: the ACE types whose SID follows the 4-byte Mask directly.
            switch (aceType)
            {
                case 0x00: // ACCESS_ALLOWED_ACE_TYPE
                case 0x01: // ACCESS_DENIED_ACE_TYPE
                case 0x02: // SYSTEM_AUDIT_ACE_TYPE
                case 0x03: // SYSTEM_ALARM_ACE_TYPE
                case 0x09: // ACCESS_ALLOWED_CALLBACK_ACE_TYPE
                case 0x0A: // ACCESS_DENIED_CALLBACK_ACE_TYPE
                case 0x0D: // SYSTEM_AUDIT_CALLBACK_ACE_TYPE
                case 0x11: // SYSTEM_MANDATORY_LABEL_ACE_TYPE
                case 0x12: // SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
                case 0x13: // SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
                    return true;
                default:
                    return false;
            }
        }

        private static int WritePart(byte[] buffer, int offsetField, byte[]? part, int next)
        {
            if (part == null)
            {
                return next;
            }

            part.CopyTo(buffer, next);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offsetField, 4), (uint)next);
            return next + BlockAlign(part.Length);
        }

        private static int Align(byte[]? part)
        {
            return part == null ? 0 : BlockAlign(part.Length);
        }

        private static int BlockAlign(int length)
        {
            return (length + 3) & ~3;
        }
    }
}
