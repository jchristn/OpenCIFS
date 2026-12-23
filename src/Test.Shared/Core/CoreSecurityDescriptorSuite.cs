namespace OpenCIFS.Core.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// The self-relative SECURITY_DESCRIPTOR codec ([MS-DTYP] 2.4.6): validation of descriptors from clients, the
    /// selection a query makes ([MS-FSA] 2.1.5.14) and the merge a set makes ([MS-FSA] 2.1.5.17).
    /// </summary>
    internal static class CoreSecurityDescriptorSuite
    {
        private const string SuiteId = "Core-SecurityDescriptor";

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Self-relative security descriptors ([MS-DTYP] 2.4.6, [MS-FSA] 2.1.5.14, 2.1.5.17)",
                cases: new List<TestCaseDescriptor>
                {
                    Case("ParseRoundTrip", "A valid descriptor parses into its owner, group, DACL and SACL and encodes back to the same parts", () =>
                    {
                        byte[] owner = ComplianceSecurityDescriptorCases.Sid(5, 32, 544);
                        byte[] group = ComplianceSecurityDescriptorCases.Sid(5, 18);
                        byte[] dacl = ComplianceSecurityDescriptorCases.Acl(ComplianceSecurityDescriptorCases.AllowedAce(0x001F01FFU, 0x03, ComplianceSecurityDescriptorCases.Sid(1, 0)));
                        byte[] sacl = ComplianceSecurityDescriptorCases.Acl(Ace(0x02, 0x80, 0x00010000U, ComplianceSecurityDescriptorCases.Sid(1, 0)), Ace(0x11, 0, 0x00000001U, ComplianceSecurityDescriptorCases.Sid(16, 0x2000)));
                        byte[] input = ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0004 | 0x0010 | 0x0400, owner, group, sacl, dacl);
                        SelfRelativeSecurityDescriptor parsed = SelfRelativeSecurityDescriptor.Parse(input);
                        TestAssertions.SequenceEqual(owner, parsed.Owner!, "Owner SID.");
                        TestAssertions.SequenceEqual(group, parsed.Group!, "Group SID.");
                        TestAssertions.SequenceEqual(dacl, parsed.Dacl!, "DACL.");
                        TestAssertions.SequenceEqual(sacl, parsed.Sacl!, "SACL.");
                        SelfRelativeSecurityDescriptor reparsed = SelfRelativeSecurityDescriptor.Parse(parsed.ToByteArray());
                        TestAssertions.SequenceEqual(dacl, reparsed.Dacl!, "The encoding parses back to the same DACL.");
                        TestAssertions.Equal(parsed.Control, reparsed.Control, "The encoding keeps Control.");
                    }),
                    Case("RejectsMalformed", "Parse rejects a short buffer, Revision other than 1, a descriptor without SE_SELF_RELATIVE, an offset into the header or past the end, a SID with Revision other than 1 or more than 15 sub-authorities, an ACL revision other than 2 or 4, an AclSize past the buffer, and an ACE whose AceSize is below 4, not a multiple of 4 or past the ACL", () =>
                    {
                        byte[] dacl = ComplianceSecurityDescriptorCases.Acl(ComplianceSecurityDescriptorCases.AllowedAce(0x001F01FFU, 0, ComplianceSecurityDescriptorCases.Sid(1, 0)));
                        byte[] valid = ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0004, ComplianceSecurityDescriptorCases.Sid(5, 18), null, null, dacl);
                        int ownerOffset = 20;
                        int daclOffset = 20 + 12;
                        List<byte[]> invalid = new List<byte[]>();
                        invalid.Add(valid.AsSpan(0, 19).ToArray());
                        invalid.Add(Mutate(valid, buffer => buffer[0] = 0));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(2, 2), 0x0004)));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4, 4), 8)));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(16, 4), (uint)buffer.Length)));
                        invalid.Add(Mutate(valid, buffer => buffer[ownerOffset] = 2));
                        invalid.Add(Mutate(valid, buffer => buffer[ownerOffset + 1] = 16));
                        invalid.Add(Mutate(valid, buffer => buffer[daclOffset] = 3));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(daclOffset + 2, 2), 0x0400)));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(daclOffset + 8 + 2, 2), 2)));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(daclOffset + 8 + 2, 2), 18)));
                        invalid.Add(Mutate(valid, buffer => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(daclOffset + 8 + 2, 2), 64)));

                        for (int index = 0; index < invalid.Count; index++)
                        {
                            byte[] candidate = invalid[index];
                            TestAssertions.Throws<ProtocolEncodingException>(() => SelfRelativeSecurityDescriptor.Parse(candidate), "Malformed descriptor " + index + " is rejected.");
                        }

                        SelfRelativeSecurityDescriptor.Parse(valid);
                    }),
                    Case("SelectEmpty", "Selecting no parts gives the 20-byte header with Revision 1 and Control SE_SELF_RELATIVE ([MS-FSA] 2.1.5.14)", () =>
                    {
                        byte[] empty = SelfRelativeSecurityDescriptor.CreateEmptyDescriptorBytes();
                        TestAssertions.Equal(20, empty.Length, "Header length.");
                        TestAssertions.Equal((byte)1, empty[0], "Revision.");
                        TestAssertions.Equal((ushort)0x8000, BinaryPrimitives.ReadUInt16LittleEndian(empty.AsSpan(2, 2)), "Control.");
                        SelfRelativeSecurityDescriptor full = SelfRelativeSecurityDescriptor.Parse(ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0004, ComplianceSecurityDescriptorCases.Sid(5, 18), null, null, ComplianceSecurityDescriptorCases.Acl()));
                        TestAssertions.SequenceEqual(empty, full.Select(SecurityInformationFlags.None), "Selecting nothing from a descriptor is the empty descriptor.");
                    }),
                    Case("SelectSaclAndLabel", "SACL alone selects the ACEs that are not mandatory labels, LABEL alone only the mandatory labels, and both the whole SACL ([MS-FSA] 2.1.5.14)", () =>
                    {
                        byte[] audit = Ace(0x02, 0x80, 0x00010000U, ComplianceSecurityDescriptorCases.Sid(1, 0));
                        byte[] label = Ace(0x11, 0, 0x00000001U, ComplianceSecurityDescriptorCases.Sid(16, 0x2000));
                        byte[] sacl = ComplianceSecurityDescriptorCases.Acl(audit, label);
                        SelfRelativeSecurityDescriptor descriptor = SelfRelativeSecurityDescriptor.Parse(ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0010, null, null, sacl, null));
                        TestAssertions.SequenceEqual(ComplianceSecurityDescriptorCases.Acl(audit), SelfRelativeSecurityDescriptor.Parse(descriptor.Select(SecurityInformationFlags.Sacl)).Sacl!, "SACL alone.");
                        TestAssertions.SequenceEqual(ComplianceSecurityDescriptorCases.Acl(label), SelfRelativeSecurityDescriptor.Parse(descriptor.Select(SecurityInformationFlags.Label)).Sacl!, "LABEL alone.");
                        TestAssertions.SequenceEqual(sacl, SelfRelativeSecurityDescriptor.Parse(descriptor.Select(SecurityInformationFlags.Sacl | SecurityInformationFlags.Label)).Sacl!, "SACL and LABEL.");
                        TestAssertions.Equal(descriptor.GetSelectedLength(SecurityInformationFlags.Sacl), descriptor.Select(SecurityInformationFlags.Sacl).Length, "GetSelectedLength matches Select.");
                    }),
                    Case("NormalizeFlags", "Flags [MS-DTYP] 2.4.7 does not define are dropped, and BACKUP_SECURITY_INFORMATION names every part", () =>
                    {
                        TestAssertions.Equal(SecurityInformationFlags.Owner, SelfRelativeSecurityDescriptor.Normalize((SecurityInformationFlags)0x80000001U), "An undefined bit is ignored.");
                        SecurityInformationFlags backup = SelfRelativeSecurityDescriptor.Normalize(SecurityInformationFlags.Backup);
                        TestAssertions.Equal(SelfRelativeSecurityDescriptor.DescriptorParts, backup & SelfRelativeSecurityDescriptor.DescriptorParts, "BACKUP names owner, group, DACL, SACL and label.");
                    }),
                    Case("ApplyMerge", "Apply replaces only the named parts, a DACL without SE_DACL_PRESENT removes the DACL, and SACL keeps the stored mandatory labels ([MS-FSA] 2.1.5.17)", () =>
                    {
                        byte[] storedDacl = ComplianceSecurityDescriptorCases.Acl(ComplianceSecurityDescriptorCases.AllowedAce(0x001F01FFU, 0, ComplianceSecurityDescriptorCases.Sid(1, 0)));
                        byte[] label = Ace(0x11, 0, 0x00000001U, ComplianceSecurityDescriptorCases.Sid(16, 0x2000));
                        SelfRelativeSecurityDescriptor stored = SelfRelativeSecurityDescriptor.Parse(ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0004 | 0x0010, ComplianceSecurityDescriptorCases.Sid(5, 32, 544), ComplianceSecurityDescriptorCases.Sid(5, 32, 545), ComplianceSecurityDescriptorCases.Acl(label), storedDacl));
                        byte[] newOwner = ComplianceSecurityDescriptorCases.Sid(5, 18);
                        byte[] audit = Ace(0x02, 0x80, 0x00010000U, ComplianceSecurityDescriptorCases.Sid(1, 0));
                        SelfRelativeSecurityDescriptor input = SelfRelativeSecurityDescriptor.Parse(ComplianceSecurityDescriptorCases.Descriptor(0x8000 | 0x0010, newOwner, null, ComplianceSecurityDescriptorCases.Acl(audit), null));
                        SelfRelativeSecurityDescriptor owner = stored.Apply(input, SecurityInformationFlags.Owner);
                        TestAssertions.SequenceEqual(newOwner, owner.Owner!, "OWNER replaces the owner.");
                        TestAssertions.SequenceEqual(stored.Group!, owner.Group!, "OWNER keeps the group.");
                        TestAssertions.SequenceEqual(storedDacl, owner.Dacl!, "OWNER keeps the DACL.");
                        SelfRelativeSecurityDescriptor noDacl = stored.Apply(input, SecurityInformationFlags.Dacl);
                        TestAssertions.True(noDacl.Dacl == null && (noDacl.Control & SecurityDescriptorControl.DaclPresent) == 0, "A DACL set without SE_DACL_PRESENT leaves no DACL.");
                        SelfRelativeSecurityDescriptor saclOnly = stored.Apply(input, SecurityInformationFlags.Sacl);
                        TestAssertions.SequenceEqual(ComplianceSecurityDescriptorCases.Acl(audit, label), saclOnly.Sacl!, "SACL takes the input's audit ACEs and keeps the stored label.");
                    })
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Action body)
        {
            return new TestCaseDescriptor(
                suiteId: SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: token =>
                {
                    token.ThrowIfCancellationRequested();
                    body();
                    return Task.CompletedTask;
                });
        }

        private static byte[] Ace(byte type, byte flags, uint mask, byte[] sid)
        {
            byte[] ace = ComplianceSecurityDescriptorCases.AllowedAce(mask, flags, sid);
            ace[0] = type;
            return ace;
        }

        private static byte[] Mutate(byte[] source, Action<byte[]> change)
        {
            byte[] copy = (byte[])source.Clone();
            change(copy);
            return copy;
        }
    }
}
