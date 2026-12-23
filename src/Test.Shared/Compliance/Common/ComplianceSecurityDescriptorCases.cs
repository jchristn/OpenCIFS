namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Security descriptors: QUERY_INFO and SET_INFO with InfoType SMB2_0_INFO_SECURITY ([MS-SMB2] 3.3.5.20.3,
    /// 3.3.5.21.3; [MS-FSA] 2.1.5.14, 2.1.5.17), FILE_PERSISTENT_ACLS ([MS-FSCC] 2.5.1) and the SMB2_CREATE_SD_BUFFER
    /// create context ([MS-SMB2] 3.3.5.9.2), on the in-memory store, which implements security, and on a store that
    /// does not.
    /// </summary>
    internal static class ComplianceSecurityDescriptorCases
    {
        private const byte InfoFile = 0x01;
        private const byte InfoFileSystem = 0x02;
        private const byte InfoSecurity = 0x03;
        private const uint Owner = 0x00000001U;
        private const uint Group = 0x00000002U;
        private const uint Dacl = 0x00000004U;
        private const uint Sacl = 0x00000008U;
        private const uint WriteDac = 0x00040000U;
        private const uint WriteOwner = 0x00080000U;
        private const uint AccessSystemSecurity = 0x01000000U;
        private const ushort SelfRelative = 0x8000;
        private const ushort DaclPresent = 0x0004;
        private const uint FilePersistentAcls = 0x00000008U;
        private const uint FileAttributeArchive = 0x00000020U;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            return new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "SecurityDescriptor.Query", "QUERY_INFO SMB2_0_INFO_SECURITY returns a self-relative descriptor with the parts AdditionalInformation names, an empty selection gives Revision 1 and only SE_SELF_RELATIVE, and unknown flags are ignored ([MS-SMB2] 3.3.5.20.3, [MS-FSA] 2.1.5.14, [MS-DTYP] 2.4.6)",
                    ComplianceCase.Ids("INFO.SECURITY.QUERY", "SECURITY.QUERY.SELECT", "SECURITY.QUERY.EMPTY", "SECURITY.QUERY.UNKNOWN_FLAGS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("sd-query.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.ReadControl).ConfigureAwait(false);
                        byte[] all = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.Equal((byte)1, all[0], "Revision is 1 ([MS-DTYP] 2.4.6).");
                        ushort control = BinaryPrimitives.ReadUInt16LittleEndian(all.AsSpan(2, 2));
                        TestAssertions.True((control & SelfRelative) != 0, "SE_SELF_RELATIVE is set ([MS-DTYP] 2.4.6).");
                        TestAssertions.True((control & DaclPresent) != 0, "The default descriptor has a DACL: SE_DACL_PRESENT.");
                        TestAssertions.True(ReadOffset(all, 4) != 0 && ReadOffset(all, 8) != 0 && ReadOffset(all, 16) != 0, "OffsetOwner, OffsetGroup and OffsetDacl are set for owner, group and DACL.");
                        TestAssertions.Equal(0U, ReadOffset(all, 12), "OffsetSacl is 0 when SACL_SECURITY_INFORMATION is not asked for ([MS-FSA] 2.1.5.14).");
                        TestAssertions.True(Equal(Sid(5, 32, 544), all.AsSpan((int)ReadOffset(all, 4), 16).ToArray()), "The in-memory store's default owner is BUILTIN\\Administrators.");

                        byte[] ownerOnly = await QueryAsync(tree, open, Owner, token).ConfigureAwait(false);
                        TestAssertions.True(ReadOffset(ownerOnly, 4) != 0, "OWNER_SECURITY_INFORMATION returns the owner.");
                        TestAssertions.True(ReadOffset(ownerOnly, 8) == 0 && ReadOffset(ownerOnly, 12) == 0 && ReadOffset(ownerOnly, 16) == 0, "OWNER_SECURITY_INFORMATION alone returns no group, SACL or DACL ([MS-FSA] 2.1.5.14).");
                        TestAssertions.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(ownerOnly.AsSpan(2, 2)) & DaclPresent, "SE_DACL_PRESENT is not copied when the DACL is not selected ([MS-FSA] 2.1.5.14).");

                        byte[] empty = await QueryAsync(tree, open, 0, token).ConfigureAwait(false);
                        TestAssertions.Equal(20, empty.Length, "An empty selection is the 20-byte header alone ([MS-FSA] 2.1.5.14).");
                        TestAssertions.Equal((byte)1, empty[0], "An empty selection has Revision 1 ([MS-FSA] 2.1.5.14).");
                        TestAssertions.Equal(SelfRelative, BinaryPrimitives.ReadUInt16LittleEndian(empty.AsSpan(2, 2)), "An empty selection has only SE_SELF_RELATIVE in Control ([MS-FSA] 2.1.5.14).");

                        byte[] unknown = await QueryAsync(tree, open, Owner | 0x00800000U, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(ownerOnly, unknown), "AdditionalInformation flags [MS-SMB2] 2.2.37 does not define are ignored ([MS-SMB2] 3.3.5.20.3).");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.QueryBufferTooSmall", "QUERY_INFO SMB2_0_INFO_SECURITY with an OutputBufferLength of 0, or one below the descriptor, fails with STATUS_BUFFER_TOO_SMALL and the required size, as an error context on 3.1.1 and as 4 bytes below it; never STATUS_BUFFER_OVERFLOW with part of a descriptor ([MS-SMB2] 3.3.5.20.3, 2.2.2)",
                    ComplianceCase.Ids("SECURITY.QUERY.BUFFER_TOO_SMALL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("sd-small.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.ReadControl).ConfigureAwait(false);
                        byte[] full = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        uint[] lengths = new uint[] { 0, 8, (uint)full.Length - 1 };

                        for (int index = 0; index < lengths.Length; index++)
                        {
                            ComplianceMessage response = await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, lengths[index], additionalInformation: Owner | Group | Dacl), NtStatus.BufferTooSmall, "Security query with OutputBufferLength " + lengths[index], token).ConfigureAwait(false);
                            uint byteCount = ComplianceReader.U32(response.Body, 4, "ByteCount");

                            if (dialect == SmbDialect.Smb311)
                            {
                                TestAssertions.Equal((byte)1, response.Body[2], "ErrorContextCount is 1 on 3.1.1 ([MS-SMB2] 3.3.5.20.3).");
                                TestAssertions.Equal(12U, byteCount, "ByteCount is 12: one SMB2_ERROR_CONTEXT with 4 bytes of data ([MS-SMB2] 2.2.2.1).");
                                TestAssertions.Equal(4U, ComplianceReader.U32(response.Body, 8, "ErrorDataLength"), "ErrorDataLength is 4.");
                                TestAssertions.Equal(0U, ComplianceReader.U32(response.Body, 12, "ErrorId"), "ErrorId is SMB2_ERROR_ID_DEFAULT.");
                                TestAssertions.Equal((uint)full.Length, ComplianceReader.U32(response.Body, 16, "ErrorContextData"), "The error context carries the size the descriptor needs.");
                            }
                            else
                            {
                                TestAssertions.Equal(4U, byteCount, "ByteCount is 4 below 3.1.1 ([MS-SMB2] 3.3.5.20.3).");
                                TestAssertions.Equal((uint)full.Length, ComplianceReader.U32(response.Body, 8, "ErrorData"), "ErrorData is the size the descriptor needs.");
                            }
                        }

                        ComplianceMessage exact = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, (uint)full.Length, additionalInformation: Owner | Group | Dacl), 9, "Security query with OutputBufferLength equal to the descriptor", token).ConfigureAwait(false);
                        TestAssertions.Equal((uint)full.Length, ComplianceReader.U32(exact.Body, 4, "OutputBufferLength"), "An OutputBufferLength equal to the size returns the whole descriptor.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.QueryAccess", "QUERY_INFO SMB2_0_INFO_SECURITY without READ_CONTROL for the owner, group or DACL, or without ACCESS_SYSTEM_SECURITY for the SACL, fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.20.3)",
                    ComplianceCase.Ids("SECURITY.QUERY.ACCESS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse noControl = await tree.OpenAsync("sd-access.txt", token, desiredAccess: ComplianceRequests.FileReadData | ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, noControl.PersistentFileId, noControl.VolatileFileId, 4096, additionalInformation: Dacl), NtStatus.AccessDenied, "DACL query without READ_CONTROL", token).ConfigureAwait(false);
                        await tree.CloseAsync(noControl, token).ConfigureAwait(false);
                        ComplianceCreateResponse readControl = await tree.OpenAsync("sd-access.txt", token, desiredAccess: ComplianceRequests.ReadControl).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, readControl.PersistentFileId, readControl.VolatileFileId, 4096, additionalInformation: Sacl), NtStatus.AccessDenied, "SACL query without ACCESS_SYSTEM_SECURITY", token).ConfigureAwait(false);
                        await tree.CloseAsync(readControl, token).ConfigureAwait(false);
                        ComplianceCreateResponse system = await tree.OpenAsync("sd-access.txt", token, desiredAccess: ComplianceRequests.ReadControl | AccessSystemSecurity).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, system.PersistentFileId, system.VolatileFileId, 4096, additionalInformation: Sacl), 9, "SACL query with ACCESS_SYSTEM_SECURITY", token).ConfigureAwait(false);
                        await tree.CloseAsync(system, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.Set", "SET_INFO SMB2_0_INFO_SECURITY replaces only the parts AdditionalInformation names, needs WRITE_DAC for the DACL and WRITE_OWNER for the owner, and sets FILE_ATTRIBUTE_ARCHIVE on a file ([MS-SMB2] 3.3.5.21.3, [MS-FSA] 2.1.5.17)",
                    ComplianceCase.Ids("INFO.SECURITY.SET", "SECURITY.SET.MERGE", "SECURITY.SET.ACCESS", "SECURITY.SET.ARCHIVE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("sd-set.txt", token, desiredAccess: ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);
                        byte[] before = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        byte[] basic = new byte[40];
                        BinaryPrimitives.WriteUInt32LittleEndian(basic.AsSpan(32, 4), ComplianceRequests.AttributeNormal);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, basic), 2, "Setup: FILE_ATTRIBUTE_NORMAL", token).ConfigureAwait(false);

                        byte[] dacl = Acl(AllowedAce(0x00120089U, 0, Sid(1, 0)));
                        byte[] input = Descriptor((ushort)(SelfRelative | DaclPresent), Sid(5, 18), null, null, dacl);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, input, additionalInformation: Dacl), 2, "DACL set with WRITE_DAC", token).ConfigureAwait(false);
                        byte[] after = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(dacl, after.AsSpan((int)ReadOffset(after, 16), dacl.Length).ToArray()), "The DACL is the one the request carried ([MS-FSA] 2.1.5.17).");
                        TestAssertions.True(Equal(before.AsSpan((int)ReadOffset(before, 4), 16).ToArray(), after.AsSpan((int)ReadOffset(after, 4), 16).ToArray()), "The owner the request carried is not applied without OWNER_SECURITY_INFORMATION ([MS-FSA] 2.1.5.17).");
                        ComplianceMessage attributes = await tree.ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFile, 4, open.PersistentFileId, open.VolatileFileId, 4096), token).ConfigureAwait(false);
                        TestAssertions.True((ComplianceReader.U32(attributes.Body, 8 + 32, "FileAttributes") & FileAttributeArchive) != 0, "Setting the security of a file sets FILE_ATTRIBUTE_ARCHIVE ([MS-FSA] 2.1.5.17).");

                        byte[] noOwner = Descriptor(SelfRelative, null, null, null, null);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, noOwner, additionalInformation: Owner), NtStatus.InvalidOwner, "OWNER_SECURITY_INFORMATION with no owner in the descriptor ([MS-FSA] 2.1.5.17)", token).ConfigureAwait(false);
                        byte[] system = Descriptor(SelfRelative, Sid(5, 18), null, null, null);
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, system, additionalInformation: Owner), 2, "Owner set with WRITE_OWNER", token).ConfigureAwait(false);
                        byte[] owned = await QueryAsync(tree, open, Owner, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(Sid(5, 18), owned.AsSpan((int)ReadOffset(owned, 4), 12).ToArray()), "The owner is the SID the request carried.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);

                        ComplianceCreateResponse limited = await tree.OpenAsync("sd-set.txt", token, desiredAccess: ComplianceRequests.ReadControl | ComplianceRequests.FileReadAttributes).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, limited.PersistentFileId, limited.VolatileFileId, input, additionalInformation: Dacl), NtStatus.AccessDenied, "DACL set without WRITE_DAC ([MS-SMB2] 3.3.5.21.3)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, limited.PersistentFileId, limited.VolatileFileId, system, additionalInformation: Owner), NtStatus.AccessDenied, "Owner set without WRITE_OWNER ([MS-SMB2] 3.3.5.21.3)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, limited.PersistentFileId, limited.VolatileFileId, input, additionalInformation: Sacl), NtStatus.AccessDenied, "SACL set without ACCESS_SYSTEM_SECURITY ([MS-SMB2] 3.3.5.21.3)", token).ConfigureAwait(false);
                        await tree.CloseAsync(limited, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.SetInvalid", "SET_INFO SMB2_0_INFO_SECURITY with a descriptor that is not a valid self-relative SECURITY_DESCRIPTOR fails with STATUS_INVALID_SECURITY_DESCR and changes nothing ([MS-FSA] 2.1.5.17, [MS-DTYP] 2.4.6)",
                    ComplianceCase.Ids("SECURITY.SET.INVALID"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceCreateResponse open = await tree.OpenAsync("sd-invalid.txt", token, desiredAccess: ComplianceRequests.GenericAll).ConfigureAwait(false);
                        byte[] before = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        byte[] valid = Descriptor((ushort)(SelfRelative | DaclPresent), null, null, null, Acl(AllowedAce(0x001F01FFU, 0, Sid(1, 0))));
                        List<byte[]> invalid = new List<byte[]>();
                        invalid.Add(new byte[12]);
                        byte[] revision = (byte[])valid.Clone();
                        revision[0] = 2;
                        invalid.Add(revision);
                        byte[] absolute = (byte[])valid.Clone();
                        BinaryPrimitives.WriteUInt16LittleEndian(absolute.AsSpan(2, 2), DaclPresent);
                        invalid.Add(absolute);
                        byte[] outside = (byte[])valid.Clone();
                        BinaryPrimitives.WriteUInt32LittleEndian(outside.AsSpan(16, 4), (uint)valid.Length + 8);
                        invalid.Add(outside);
                        byte[] aclSize = (byte[])valid.Clone();
                        BinaryPrimitives.WriteUInt16LittleEndian(aclSize.AsSpan(20 + 2, 2), 0x4000);
                        invalid.Add(aclSize);

                        for (int index = 0; index < invalid.Count; index++)
                        {
                            await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, invalid[index], additionalInformation: Dacl), NtStatus.InvalidSecurityDescr, "Malformed descriptor " + index, token).ConfigureAwait(false);
                        }

                        byte[] after = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(before, after), "A rejected descriptor changes nothing.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.CreateContext", "SMB2_CREATE_SD_BUFFER gives a new file its descriptor, is ignored for a file that exists, and a malformed one fails the CREATE with STATUS_INVALID_SECURITY_DESCR ([MS-SMB2] 3.3.5.9.2, [MS-FSA] 2.1.5.1)",
                    ComplianceCase.Ids("FEAT.CREATE.SECD", "SECURITY.CREATE.SECD"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        byte[] dacl = Acl(AllowedAce(0x001F01FFU, 0, Sid(5, 18)));
                        byte[] descriptor = Descriptor((ushort)(SelfRelative | DaclPresent), Sid(5, 18), Sid(5, 18), null, dacl);
                        List<ComplianceCreateContext> contexts = new List<ComplianceCreateContext> { new ComplianceCreateContext("SecD", descriptor) };
                        ComplianceMessage created = await tree.CreateAsync("sd-create.txt", token, ComplianceRequests.GenericAll | ComplianceRequests.ReadControl, disposition: ComplianceRequests.DispositionCreate, contexts: contexts).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE with SMB2_CREATE_SD_BUFFER");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        byte[] stored = await QueryAsync(tree, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(Sid(5, 18), stored.AsSpan((int)ReadOffset(stored, 4), 12).ToArray()), "The new file's owner is the one SMB2_CREATE_SD_BUFFER carried.");
                        TestAssertions.True(Equal(dacl, stored.AsSpan((int)ReadOffset(stored, 16), dacl.Length).ToArray()), "The new file's DACL is the one SMB2_CREATE_SD_BUFFER carried.");
                        await tree.CloseAsync(open, token).ConfigureAwait(false);

                        byte[] other = Descriptor((ushort)(SelfRelative | DaclPresent), Sid(5, 32, 545), null, null, Acl(AllowedAce(0x00120089U, 0, Sid(1, 0))));
                        ComplianceMessage reopened = await tree.CreateAsync("sd-create.txt", token, ComplianceRequests.GenericRead | ComplianceRequests.ReadControl, disposition: ComplianceRequests.DispositionOpenIf, contexts: new List<ComplianceCreateContext> { new ComplianceCreateContext("SecD", other) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, reopened, "CREATE of an existing file with SMB2_CREATE_SD_BUFFER");
                        ComplianceCreateResponse existing = ComplianceCreateResponse.Parse(reopened.Body);
                        byte[] unchanged = await QueryAsync(tree, existing, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.True(Equal(stored, unchanged), "SMB2_CREATE_SD_BUFFER is ignored when the file exists ([MS-SMB2] 3.3.5.9.2).");
                        await tree.CloseAsync(existing, token).ConfigureAwait(false);

                        byte[] malformed = (byte[])descriptor.Clone();
                        malformed[0] = 0;
                        ComplianceMessage rejected = await tree.CreateAsync("sd-create-bad.txt", token, ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionCreate, contexts: new List<ComplianceCreateContext> { new ComplianceCreateContext("SecD", malformed) }).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidSecurityDescr, rejected, dialect, "CREATE with a malformed SMB2_CREATE_SD_BUFFER");
                        ComplianceMessage missing = await tree.CreateAsync("sd-create-bad.txt", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.ObjectNameNotFound, missing, "The rejected CREATE made no file");
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.PersistentAcls", "FileFsAttributeInformation has FILE_PERSISTENT_ACLS if and only if the store implements security and declares that it enforces the DACLs it stores; a store that only preserves descriptors still answers security queries ([MS-FSCC] 2.5.1, [MS-FSA] 2.1.5.14)",
                    ComplianceCase.Ids("SECURITY.FS.PERSISTENT_ACLS"),
                    async token =>
                    {
                        await using ComplianceTreeContext preserving = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        TestAssertions.Equal(0U, await QueryFileSystemAttributesAsync(preserving, token).ConfigureAwait(false) & FilePersistentAcls, "The in-memory store preserves descriptors but does not enforce them: FILE_PERSISTENT_ACLS is clear.");
                        ComplianceCreateResponse open = await preserving.OpenAsync("sd-persistent.txt", token, desiredAccess: ComplianceRequests.GenericRead | ComplianceRequests.ReadControl).ConfigureAwait(false);
                        byte[] descriptor = await QueryAsync(preserving, open, Owner | Group | Dacl, token).ConfigureAwait(false);
                        TestAssertions.True(ReadOffset(descriptor, 4) != 0, "A store that only preserves descriptors still answers security queries ([MS-FSA] 2.1.5.14).");
                        await preserving.CloseAsync(open, token).ConfigureAwait(false);
                        await using ComplianceTreeContext enforcing = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => new ComplianceAclEnforcingFileSystem(inner)).ConfigureAwait(false);
                        TestAssertions.True((await QueryFileSystemAttributesAsync(enforcing, token).ConfigureAwait(false) & FilePersistentAcls) != 0, "A store that implements security and declares enforcement: FILE_PERSISTENT_ACLS is set.");
                        await using ComplianceTreeContext plain = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        TestAssertions.Equal(0U, await QueryFileSystemAttributesAsync(plain, token).ConfigureAwait(false) & FilePersistentAcls, "A store without IOpenCifsFileSystemSecurity does not implement security: FILE_PERSISTENT_ACLS is clear.");
                    }),
                ComplianceCase.Create(dialect, "SecurityDescriptor.NoSecurityStore", "On a store that does not implement security, QUERY_INFO and SET_INFO SMB2_0_INFO_SECURITY fail with STATUS_INVALID_DEVICE_REQUEST (a set after the access checks of [MS-SMB2] 3.3.5.21.3), and SMB2_CREATE_SD_BUFFER is ignored ([MS-FSA] 2.1.5.14, 2.1.5.17; [MS-SMB2] 3.3.5.9.2, note 329)",
                    ComplianceCase.Ids("SECURITY.NO_STORE.QUERY", "SECURITY.NO_STORE.SET", "SECURITY.NO_STORE.SECD"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, wrapFileSystem: inner => new ComplianceFlushCountingFileSystem(inner)).ConfigureAwait(false);
                        byte[] descriptor = Descriptor((ushort)(SelfRelative | DaclPresent), Sid(5, 18), null, null, Acl(AllowedAce(0x001F01FFU, 0, Sid(1, 0))));
                        List<ComplianceCreateContext> contexts = new List<ComplianceCreateContext> { new ComplianceCreateContext("SecD", descriptor) };
                        ComplianceMessage created = await tree.CreateAsync("plain.txt", token, ComplianceRequests.GenericAll, disposition: ComplianceRequests.DispositionCreate, contexts: contexts).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, created, "CREATE with SMB2_CREATE_SD_BUFFER on a store without security: the context is ignored");
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(created.Body);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, 4096, additionalInformation: Owner | Group | Dacl), NtStatus.InvalidDeviceRequest, "Security query on a store without security ([MS-FSA] 2.1.5.14)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, descriptor, additionalInformation: Dacl), NtStatus.InvalidDeviceRequest, "Security set on a store without security ([MS-FSA] 2.1.5.17)", token).ConfigureAwait(false);
                        await tree.CloseAsync(open, token).ConfigureAwait(false);
                        ComplianceCreateResponse noControl = await tree.OpenAsync("plain.txt", token, desiredAccess: ComplianceRequests.FileReadData | ComplianceRequests.Synchronize).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, noControl.PersistentFileId, noControl.VolatileFileId, 4096, additionalInformation: Dacl), NtStatus.InvalidDeviceRequest, "Query without READ_CONTROL: the READ_CONTROL check is the object store's, after its no-security check ([MS-FSA] 2.1.5.14)", token).ConfigureAwait(false);
                        await ComplianceFixtures.ExpectErrorAsync(tree, Smb2Command.SetInfo, ComplianceRequests.SetInfo(InfoSecurity, 0, noControl.PersistentFileId, noControl.VolatileFileId, descriptor, additionalInformation: Dacl), NtStatus.AccessDenied, "Set without WRITE_DAC: the server checks access before it calls the object store ([MS-SMB2] 3.3.5.21.3)", token).ConfigureAwait(false);
                        await tree.CloseAsync(noControl, token).ConfigureAwait(false);
                    })
            };
        }

        private static async Task<byte[]> QueryAsync(ComplianceTreeContext tree, ComplianceCreateResponse open, uint additionalInformation, CancellationToken token)
        {
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoSecurity, 0, open.PersistentFileId, open.VolatileFileId, 4096, additionalInformation: additionalInformation), 9, "Security query 0x" + additionalInformation.ToString("X8"), token).ConfigureAwait(false);
            uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");
            return ComplianceReader.Slice(response.Body, 8, (int)length, "SECURITY_DESCRIPTOR");
        }

        private static async Task<uint> QueryFileSystemAttributesAsync(ComplianceTreeContext tree, CancellationToken token)
        {
            ComplianceCreateResponse root = await tree.OpenAsync(string.Empty, token, desiredAccess: ComplianceRequests.FileReadAttributes | ComplianceRequests.Synchronize, disposition: ComplianceRequests.DispositionOpen, options: ComplianceRequests.OptionDirectoryFile).ConfigureAwait(false);
            ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(InfoFileSystem, 5, root.PersistentFileId, root.VolatileFileId, 4096), 9, "FileFsAttributeInformation", token).ConfigureAwait(false);
            await tree.CloseAsync(root, token).ConfigureAwait(false);
            return ComplianceReader.U32(response.Body, 8, "FileSystemAttributes");
        }

        private static uint ReadOffset(byte[] descriptor, int position)
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(position, 4));
        }

        private static bool Equal(byte[] left, byte[] right)
        {
            return left.AsSpan().SequenceEqual(right);
        }

        /// <summary>
        /// A SID ([MS-DTYP] 2.4.2.2) with a one-byte identifier authority.
        /// </summary>
        internal static byte[] Sid(byte authority, params uint[] subAuthorities)
        {
            byte[] sid = new byte[8 + (4 * subAuthorities.Length)];
            sid[0] = 1;
            sid[1] = (byte)subAuthorities.Length;
            sid[7] = authority;

            for (int index = 0; index < subAuthorities.Length; index++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(8 + (4 * index), 4), subAuthorities[index]);
            }

            return sid;
        }

        /// <summary>
        /// An ACCESS_ALLOWED_ACE ([MS-DTYP] 2.4.4.2).
        /// </summary>
        internal static byte[] AllowedAce(uint mask, byte flags, byte[] sid)
        {
            byte[] ace = new byte[8 + sid.Length];
            ace[1] = flags;
            BinaryPrimitives.WriteUInt16LittleEndian(ace.AsSpan(2, 2), (ushort)ace.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(ace.AsSpan(4, 4), mask);
            sid.CopyTo(ace, 8);
            return ace;
        }

        /// <summary>
        /// An ACL ([MS-DTYP] 2.4.5) of revision 2.
        /// </summary>
        internal static byte[] Acl(params byte[][] aces)
        {
            int size = 8;

            for (int index = 0; index < aces.Length; index++)
            {
                size += aces[index].Length;
            }

            byte[] acl = new byte[size];
            acl[0] = 2;
            BinaryPrimitives.WriteUInt16LittleEndian(acl.AsSpan(2, 2), (ushort)size);
            BinaryPrimitives.WriteUInt16LittleEndian(acl.AsSpan(4, 2), (ushort)aces.Length);
            int offset = 8;

            for (int index = 0; index < aces.Length; index++)
            {
                aces[index].CopyTo(acl, offset);
                offset += aces[index].Length;
            }

            return acl;
        }

        /// <summary>
        /// A self-relative SECURITY_DESCRIPTOR ([MS-DTYP] 2.4.6), its parts in the order owner, group, SACL, DACL.
        /// </summary>
        internal static byte[] Descriptor(ushort control, byte[]? owner, byte[]? group, byte[]? sacl, byte[]? dacl)
        {
            byte[][] parts = new byte[][] { owner ?? Array.Empty<byte>(), group ?? Array.Empty<byte>(), sacl ?? Array.Empty<byte>(), dacl ?? Array.Empty<byte>() };
            int size = 20;

            for (int index = 0; index < parts.Length; index++)
            {
                size += parts[index].Length;
            }

            byte[] descriptor = new byte[size];
            descriptor[0] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(descriptor.AsSpan(2, 2), control);
            int offset = 20;

            for (int index = 0; index < parts.Length; index++)
            {
                if (parts[index].Length == 0)
                {
                    continue;
                }

                BinaryPrimitives.WriteUInt32LittleEndian(descriptor.AsSpan(4 + (4 * index), 4), (uint)offset);
                parts[index].CopyTo(descriptor, offset);
                offset += parts[index].Length;
            }

            return descriptor;
        }
    }
}
