namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// SMB2 NEGOTIATE ([MS-SMB2] 2.2.3, 2.2.4, 3.3.5.4) at each dialect: every response field the spec defines for the
    /// dialect, the failures the spec names, and the capability bits per dialect.
    /// </summary>
    internal static class ComplianceNegotiateCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Negotiate.ResponseFields", "NEGOTIATE response fields for the pinned dialect ([MS-SMB2] 2.2.4, 3.3.5.4)",
                    ComplianceCase.Ids("CMD.NEGOTIATE", "FEAT.CAP.LEASING", "FEAT.CAP.LARGE_MTU", "FEAT.CAP.MULTI_CHANNEL", "FEAT.CAP.PERSISTENT_HANDLES", "FEAT.CAP.DIRECTORY_LEASING", "FEAT.CAP.ENCRYPTION", "FEAT.CAP.NOTIFICATIONS", "FEAT.CAP.DFS"),
                    token => ResponseFieldsAsync(dialect, token)),
                ComplianceCase.Create(dialect, "Negotiate.SigningRequiredBit", "RequireMessageSigning sets SMB2_NEGOTIATE_SIGNING_REQUIRED ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("FEAT.NEGOTIATE.SECURITY_MODE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.RequireSigning = true, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "NEGOTIATE succeeds");
                        ComplianceNegotiateResponse parsed = ComplianceNegotiateResponse.Parse(response.Body);
                        TestAssertions.Equal((ushort)0x0003, parsed.SecurityMode, "SecurityMode is SIGNING_ENABLED | SIGNING_REQUIRED.");
                    }),
                ComplianceCase.Create(dialect, "Negotiate.DialectCountZero", "DialectCount 0 fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("STATUS.NEGOTIATE.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Negotiate(new ushort[] { ComplianceDialects.Revision(dialect) }, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(dialect), Guid.NewGuid(), null, false, dialectCountOverride: 0);
                        ComplianceMessage response = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Negotiate, body) { CreditCharge = 0 }, token).ConfigureAwait(false);
                        ComplianceAssert.ResponseHeader(response, Smb2Command.Negotiate, 0);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "DialectCount 0");
                    }),
                ComplianceCase.Create(dialect, "Negotiate.NoCommonDialect", "A server that does not implement the offered dialect fails with STATUS_NOT_SUPPORTED ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("STATUS.NEGOTIATE.NOT_SUPPORTED"),
                    async token =>
                    {
                        SmbDialect other = dialect == SmbDialect.Smb311 ? SmbDialect.Smb302 : SmbDialect.Smb311;
                        await using ComplianceServer server = await ComplianceServer.StartAsync(options => { options.MinimumDialect = other; options.MaximumDialect = other; }, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.NotSupported, response, dialect, "The server is pinned to " + ComplianceDialects.Name(other));
                        ComplianceMessage unknown = await ComplianceSteps.NegotiateAsync(connection, new ushort[] { 0x0222, 0x0399 }, ComplianceSteps.SigningEnabled, 0, Guid.NewGuid(), null, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.NotSupported, unknown, dialect, "Only unrecognized dialect values are offered");
                    }),
                ComplianceCase.Create(dialect, "Negotiate.GreatestCommonDialect", "With every dialect offered, the server selects the greatest it implements ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("FEAT.NEGOTIATE.GREATEST_COMMON"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.MaximumDialect = dialect, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ushort[] all = new ushort[] { 0x0202, 0x0210, 0x0300, 0x0302, 0x0311 };
                        ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, all, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(SmbDialect.Smb311), Guid.NewGuid(), ComplianceSteps.DefaultContexts(), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "NEGOTIATE succeeds");
                        TestAssertions.Equal(ComplianceDialects.Revision(dialect), ComplianceNegotiateResponse.Parse(response.Body).DialectRevision, "The greatest common dialect is selected.");
                        ComplianceNegotiateResponse parsed = ComplianceNegotiateResponse.Parse(response.Body);

                        if (dialect != SmbDialect.Smb311)
                        {
                            TestAssertions.Equal(0U, parsed.NegotiateContextOffset, "Below 3.1.1 the negotiate contexts the client sent are not answered (NegotiateContextOffset is 0, [MS-SMB2] 2.2.4).");
                        }
                    }),
                ComplianceCase.Create(dialect, "Negotiate.SecondNegotiateDisconnects", "A second NEGOTIATE on a negotiated connection disconnects without a reply ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("FEAT.NEGOTIATE.SECOND_NEGOTIATE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false), "The first NEGOTIATE succeeds");
                        byte[] body = ComplianceRequests.Negotiate(new ushort[] { ComplianceDialects.Revision(dialect) }, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(dialect), Guid.NewGuid(), dialect == SmbDialect.Smb311 ? ComplianceSteps.DefaultContexts() : null);
                        await connection.SendAsync(new ComplianceRequest(Smb2Command.Negotiate, body), token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects and does not reply.");
                    }),
                ComplianceCase.Create(dialect, "Negotiate.SignedNegotiateRejected", "A NEGOTIATE with SMB2_FLAGS_SIGNED fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.4)",
                    ComplianceCase.Ids("STATUS.NEGOTIATE.SIGNED"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        byte[] body = ComplianceRequests.Negotiate(new ushort[] { ComplianceDialects.Revision(dialect) }, ComplianceSteps.SigningEnabled, ComplianceSteps.DefaultCapabilities(dialect), Guid.NewGuid(), dialect == SmbDialect.Smb311 ? ComplianceSteps.DefaultContexts() : null);
                        ComplianceMessage response = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Negotiate, body) { CreditCharge = 0, ExtraFlags = ComplianceHeader.FlagSigned }, token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "A signed NEGOTIATE");
                    }),
                ComplianceCase.Create(dialect, "Negotiate.RequestBeforeNegotiateDisconnects", "A request other than NEGOTIATE before NEGOTIATE disconnects without a reply ([MS-SMB2] 3.3.5.2.2)",
                    ComplianceCase.Ids("FEAT.CONNECTION_STATE"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        await connection.SendAsync(new ComplianceRequest(Smb2Command.Echo, ComplianceRequests.Empty4()) { CreditCharge = 0 }, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "Connection.NegotiateDialect is 0xFFFF, so the server disconnects.");
                    })
            };

            if (dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302)
            {
                cases.Add(ComplianceCase.Create(dialect, "Negotiate.EncryptionCapabilityOnlyWhenOffered", "SMB2_GLOBAL_CAP_ENCRYPTION is returned only when the client set it ([MS-SMB2] 3.3.5.4)",
                    ComplianceCase.Ids("FEAT.CAP.ENCRYPTION"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, new ushort[] { ComplianceDialects.Revision(dialect) }, ComplianceSteps.SigningEnabled, ComplianceSteps.CapLeasing | ComplianceSteps.CapLargeMtu, Guid.NewGuid(), null, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "NEGOTIATE succeeds");
                        TestAssertions.Equal(0U, ComplianceNegotiateResponse.Parse(response.Body).Capabilities & ComplianceSteps.CapEncryption, "SMB2_GLOBAL_CAP_ENCRYPTION is clear when the client did not set it.");
                    }));
            }

            return cases;
        }

        private static async Task ResponseFieldsAsync(SmbDialect dialect, CancellationToken token)
        {
            await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
            ComplianceNegotiateResponse first;
            ComplianceNegotiateResponse second;

            await using (ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false))
            {
                DateTime before = DateTime.UtcNow;
                ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                ComplianceAssert.ResponseHeader(response, Smb2Command.Negotiate, 0);
                ComplianceAssert.Status(NtStatus.Success, response, "NEGOTIATE succeeds");
                TestAssertions.True(response.Header.Credits >= 1, "The response grants at least one credit ([MS-SMB2] 3.3.1.2).");
                TestAssertions.Equal(0UL, response.Header.SessionId, "SessionId is 0 in a NEGOTIATE response.");
                first = ComplianceNegotiateResponse.Parse(response.Body);
                TestAssertions.Equal((ushort)65, first.StructureSize, "StructureSize is 65 ([MS-SMB2] 2.2.4).");
                TestAssertions.True((first.SecurityMode & 0x0001) != 0, "SecurityMode has SMB2_NEGOTIATE_SIGNING_ENABLED ([MS-SMB2] 3.3.5.4).");
                TestAssertions.Equal((ushort)0, (ushort)(first.SecurityMode & 0x0002), "SIGNING_REQUIRED is clear when the server does not require signing.");
                TestAssertions.Equal(ComplianceDialects.Revision(dialect), first.DialectRevision, "DialectRevision is the common dialect.");
                TestAssertions.True(first.ServerGuid != Guid.Empty, "ServerGuid is the server's global GUID, not zero.");
                TestAssertions.True(first.MaxTransactSize >= 65536 && first.MaxReadSize >= 65536 && first.MaxWriteSize >= 65536, "MaxTransactSize, MaxReadSize and MaxWriteSize are at least 65536 (SHOULD, [MS-SMB2] 3.3.5.4).");
                DateTime systemTime = DateTime.FromFileTimeUtc((long)first.SystemTime);
                TestAssertions.True(systemTime > before.AddMinutes(-5) && systemTime < DateTime.UtcNow.AddMinutes(5), "SystemTime is the current time ([MS-SMB2] 3.3.5.4).");
                TestAssertions.Equal(0UL, first.ServerStartTime, "ServerStartTime is zero (SHOULD, [MS-SMB2] 3.3.5.4).");
                // [MS-SMB2] 3.3.5.4: the Buffer holds a GSS token, or MAY be empty, which elicits client-initiated
                // authentication.
                if (first.SecurityBufferLength > 0)
                {
                    TestAssertions.Equal((ushort)128, first.SecurityBufferOffset, "The security buffer follows the 64-byte fixed part (offset 0x80 from the header).");
                    TestAssertions.True(first.SecurityBuffer[0] == 0x60, "The token is a GSS-API InitialContextToken (tag 0x60, RFC 2743 3.1).");
                }

                if (dialect == SmbDialect.Smb311)
                {
                    TestAssertions.True(first.NegotiateContextCount >= 1, "A 3.1.1 response carries negotiate contexts.");
                    TestAssertions.True(first.NegotiateContextOffset % 8 == 0, "NegotiateContextOffset is 8-byte aligned ([MS-SMB2] 2.2.4).");
                }
                else
                {
                    TestAssertions.Equal((ushort)0, first.NegotiateContextCount, "NegotiateContextCount is reserved and set to 0 below 3.1.1 (SHOULD, [MS-SMB2] 2.2.4).");
                    TestAssertions.Equal(0U, first.NegotiateContextOffset, "NegotiateContextOffset/Reserved2 MUST be 0 below 3.1.1 ([MS-SMB2] 2.2.4).");
                }

                uint capabilities = first.Capabilities;
                bool multiCreditDialect = dialect >= SmbDialect.Smb21;
                TestAssertions.Equal(multiCreditDialect, (capabilities & ComplianceSteps.CapLargeMtu) != 0, "SMB2_GLOBAL_CAP_LARGE_MTU is set exactly when Connection.SupportsMultiCredit is TRUE (2.1 and later over direct TCP).");
                TestAssertions.Equal(multiCreditDialect, (capabilities & ComplianceSteps.CapLeasing) != 0, "SMB2_GLOBAL_CAP_LEASING is set from 2.1, where the server supports leasing; 2.0.2 has no leasing.");
                TestAssertions.Equal(0U, capabilities & ComplianceSteps.CapMultiChannel, "SMB2_GLOBAL_CAP_MULTI_CHANNEL is clear: the server is not multichannel capable (declined).");
                TestAssertions.Equal(0U, capabilities & ComplianceSteps.CapPersistentHandles, "SMB2_GLOBAL_CAP_PERSISTENT_HANDLES is clear: the server does not support persistent handles (declined).");
                TestAssertions.Equal(dialect >= SmbDialect.Smb30, (capabilities & ComplianceSteps.CapDirectoryLeasing) != 0, "SMB2_GLOBAL_CAP_DIRECTORY_LEASING is set exactly for the SMB 3.x dialects, where the client set it and the server supports directory leasing ([MS-SMB2] 3.3.5.4).");
                TestAssertions.Equal(0U, capabilities & ComplianceSteps.CapNotifications, "SMB2_GLOBAL_CAP_NOTIFICATIONS is clear: the server does not send server-to-client notifications (declined).");
                TestAssertions.Equal(0U, capabilities & ComplianceSteps.CapDfs, "SMB2_GLOBAL_CAP_DFS is clear when the server has no DFS namespace.");
                bool encryptionCapability = dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302;
                TestAssertions.Equal(encryptionCapability, (capabilities & ComplianceSteps.CapEncryption) != 0, "SMB2_GLOBAL_CAP_ENCRYPTION is set only for 3.0 and 3.0.2 when the client set it ([MS-SMB2] 3.3.5.4).");
                TestAssertions.Equal(0U, capabilities & ~0x000000FFU, "No undefined capability bits are set.");
            }

            await using (ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false))
            {
                ComplianceMessage response = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                second = ComplianceNegotiateResponse.Parse(response.Body);
            }

            TestAssertions.Equal(first.ServerGuid, second.ServerGuid, "ServerGuid is the same on every connection (the global ServerGuid).");
        }
    }
}
