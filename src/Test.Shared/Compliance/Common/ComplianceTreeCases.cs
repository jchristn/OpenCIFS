namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// TREE_CONNECT and TREE_DISCONNECT ([MS-SMB2] 2.2.9 to 2.2.12, 3.3.5.7, 3.3.5.8) and tree verification
    /// ([MS-SMB2] 3.3.5.2.11).
    /// </summary>
    internal static class ComplianceTreeCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "TreeConnect.ResponseFields", "TREE_CONNECT to a disk share: every response field ([MS-SMB2] 2.2.10, 3.3.5.7)",
                    ComplianceCase.Ids("CMD.TREE_CONNECT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = tree.TreeConnectResponse;
                        ComplianceAssert.ResponseHeader(response, Smb2Command.TreeConnect, response.Header.MessageId);
                        ComplianceAssert.StructureSize(16, response, "TREE_CONNECT response");
                        TestAssertions.True(response.Header.TreeId != 0 && response.Header.TreeId != uint.MaxValue, "The response assigns a TreeId.");
                        TestAssertions.Equal((byte)0x01, response.Body[2], "ShareType is SMB2_SHARE_TYPE_DISK ([MS-SMB2] 3.3.5.7).");
                        TestAssertions.Equal((byte)0, response.Body[3], "Reserved is 0.");
                        uint shareFlags = ComplianceReader.U32(response.Body, 4, "ShareFlags");
                        uint capabilities = ComplianceReader.U32(response.Body, 8, "Capabilities");
                        uint maximalAccess = ComplianceReader.U32(response.Body, 12, "MaximalAccess");
                        TestAssertions.Equal(0U, shareFlags & 0x00000001U, "SMB2_SHAREFLAG_DFS is clear: the share is not in a DFS namespace.");
                        TestAssertions.Equal(0U, shareFlags & 0x00008000U, "SMB2_SHAREFLAG_ENCRYPT_DATA is clear: the share does not require encryption.");
                        TestAssertions.Equal(0U, capabilities & 0x00000008U, "SMB2_SHARE_CAP_DFS is clear.");
                        TestAssertions.Equal(0U, capabilities & 0x00000010U, "SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY is clear: the server has no persistent handles.");
                        TestAssertions.Equal(0U, capabilities & 0x000000E0U, "SCALEOUT, CLUSTER and ASYMMETRIC are clear.");
                        TestAssertions.True((maximalAccess & 0x001F01FFU) == 0x001F01FFU, "MaximalAccess is FILE_ALL_ACCESS for the share's owner ([MS-SMB2] 3.3.5.7).");
                    }),
                ComplianceCase.Create(dialect, "TreeConnect.Ipc", "TREE_CONNECT to IPC$ returns SMB2_SHARE_TYPE_PIPE ([MS-SMB2] 3.3.5.7)",
                    ComplianceCase.Ids("FEAT.TREE.IPC"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceSteps.TreeConnectAsync(tree.Connection, "IPC$", token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "TREE_CONNECT IPC$");
                        TestAssertions.Equal((byte)0x02, response.Body[2], "ShareType is SMB2_SHARE_TYPE_PIPE.");
                    }),
                ComplianceCase.Create(dialect, "TreeConnect.BadNetworkName", "TREE_CONNECT to a share that does not exist fails with STATUS_BAD_NETWORK_NAME ([MS-SMB2] 3.3.5.7)",
                    ComplianceCase.Ids("STATUS.TREE_CONNECT.BAD_NETWORK_NAME"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceSteps.TreeConnectAsync(tree.Connection, "no-such-share", token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.BadNetworkName, response, dialect, "An unknown share");
                    }),
                ComplianceCase.Create(dialect, "TreeConnect.InvalidPath", "TREE_CONNECT whose path is not \\\\server\\share fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 2.2.9, 3.3.5.7)",
                    ComplianceCase.Ids("STATUS.TREE_CONNECT.INVALID_PARAMETER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("share-without-server")), token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "A path with no \\\\server prefix");
                    }),
                ComplianceCase.Create(dialect, "TreeConnect.StructureSize", "TREE_CONNECT with a wrong StructureSize fails with STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.2.6)",
                    ComplianceCase.Ids("STATUS.STRUCTURE_SIZE.TREE_CONNECT"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await tree.Connection.ExchangeAsync(new ComplianceRequest(Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\share", structureSize: 8)), token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.InvalidParameter, response, dialect, "StructureSize 8 instead of 9");
                    }),
                ComplianceCase.Create(dialect, "TreeDisconnect.ResponseAndTreeGone", "TREE_DISCONNECT succeeds with StructureSize 4 and the tree is gone afterward ([MS-SMB2] 2.2.12, 3.3.5.8)",
                    ComplianceCase.Ids("CMD.TREE_DISCONNECT", "STATUS.TREE.NETWORK_NAME_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.TreeDisconnect, ComplianceRequests.Empty4(), 4, "TREE_DISCONNECT", token).ConfigureAwait(false);
                        TestAssertions.Equal((ushort)0, ComplianceReader.U16(response.Body, 2, "Reserved"), "Reserved is 0.");
                        ComplianceMessage create = await tree.CreateAsync("after-disconnect.txt", token).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.NetworkNameDeleted, create, dialect, "A CREATE on the disconnected tree ([MS-SMB2] 3.3.5.2.11)");
                    }),
                ComplianceCase.Create(dialect, "TreeDisconnect.UnknownTree", "TREE_DISCONNECT of a TreeId that is not found fails with STATUS_NETWORK_NAME_DELETED ([MS-SMB2] 3.3.5.2.11, 3.3.5.8)",
                    ComplianceCase.Ids("STATUS.TREE_DISCONNECT.NETWORK_NAME_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.TreeDisconnect, ComplianceRequests.Empty4());
                        request.TreeId = tree.TreeId + 77;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.NetworkNameDeleted, dialect, "An unknown TreeId", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Tree.UnknownTreeId", "A CREATE naming an unknown TreeId fails with STATUS_NETWORK_NAME_DELETED ([MS-SMB2] 3.3.5.2.11)",
                    ComplianceCase.Ids("STATUS.TREE.NETWORK_NAME_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.Create, ComplianceRequests.Create("x.txt", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, 0, ComplianceRequests.AttributeNormal, 0, 2, null));
                        request.TreeId = tree.TreeId + 99;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.NetworkNameDeleted, dialect, "An unknown TreeId", token).ConfigureAwait(false);
                    })
            };

            if (dialect == SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "TreeConnect.UnsignedDisconnects", "SMB 3.1.1: an unsigned, unencrypted TREE_CONNECT on an authenticated session disconnects ([MS-SMB2] 3.3.5.7)",
                    ComplianceCase.Ids("FEAT.TREE.SMB311_SIGNED_TREE_CONNECT"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await ComplianceFixtures.AuthenticatedAsync(server, dialect, token).ConfigureAwait(false);
                        await connection.SendAsync(new ComplianceRequest(Smb2Command.TreeConnect, ComplianceRequests.TreeConnect("\\\\127.0.0.1\\share")) { Sign = false }, token).ConfigureAwait(false);
                        TestAssertions.True(await connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects the connection.");
                    }));
            }

            return cases;
        }
    }
}
