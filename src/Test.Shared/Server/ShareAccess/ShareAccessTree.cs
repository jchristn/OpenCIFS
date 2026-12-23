namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// One connection, session and tree connect on a <see cref="ComplianceServer" />, opened as any user (a guest when
    /// the server maps unknown users to guest), or as an anonymous session.
    /// </summary>
    internal sealed class ShareAccessTree : IAsyncDisposable
    {
        internal const string UnknownUserName = "nobody";

        private ShareAccessTree(ComplianceConnection connection, SmbDialect dialect, ComplianceMessage treeConnect)
        {
            Connection = connection;
            Dialect = dialect;
            TreeConnectResponse = treeConnect;
            TreeId = treeConnect.Header.TreeId;
        }

        internal ComplianceConnection Connection { get; }

        internal SmbDialect Dialect { get; }

        internal ComplianceMessage TreeConnectResponse { get; }

        internal uint TreeId { get; }

        /// <summary>
        /// MaximalAccess of the TREE_CONNECT response ([MS-SMB2] 2.2.10, offset 12 of the body).
        /// </summary>
        internal uint MaximalAccess => ReadMaximalAccess(TreeConnectResponse);

        internal static uint ReadMaximalAccess(ComplianceMessage treeConnect)
        {
            return ComplianceReader.U32(treeConnect.Body, 12, "MaximalAccess");
        }

        /// <summary>
        /// Negotiate <paramref name="dialect" /> and authenticate as <paramref name="userName" />; SESSION_SETUP must succeed.
        /// </summary>
        internal static async Task<ComplianceConnection> ConnectAsync(ComplianceServer server, SmbDialect dialect, string userName, string password, CancellationToken token)
        {
            ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);

            try
            {
                ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE at " + ComplianceDialects.Name(dialect));
                ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token, userName, password).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP as '" + userName + "'");
                return connection;
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// Negotiate SMB 3.1.1 and authenticate anonymously ([MS-NLMP] 3.2.5.1.2: NTLMSSP_NEGOTIATE_ANONYMOUS, an empty
        /// NtChallengeResponse and a one-byte LmChallengeResponse); SESSION_SETUP must succeed with
        /// SMB2_SESSION_FLAG_IS_NULL.
        /// </summary>
        internal static async Task<ComplianceConnection> ConnectAnonymousAsync(ComplianceServer server, CancellationToken token)
        {
            ComplianceConnection connection = await ComplianceNtlmWire.ConnectAsync(server, token).ConfigureAwait(false);

            try
            {
                ComplianceNtlmHandshake handshake = await ComplianceNtlmWire.BeginAsync(connection, ComplianceNtlm.ClientFlags, raw: false, token).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.MoreProcessingRequired, handshake.First.Status, "anonymous first leg");
                ComplianceNtlmAuthenticate fields = new ComplianceNtlmAuthenticate
                {
                    Flags = (handshake.Challenge!.Flags & ComplianceNtlm.ClientFlags & ~ComplianceNtlm.FlagKeyExchange) | ComplianceNtlm.FlagAnonymous,
                    LmChallengeResponse = new byte[1],
                    NtChallengeResponse = new byte[0]
                };
                ComplianceNtlmResult result = await ComplianceNtlmWire.FinishAsync(handshake, fields, new byte[16], null, token).ConfigureAwait(false);
                ComplianceNtlmWire.Expect(NtStatus.Success, result.Final.Status, "anonymous SESSION_SETUP");
                TestAssertions.Equal(ComplianceNtlmWire.SessionFlagIsNull, (ushort)(result.SessionFlags & 0x0003), "The anonymous session has SMB2_SESSION_FLAG_IS_NULL ([MS-SMB2] 2.2.6).");
                return connection;
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// TREE_CONNECT to <paramref name="shareName" /> on an authenticated connection; must succeed.
        /// </summary>
        internal static async Task<ShareAccessTree> TreeConnectAsync(ComplianceConnection connection, SmbDialect dialect, string shareName, CancellationToken token)
        {
            ComplianceMessage tree = await TreeConnectRawAsync(connection, shareName, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT to '" + shareName + "'");
            return new ShareAccessTree(connection, dialect, tree);
        }

        /// <summary>
        /// TREE_CONNECT to <paramref name="shareName" />, signed only when the session has a signing key: a guest or
        /// anonymous session has none, so its SMB 3.1.1 TREE_CONNECT goes unsigned ([MS-SMB2] 3.2.4.1.1).
        /// </summary>
        internal static Task<ComplianceMessage> TreeConnectRawAsync(ComplianceConnection connection, string shareName, CancellationToken token)
        {
            ComplianceSession? session = connection.CurrentSession;
            bool guestOrAnonymous = session != null && (session.SessionFlags & 0x0003) != 0;
            byte[] body = ComplianceRequests.TreeConnect("\\\\127.0.0.1\\" + shareName);
            ComplianceRequest request = new ComplianceRequest(Smb2Command.TreeConnect, body);

            if (guestOrAnonymous)
            {
                request.Sign = false;
            }

            return connection.ExchangeAsync(request, token);
        }

        /// <summary>
        /// Connect, authenticate as <paramref name="userName" /> and connect to the compliance share.
        /// </summary>
        internal static async Task<ShareAccessTree> OpenAsync(ComplianceServer server, SmbDialect dialect, CancellationToken token, string userName = ComplianceServer.UserName, string password = ComplianceServer.Password)
        {
            ComplianceConnection connection = await ConnectAsync(server, dialect, userName, password, token).ConfigureAwait(false);

            try
            {
                return await TreeConnectAsync(connection, dialect, ComplianceServer.ShareName, token).ConfigureAwait(false);
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        internal Task<ComplianceMessage> ExchangeAsync(Smb2Command command, byte[] body, CancellationToken token)
        {
            return Connection.ExchangeAsync(new ComplianceRequest(command, body) { TreeId = TreeId }, token);
        }

        internal Task<ComplianceMessage> CreateAsync(
            string name,
            uint desiredAccess,
            CancellationToken token,
            uint disposition = ComplianceRequests.DispositionOpen,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            IReadOnlyList<ComplianceCreateContext>? contexts = null)
        {
            byte[] body = ComplianceRequests.Create(name, desiredAccess, ComplianceRequests.ShareAll, disposition, options, ComplianceRequests.AttributeNormal, ComplianceRequests.OplockNone, ComplianceRequests.ImpersonationImpersonation, contexts);
            return ExchangeAsync(Smb2Command.Create, body, token);
        }

        internal async Task<ComplianceCreateResponse> OpenAsync(
            string name,
            uint desiredAccess,
            CancellationToken token,
            uint disposition = ComplianceRequests.DispositionOpen,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            IReadOnlyList<ComplianceCreateContext>? contexts = null)
        {
            ComplianceMessage response = await CreateAsync(name, desiredAccess, token, disposition, options, contexts).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "CREATE '" + name + "' with DesiredAccess 0x" + desiredAccess.ToString("X8"));
            return ComplianceCreateResponse.Parse(response.Body);
        }

        internal async Task CloseAsync(ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await ExchangeAsync(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId, 0), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "CLOSE");
        }

        internal Task<ComplianceMessage> QueryInfoAsync(ComplianceCreateResponse open, byte infoType, byte informationClass, uint outputBufferLength, CancellationToken token, uint additionalInformation = 0)
        {
            return ExchangeAsync(Smb2Command.QueryInfo, ComplianceRequests.QueryInfo(infoType, informationClass, open.PersistentFileId, open.VolatileFileId, outputBufferLength, additionalInformation), token);
        }

        internal Task<ComplianceMessage> SetInfoAsync(ComplianceCreateResponse open, byte infoType, byte informationClass, byte[] buffer, CancellationToken token, uint additionalInformation = 0)
        {
            return ExchangeAsync(Smb2Command.SetInfo, ComplianceRequests.SetInfo(infoType, informationClass, open.PersistentFileId, open.VolatileFileId, buffer, additionalInformation), token);
        }

        /// <summary>
        /// FileAccessInformation ([MS-FSCC] 2.4.1): the open's AccessFlags, which is Open.GrantedAccess.
        /// </summary>
        internal async Task<uint> QueryGrantedAccessAsync(ComplianceCreateResponse open, CancellationToken token)
        {
            ComplianceMessage response = await QueryInfoAsync(open, ShareAccessWire.InfoTypeFile, ShareAccessWire.FileAccessInformationClass, 4, token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "QUERY_INFO FileAccessInformation");
            return ComplianceReader.U32(ShareAccessWire.OutputBuffer(response), 0, "AccessFlags");
        }

        public async ValueTask DisposeAsync()
        {
            await Connection.DisposeAsync().ConfigureAwait(false);
        }
    }
}
