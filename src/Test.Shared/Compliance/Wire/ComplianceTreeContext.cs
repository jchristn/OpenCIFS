namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;

    /// <summary>
    /// A server, one connection negotiated at a pinned dialect, an authenticated session and a tree connect to the
    /// share: the starting point of most command cases.
    /// </summary>
    internal sealed class ComplianceTreeContext : IAsyncDisposable
    {
        private ComplianceTreeContext(ComplianceServer server, ComplianceConnection connection, SmbDialect dialect, ComplianceSession session, uint treeId, ComplianceMessage treeConnect)
        {
            Server = server;
            Connection = connection;
            Dialect = dialect;
            Session = session;
            TreeId = treeId;
            TreeConnectResponse = treeConnect;
        }

        internal ComplianceServer Server { get; }

        internal ComplianceConnection Connection { get; }

        internal SmbDialect Dialect { get; }

        internal ComplianceSession Session { get; }

        internal uint TreeId { get; }

        internal ComplianceMessage TreeConnectResponse { get; }

        internal static async Task<ComplianceTreeContext> OpenAsync(SmbDialect dialect, CancellationToken cancellationToken, Action<OpenCifsServerOptions>? configure = null, Action<OpenCifsServerInMemoryFileSystem>? configureFileSystem = null, Func<IOpenCifsFileSystem, IOpenCifsFileSystem>? wrapFileSystem = null)
        {
            ComplianceServer server = await ComplianceServer.StartAsync(configure, cancellationToken, configureFileSystem, wrapFileSystem).ConfigureAwait(false);
            ComplianceConnection? connection = null;

            try
            {
                connection = await server.ConnectAsync(cancellationToken).ConfigureAwait(false);
                ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE at " + ComplianceDialects.Name(dialect));
                ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
                ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
                return new ComplianceTreeContext(server, connection, dialect, setup.Session!, tree.Header.TreeId, tree);
            }
            catch
            {
                if (connection != null)
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                }

                await server.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        internal ComplianceRequest Request(Smb2Command command, byte[] body)
        {
            return new ComplianceRequest(command, body) { TreeId = TreeId };
        }

        internal Task<ComplianceMessage> ExchangeAsync(Smb2Command command, byte[] body, CancellationToken cancellationToken)
        {
            return Connection.ExchangeAsync(Request(command, body), cancellationToken);
        }

        internal async Task<ComplianceMessage> CreateAsync(
            string name,
            CancellationToken cancellationToken,
            uint desiredAccess = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete,
            uint shareAccess = ComplianceRequests.ShareAll,
            uint disposition = ComplianceRequests.DispositionOpenIf,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            byte oplock = ComplianceRequests.OplockNone,
            IReadOnlyList<ComplianceCreateContext>? contexts = null,
            uint attributes = ComplianceRequests.AttributeNormal)
        {
            byte[] body = ComplianceRequests.Create(name, desiredAccess, shareAccess, disposition, options, attributes, oplock, ComplianceRequests.ImpersonationImpersonation, contexts);
            return await ExchangeAsync(Smb2Command.Create, body, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// CREATE that must succeed; returns the parsed response.
        /// </summary>
        internal async Task<ComplianceCreateResponse> OpenAsync(
            string name,
            CancellationToken cancellationToken,
            uint desiredAccess = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete,
            uint disposition = ComplianceRequests.DispositionOpenIf,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            uint shareAccess = ComplianceRequests.ShareAll)
        {
            ComplianceMessage response = await CreateAsync(name, cancellationToken, desiredAccess, shareAccess, disposition, options).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Setup: CREATE '" + name + "'");
            return ComplianceCreateResponse.Parse(response.Body);
        }

        internal Task<ComplianceCreateResponse> OpenDirectoryAsync(string name, CancellationToken cancellationToken, uint disposition = ComplianceRequests.DispositionOpenIf)
        {
            return OpenAsync(name, cancellationToken, ComplianceRequests.GenericRead | ComplianceRequests.Delete, disposition, ComplianceRequests.OptionDirectoryFile);
        }

        internal Task<ComplianceMessage> CloseAsync(ComplianceCreateResponse open, CancellationToken cancellationToken, ushort flags = 0)
        {
            return ExchangeAsync(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId, flags), cancellationToken);
        }

        internal async Task WriteAsync(ComplianceCreateResponse open, ulong offset, byte[] data, CancellationToken cancellationToken)
        {
            ComplianceMessage response = await ExchangeAsync(Smb2Command.Write, ComplianceRequests.Write(open.PersistentFileId, open.VolatileFileId, offset, data), cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "Setup: WRITE");
        }

        /// <summary>
        /// Create (or overwrite) a file with the given content and close it.
        /// </summary>
        internal async Task SeedFileAsync(string name, byte[] content, CancellationToken cancellationToken)
        {
            ComplianceCreateResponse open = await OpenAsync(name, cancellationToken, disposition: ComplianceRequests.DispositionOverwriteIf).ConfigureAwait(false);

            // One credit's worth per WRITE, so the setup needs no multi-credit charge ([MS-SMB2] 3.1.5.2).
            for (int offset = 0; offset < content.Length; offset += 65536)
            {
                int length = Math.Min(65536, content.Length - offset);
                await WriteAsync(open, (ulong)offset, content.AsSpan(offset, length).ToArray(), cancellationToken).ConfigureAwait(false);
            }

            ComplianceAssert.Status(NtStatus.Success, await CloseAsync(open, cancellationToken).ConfigureAwait(false), "Setup: CLOSE");
        }

        /// <summary>
        /// A second connection to the same server, negotiated at the same dialect and authenticated (as the test account
        /// unless <paramref name="userName" /> names another).
        /// </summary>
        internal async Task<ComplianceTreeContext> OpenPeerAsync(CancellationToken cancellationToken, Guid? clientGuid = null, string userName = ComplianceServer.UserName, string password = ComplianceServer.Password)
        {
            ComplianceConnection connection = await Server.ConnectAsync(cancellationToken).ConfigureAwait(false);
            ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(
                connection,
                new ushort[] { ComplianceDialects.Revision(Dialect) },
                ComplianceSteps.SigningEnabled,
                ComplianceSteps.DefaultCapabilities(Dialect),
                clientGuid ?? Guid.NewGuid(),
                Dialect == SmbDialect.Smb311 ? ComplianceSteps.DefaultContexts() : null,
                cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: peer NEGOTIATE");
            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, cancellationToken, userName, password).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: peer SESSION_SETUP");
            ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, tree, "Setup: peer TREE_CONNECT");
            return new ComplianceTreeContext(Server, connection, Dialect, setup.Session!, tree.Header.TreeId, tree) { _OwnsServer = false };
        }

        public async ValueTask DisposeAsync()
        {
            await Connection.DisposeAsync().ConfigureAwait(false);

            if (_OwnsServer)
            {
                await Server.DisposeAsync().ConfigureAwait(false);
            }
        }

        private bool _OwnsServer = true;
    }
}
