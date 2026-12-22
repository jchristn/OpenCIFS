namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A raw wire connection with a negotiated dialect, an authenticated session, a tree connect to the share, an
    /// open directory and an open file: the state every post-authentication fuzz seed refers to.
    /// </summary>
    internal sealed class HardeningWireSession : IAsyncDisposable
    {
        private HardeningWireSession(ComplianceConnection connection, SmbDialect dialect, ulong sessionId, uint treeId, ComplianceCreateResponse directory, ComplianceCreateResponse file)
        {
            Connection = connection;
            Dialect = dialect;
            SessionId = sessionId;
            TreeId = treeId;
            Directory = directory;
            File = file;
        }

        internal ComplianceConnection Connection { get; }

        internal SmbDialect Dialect { get; }

        internal ulong SessionId { get; }

        internal uint TreeId { get; }

        internal ComplianceCreateResponse Directory { get; }

        internal ComplianceCreateResponse File { get; }

        internal static async Task<HardeningWireSession> OpenAsync(int port, SmbDialect dialect, string fileName, CancellationToken cancellationToken)
        {
            ComplianceConnection connection = await ComplianceConnection.ConnectAsync(port, cancellationToken).ConfigureAwait(false);

            try
            {
                ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
                ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
                ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
                uint treeId = tree.Header.TreeId;
                ComplianceMessage directory = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create("fuzz", ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.AttributeDirectory)) { TreeId = treeId }, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, directory, "Setup: CREATE directory");
                ComplianceMessage file = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create("fuzz\\" + fileName, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile)) { TreeId = treeId }, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, file, "Setup: CREATE file");
                return new HardeningWireSession(connection, dialect, connection.CurrentSession!.SessionId, treeId, ComplianceCreateResponse.Parse(directory.Body), ComplianceCreateResponse.Parse(file.Body));
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// The header of the next request on this connection, as raw bytes, taking the next message identifier.
        /// </summary>
        internal byte[] NextHeader(Smb2Command command, uint flags = 0, uint nextCommand = 0)
        {
            ushort charge = Dialect == SmbDialect.Smb2002 ? (ushort)0 : (ushort)1;
            ulong messageId = Connection.NextMessageId;
            Connection.NextMessageId = messageId + 1;
            ComplianceHeader header = new ComplianceHeader
            {
                CreditCharge = charge,
                Command = (ushort)command,
                Credits = 16,
                Flags = flags,
                NextCommand = nextCommand,
                MessageId = messageId,
                TreeId = TreeId,
                SessionId = SessionId
            };
            return header.ToBytes();
        }

        public ValueTask DisposeAsync()
        {
            return Connection.DisposeAsync();
        }
    }
}
