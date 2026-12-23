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
        private static int _Generation;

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

        /// <summary>
        /// <see cref="OpenAsync" /> for the fuzzers: a mutated SET_INFO may have changed the security descriptor of
        /// the directory or file, or marked it delete-pending, so a setup that fails moves to a fresh directory.
        /// </summary>
        internal static async Task<HardeningWireSession> OpenResilientAsync(int port, SmbDialect dialect, string fileName, CancellationToken cancellationToken)
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    ComplianceConnection connection = await HardeningWireFuzzer.ConnectAsync(port, cancellationToken).ConfigureAwait(false);
                    return await OpenOnAsync(connection, dialect, Interlocked.CompareExchange(ref _Generation, 0, 0) == 0 ? "fuzz" : "fuzz" + _Generation, fileName, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (attempt < 8 && exception is not OperationCanceledException)
                {
                    Interlocked.Increment(ref _Generation);
                }
            }
        }

        internal static async Task<HardeningWireSession> OpenAsync(int port, SmbDialect dialect, string fileName, CancellationToken cancellationToken)
        {
            ComplianceConnection connection = await ComplianceConnection.ConnectAsync(port, cancellationToken).ConfigureAwait(false);
            return await OpenOnAsync(connection, dialect, "fuzz", fileName, cancellationToken).ConfigureAwait(false);
        }

        private static async Task<HardeningWireSession> OpenOnAsync(ComplianceConnection connection, SmbDialect dialect, string directoryName, string fileName, CancellationToken cancellationToken)
        {

            try
            {
                ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
                ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
                ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, ComplianceServer.ShareName, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
                uint treeId = tree.Header.TreeId;
                ComplianceMessage directory = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create(directoryName, ComplianceRequests.GenericRead, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionDirectoryFile, ComplianceRequests.AttributeDirectory)) { TreeId = treeId }, cancellationToken).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, directory, "Setup: CREATE directory");
                ComplianceMessage file = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.Create, ComplianceRequests.Create(directoryName + "\\" + fileName, ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete, ComplianceRequests.ShareAll, ComplianceRequests.DispositionOpenIf, ComplianceRequests.OptionNonDirectoryFile)) { TreeId = treeId }, cancellationToken).ConfigureAwait(false);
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
