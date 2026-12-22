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
    /// A wire-level client of a <see cref="StressServer" />: negotiated, authenticated and connected to the share, with
    /// requests built from the [MS-SMB2] layouts, so a case can stop at any point of an exchange and drop the TCP
    /// connection with <see cref="Abort" />.
    /// </summary>
    internal sealed class RawSmbPeer : IAsyncDisposable
    {
        private RawSmbPeer(ComplianceConnection connection, uint treeId, Guid clientGuid)
        {
            Connection = connection;
            TreeId = treeId;
            ClientGuid = clientGuid;
        }

        internal ComplianceConnection Connection { get; }

        internal uint TreeId { get; }

        internal Guid ClientGuid { get; }

        internal static async Task<RawSmbPeer> ConnectAsync(StressServer server, SmbDialect dialect, CancellationToken token, Guid? clientGuid = null)
        {
            Guid guid = clientGuid ?? Guid.NewGuid();
            ComplianceConnection connection = await ComplianceConnection.ConnectAsync(server.Port, token).ConfigureAwait(false);

            try
            {
                ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(
                    connection,
                    new ushort[] { ComplianceDialects.Revision(dialect) },
                    ComplianceSteps.SigningEnabled,
                    ComplianceSteps.DefaultCapabilities(dialect),
                    guid,
                    dialect == SmbDialect.Smb311 ? ComplianceSteps.DefaultContexts() : null,
                    token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
                ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
                ComplianceMessage tree = await ComplianceSteps.TreeConnectAsync(connection, TestEnvironmentDefaults.DefaultShareName, token).ConfigureAwait(false);
                ComplianceAssert.Status(NtStatus.Success, tree, "Setup: TREE_CONNECT");
                return new RawSmbPeer(connection, tree.Header.TreeId, guid);
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        internal ComplianceRequest Request(Smb2Command command, byte[] body)
        {
            return new ComplianceRequest(command, body) { TreeId = TreeId };
        }

        internal Task<ComplianceMessage> ExchangeAsync(Smb2Command command, byte[] body, CancellationToken token)
        {
            return Connection.ExchangeAsync(Request(command, body), token);
        }

        internal Task<ulong> SendAsync(Smb2Command command, byte[] body, CancellationToken token)
        {
            return Connection.SendAsync(Request(command, body), token);
        }

        internal Task<ComplianceMessage> CreateAsync(
            string name,
            CancellationToken token,
            uint shareAccess = ComplianceRequests.ShareAll,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            byte oplock = ComplianceRequests.OplockNone,
            IReadOnlyList<ComplianceCreateContext>? contexts = null,
            uint desiredAccess = ComplianceRequests.GenericRead | ComplianceRequests.GenericWrite | ComplianceRequests.Delete,
            uint disposition = ComplianceRequests.DispositionOpenIf)
        {
            byte[] body = ComplianceRequests.Create(name, desiredAccess, shareAccess, disposition, options, ComplianceRequests.AttributeNormal, oplock, ComplianceRequests.ImpersonationImpersonation, contexts);
            return ExchangeAsync(Smb2Command.Create, body, token);
        }

        internal async Task<ComplianceCreateResponse> OpenAsync(
            string name,
            CancellationToken token,
            uint shareAccess = ComplianceRequests.ShareAll,
            uint options = ComplianceRequests.OptionNonDirectoryFile,
            byte oplock = ComplianceRequests.OplockNone,
            IReadOnlyList<ComplianceCreateContext>? contexts = null)
        {
            ComplianceMessage response = await CreateAsync(name, token, shareAccess, options, oplock, contexts).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, "CREATE '" + name + "'");
            return ComplianceCreateResponse.Parse(response.Body);
        }

        internal Task<ComplianceMessage> LockAsync(ComplianceCreateResponse open, ulong offset, ulong length, uint flags, CancellationToken token)
        {
            return ExchangeAsync(Smb2Command.Lock, LockBody(open, offset, length, flags), token);
        }

        internal static byte[] LockBody(ComplianceCreateResponse open, ulong offset, ulong length, uint flags)
        {
            return ComplianceRequests.Lock(open.PersistentFileId, open.VolatileFileId, 0, new[] { new ComplianceLockElement(offset, length, flags) });
        }

        internal Task<ComplianceMessage> CloseAsync(ComplianceCreateResponse open, CancellationToken token)
        {
            return ExchangeAsync(Smb2Command.Close, ComplianceRequests.Close(open.PersistentFileId, open.VolatileFileId), token);
        }

        /// <summary>
        /// Drop the TCP connection with a reset.
        /// </summary>
        internal void Abort()
        {
            Connection.Abort();
        }

        public async ValueTask DisposeAsync()
        {
            await Connection.DisposeAsync().ConfigureAwait(false);
        }
    }
}
