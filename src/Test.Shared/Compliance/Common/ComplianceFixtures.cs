namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Setup steps the compliance cases share.
    /// </summary>
    internal static class ComplianceFixtures
    {
        /// <summary>
        /// A connection negotiated at <paramref name="dialect" />.
        /// </summary>
        internal static async Task<ComplianceConnection> NegotiatedAsync(ComplianceServer server, SmbDialect dialect, CancellationToken cancellationToken)
        {
            ComplianceConnection connection = await server.ConnectAsync(cancellationToken).ConfigureAwait(false);
            ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
            return connection;
        }

        /// <summary>
        /// A connection negotiated at <paramref name="dialect" /> with an authenticated session.
        /// </summary>
        internal static async Task<ComplianceConnection> AuthenticatedAsync(ComplianceServer server, SmbDialect dialect, CancellationToken cancellationToken)
        {
            ComplianceConnection connection = await NegotiatedAsync(server, dialect, cancellationToken).ConfigureAwait(false);
            ComplianceSessionSetupOutcome setup = await ComplianceSteps.SessionSetupAsync(connection, cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, setup.Final, "Setup: SESSION_SETUP");
            return connection;
        }

        /// <summary>
        /// A request that must fail with <paramref name="expected" /> and an SMB2 ERROR response ([MS-SMB2] 3.3.4.4).
        /// </summary>
        internal static async Task<ComplianceMessage> ExpectErrorAsync(ComplianceConnection connection, ComplianceRequest request, NtStatus expected, SmbDialect dialect, string because, CancellationToken cancellationToken)
        {
            ComplianceMessage response = await connection.ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Error(expected, response, dialect, because);
            return response;
        }

        /// <summary>
        /// A request that must fail with <paramref name="expected" /> and an SMB2 ERROR response ([MS-SMB2] 3.3.4.4).
        /// </summary>
        internal static Task<ComplianceMessage> ExpectErrorAsync(ComplianceTreeContext tree, Smb2Command command, byte[] body, NtStatus expected, string because, CancellationToken cancellationToken)
        {
            return ExpectErrorAsync(tree.Connection, tree.Request(command, body), expected, tree.Dialect, because, cancellationToken);
        }

        /// <summary>
        /// A request that must succeed; returns the response.
        /// </summary>
        internal static async Task<ComplianceMessage> ExpectSuccessAsync(ComplianceTreeContext tree, Smb2Command command, byte[] body, ushort structureSize, string because, CancellationToken cancellationToken)
        {
            ComplianceMessage response = await tree.ExchangeAsync(command, body, cancellationToken).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, response, because);
            ComplianceAssert.ResponseHeader(response, command, response.Header.MessageId);
            ComplianceAssert.StructureSize(structureSize, response, command.ToString());
            return response;
        }
    }
}
