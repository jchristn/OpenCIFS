namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Net;
    using System.Net.Sockets;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;

    /// <summary>
    /// Shared helpers for the SMB 3.1.1 and session-security suites.
    /// </summary>
    internal static class SecurityTestSupport
    {
        /// <summary>
        /// Default test user name.
        /// </summary>
        internal const string UserName = "alice";

        /// <summary>
        /// Default test domain.
        /// </summary>
        internal const string UserDomain = "WORKGROUP";

        /// <summary>
        /// Default test password.
        /// </summary>
        internal const string Password = "Password123!";

        /// <summary>
        /// Default share name.
        /// </summary>
        internal const string ShareName = "share";

        /// <summary>
        /// Create a negotiate request offering every SMB2 dialect with typed SMB 3.1.1 contexts.
        /// </summary>
        /// <param name="ciphers">Ciphers to offer, or <c>null</c> to omit the encryption context.</param>
        /// <param name="signingAlgorithms">Signing algorithms to offer, or <c>null</c> to omit the signing context.</param>
        /// <param name="extraEntries">Additional raw contexts appended after the typed ones.</param>
        /// <param name="includePreauth">Whether to include the preauth context.</param>
        /// <returns>Negotiate request.</returns>
        internal static Smb2NegotiateRequest CreateSmb311Request(
            SmbCipherAlgorithmId[]? ciphers,
            SigningAlgorithmId[]? signingAlgorithms,
            IReadOnlyList<Smb2NegotiateContextEntry>? extraEntries = null,
            bool includePreauth = true)
        {
            List<Smb2NegotiateContextEntry> entries = new List<Smb2NegotiateContextEntry>();

            if (includePreauth)
            {
                entries.Add(CreatePreauthEntry(new[] { HashAlgorithmId.Sha512 }));
            }

            if (ciphers != null)
            {
                entries.Add(new Smb2NegotiateContextEntry
                {
                    ContextType = Smb2NegotiateContextType.EncryptionCapabilities,
                    Payload = new EncryptionCapabilities { Ciphers = ciphers }.ToByteArray()
                });
            }

            if (signingAlgorithms != null)
            {
                entries.Add(new Smb2NegotiateContextEntry
                {
                    ContextType = Smb2NegotiateContextType.SigningCapabilities,
                    Payload = new SigningCapabilities { SigningAlgorithms = signingAlgorithms }.ToByteArray()
                });
            }

            if (extraEntries != null)
            {
                entries.AddRange(extraEntries);
            }

            Smb2NegotiateRequest request = new Smb2NegotiateRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                Capabilities = Smb2GlobalCapabilities.LargeMtu | Smb2GlobalCapabilities.Leasing | Smb2GlobalCapabilities.Encryption,
                ClientGuid = Guid.NewGuid(),
                Dialects = new[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 }
            };
            request.SetNegotiateContextEntries(entries);
            return request;
        }

        /// <summary>
        /// Create a preauth integrity context entry.
        /// </summary>
        /// <param name="algorithms">Hash algorithms to offer.</param>
        /// <returns>Context entry.</returns>
        internal static Smb2NegotiateContextEntry CreatePreauthEntry(HashAlgorithmId[] algorithms)
        {
            byte[] salt = new byte[32];
            RandomNumberGenerator.Fill(salt);
            return new Smb2NegotiateContextEntry
            {
                ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities,
                Payload = new PreauthIntegrityCapabilities { HashAlgorithms = algorithms, Salt = salt }.ToByteArray()
            };
        }

        /// <summary>
        /// Create a raw context entry.
        /// </summary>
        /// <param name="type">Context type.</param>
        /// <param name="payload">Raw payload bytes.</param>
        /// <returns>Context entry.</returns>
        internal static Smb2NegotiateContextEntry Raw(Smb2NegotiateContextType type, params byte[] payload)
        {
            return new Smb2NegotiateContextEntry { ContextType = type, Payload = payload };
        }

        /// <summary>
        /// Send a NEGOTIATE request body through the server dispatch path.
        /// </summary>
        /// <param name="host">Server host.</param>
        /// <param name="requestBody">Serialized NEGOTIATE request body.</param>
        /// <returns>Outcome.</returns>
        internal static SecurityNegotiateOutcome SendNegotiate(OpenCifsServerHost host, byte[] requestBody)
        {
            Smb2CompoundPacket response = host.HandleCompoundRequestPacket(new Smb2CompoundPacket(new[]
            {
                new Smb2CompoundPacketEntry(CreateHeader(Smb2Command.Negotiate, 0, 0), requestBody)
            }));
            Smb2CompoundPacketEntry entry = response.Entries[0];
            Smb2NegotiateResponse? parsed = entry.Header.Status == NtStatus.Success ? Smb2NegotiateResponse.ReadFrom(entry.Payload) : null;
            return new SecurityNegotiateOutcome(entry.Header.Status, parsed);
        }

        /// <summary>
        /// Create a request header.
        /// </summary>
        /// <param name="command">Command.</param>
        /// <param name="messageId">Message identifier.</param>
        /// <param name="sessionId">Session identifier.</param>
        /// <returns>Header.</returns>
        internal static Smb2Header CreateHeader(Smb2Command command, ulong messageId, ulong sessionId)
        {
            return new Smb2Header
            {
                CreditCharge = 1,
                Status = NtStatus.Success,
                Command = command,
                CreditRequest = 8,
                Flags = Smb2HeaderFlags.None,
                MessageId = messageId,
                SessionId = sessionId,
                Signature = new byte[16]
            };
        }

        /// <summary>
        /// Find a response context.
        /// </summary>
        /// <param name="response">Negotiate response.</param>
        /// <param name="type">Context type.</param>
        /// <returns>The entry or <c>null</c>.</returns>
        internal static Smb2NegotiateContextEntry? FindContext(Smb2NegotiateResponse response, Smb2NegotiateContextType type)
        {
            Smb2NegotiateContextEntry? found = null;

            foreach (Smb2NegotiateContextEntry entry in response.DecodeNegotiateContextEntries())
            {
                if (entry.ContextType == type)
                {
                    TestAssertions.True(found == null, "The response must not repeat negotiate context " + type + ".");
                    found = entry;
                }
            }

            return found;
        }

        /// <summary>
        /// Create a server host with one registered account.
        /// </summary>
        /// <param name="options">Server options.</param>
        /// <returns>Server host.</returns>
        internal static OpenCifsServerHost CreateHost(OpenCifsServerOptions options)
        {
            OpenCifsServerHost host = new OpenCifsServerHost(options);
            host.RegisterAccount(new OpenCifsServerAccount(UserName, Password, UserDomain));
            return host;
        }

        /// <summary>
        /// Allocate a free loopback TCP port.
        /// </summary>
        /// <returns>Port.</returns>
        internal static int AllocatePort()
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            try
            {
                return ((IPEndPoint)listener.LocalEndpoint).Port;
            }
            finally
            {
                listener.Stop();
            }
        }

        /// <summary>
        /// Wait until a loopback port accepts TCP connections.
        /// </summary>
        /// <param name="port">Port.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Task.</returns>
        internal static async Task WaitForListenerAsync(int port, CancellationToken cancellationToken)
        {
            for (int attempt = 0; attempt < 100; attempt++)
            {
                using TcpClient client = new TcpClient();

                try
                {
                    await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
                    return;
                }
                catch (SocketException)
                {
                    await Task.Delay(50, cancellationToken).ConfigureAwait(false);
                }
            }

            throw new TimeoutException("The direct-TCP test server did not start listening on port " + port + ".");
        }
    }
}
