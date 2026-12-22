namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using Touchstone.Core;

    /// <summary>
    /// Message signing ([MS-SMB2] 3.1.4.1, 3.3.4.1.1, 3.3.5.2.4), encryption ([MS-SMB2] 3.1.4.3, 3.3.4.1.4,
    /// 3.3.5.2.1.1, 3.3.5.2.9) and the SMB 3.1.1 preauthentication integrity hash ([MS-SMB2] 3.3.5.5.3).
    /// </summary>
    internal static class ComplianceSecurityCases
    {
        private const ushort SessionFlagEncryptData = 0x0004;
        private const int TransformHeaderSize = 52;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>
            {
                ComplianceCase.Create(dialect, "Signing.RequiredResponsesSigned", "With signing required, signed requests get signed responses whose signatures verify with " + SigningAlgorithmName(dialect) + " ([MS-SMB2] 3.1.4.1, 3.3.4.1.1)",
                    dialect == SmbDialect.Smb311 ? ComplianceCase.Ids("FEAT.SIGNING", "FEAT.SIGNING.ALGORITHM", "FEAT.SIGNING.CONTEXT_AES_GMAC") : ComplianceCase.Ids("FEAT.SIGNING", "FEAT.SIGNING.ALGORITHM"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                        TestAssertions.True(tree.Session.SigningRequired, "Session.SigningRequired is TRUE when the server requires signing.");
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "Signed ECHO", token).ConfigureAwait(false);
                        TestAssertions.True(response.Header.IsSigned, "The response has SMB2_FLAGS_SIGNED.");
                        TestAssertions.Equal(true, response.SignatureValid, "The response signature verifies.");

                        if (dialect == SmbDialect.Smb311)
                        {
                            TestAssertions.Equal(SigningAlgorithmId.AesGmac, tree.Connection.NegotiatedSigningAlgorithm, "The client offers AES-GMAC first; the server selects it ([MS-SMB2] 3.3.5.4).");
                            TestAssertions.Equal(SigningAlgorithmId.AesGmac, tree.Session.SigningAlgorithm, "The session signs with AES-GMAC.");
                        }
                    }),
                ComplianceCase.Create(dialect, "Signing.BadSignatureAccessDenied", "A request whose signature does not verify fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.2.4)",
                    ComplianceCase.Ids("STATUS.SIGNING.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        request.Sign = true;
                        request.CorruptSignature = true;
                        await ExpectAccessDeniedOrDisconnectAsync(tree, request, "A corrupted signature", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Signing.UnsignedWhenRequired", "An unsigned request on a session that requires signing fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.2.4)",
                    ComplianceCase.Ids("STATUS.SIGNING.UNSIGNED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireSigning = true).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        request.Sign = false;
                        await ExpectAccessDeniedOrDisconnectAsync(tree, request, "An unsigned request", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Signing.OptionalSignedVerified", "With signing not required, a signed request is still verified: a good signature is answered with a signed response, a bad one fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.4.1.1, 3.3.5.2.4)",
                    ComplianceCase.Ids("FEAT.SIGNING.OPTIONAL"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceRequest unsigned = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        unsigned.Sign = false;
                        ComplianceMessage plain = await tree.Connection.ReceiveResponseAsync(await tree.Connection.SendAsync(unsigned, token).ConfigureAwait(false), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, plain, "Unsigned ECHO when signing is not required");
                        ComplianceRequest signedRequest = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        signedRequest.Sign = true;
                        ComplianceMessage signedResponse = await tree.Connection.ReceiveResponseAsync(await tree.Connection.SendAsync(signedRequest, token).ConfigureAwait(false), token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, signedResponse, "Signed ECHO when signing is not required");
                        TestAssertions.True(signedResponse.Header.IsSigned, "The response to a signed request is signed.");
                        TestAssertions.Equal(true, signedResponse.SignatureValid, "The response signature verifies.");
                        ComplianceRequest corrupt = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        corrupt.Sign = true;
                        corrupt.CorruptSignature = true;
                        await ExpectAccessDeniedOrDisconnectAsync(tree, corrupt, "A corrupted signature when signing is optional", token).ConfigureAwait(false);
                    }),
                ComplianceCase.Create(dialect, "Signing.UnknownSession", "A signed request for a SessionId the connection does not hold fails with STATUS_USER_SESSION_DELETED ([MS-SMB2] 3.3.5.2.4)",
                    ComplianceCase.Ids("STATUS.SIGNING.USER_SESSION_DELETED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                        ComplianceSession fake = new ComplianceSession
                        {
                            SessionId = tree.Session.SessionId + 0x1000,
                            SessionKey = tree.Session.SessionKey,
                            SigningKey = tree.Session.SigningKey,
                            SigningAlgorithm = tree.Session.SigningAlgorithm
                        };
                        tree.Connection.AddSession(fake);
                        tree.Connection.AddSession(tree.Session);
                        ComplianceRequest request = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        request.SessionId = fake.SessionId;
                        request.Sign = true;
                        request.Encrypt = false;
                        await ComplianceFixtures.ExpectErrorAsync(tree.Connection, request, NtStatus.UserSessionDeleted, dialect, "A signed request for an unknown session", token).ConfigureAwait(false);
                    })
            };

            if (ComplianceDialects.IsSmb3(dialect))
            {
                cases.Add(ComplianceCase.Create(dialect, "Encryption.SessionEncrypted", "With encryption required, SESSION_SETUP sets SMB2_SESSION_FLAG_ENCRYPT_DATA and responses to encrypted requests are encrypted with " + (dialect == SmbDialect.Smb311 ? "the negotiated cipher" : "AES-128-CCM") + " ([MS-SMB2] 3.1.4.3, 3.3.4.1.4, 3.3.5.5.3)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION", "FEAT.ENCRYPTION.CIPHER"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        TestAssertions.Equal(SessionFlagEncryptData, (ushort)(tree.Session.SessionFlags & SessionFlagEncryptData), "SessionFlags has SMB2_SESSION_FLAG_ENCRYPT_DATA.");
                        TestAssertions.True(tree.Session.ClientToServerKey != null, "Encryption keys are derived.");
                        ComplianceMessage response = await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "Encrypted ECHO", token).ConfigureAwait(false);
                        TestAssertions.True(response.WasEncrypted, "The response arrives in an SMB2 TRANSFORM_HEADER.");

                        if (dialect == SmbDialect.Smb311)
                        {
                            TestAssertions.True(tree.Connection.NegotiatedCipher.HasValue, "The server answered the SMB2_ENCRYPTION_CAPABILITIES context.");
                        }
                        else
                        {
                            TestAssertions.Equal(SmbCipherAlgorithmId.Aes128Ccm, tree.Session.Cipher, "SMB 3.0 and 3.0.2 use AES-128-CCM ([MS-SMB2] 3.1.4.3).");
                        }
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Encryption.UnencryptedRejected", "On a session with Session.EncryptData, an unencrypted request fails with STATUS_ACCESS_DENIED ([MS-SMB2] 3.3.5.2.9)",
                    ComplianceCase.Ids("STATUS.ENCRYPTION.ACCESS_DENIED"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        ComplianceRequest request = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
                        request.Encrypt = false;
                        request.Sign = true;
                        await ExpectAccessDeniedOrDisconnectAsync(tree, request, "An unencrypted request on an encrypted session", token).ConfigureAwait(false);
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Encryption.BadTagDisconnects", "An encrypted message whose authentication tag does not verify is answered by disconnecting ([MS-SMB2] 3.3.5.2.1.1)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION.DECRYPT_FAILURE"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        byte[] packet = await EncryptedEchoAsync(tree, tree.Session.SessionId, token).ConfigureAwait(false);
                        packet[TransformHeaderSize + 10] ^= 0x5A;
                        await tree.Connection.SendFrameAsync(packet, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Encryption.UnknownSessionDisconnects", "An SMB2 TRANSFORM_HEADER naming a SessionId the connection does not hold is answered by disconnecting ([MS-SMB2] 3.3.5.2.1.1)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION.UNKNOWN_SESSION"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        byte[] packet = await EncryptedEchoAsync(tree, tree.Session.SessionId + 0x1000, token).ConfigureAwait(false);
                        await tree.Connection.SendFrameAsync(packet, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }));
                cases.Add(ComplianceCase.Create(dialect, "Encryption.BadFlagsDisconnects", "An SMB2 TRANSFORM_HEADER whose Flags/EncryptionAlgorithm is not 0x0001 is answered by disconnecting ([MS-SMB2] 2.2.41, 3.3.5.2.1.1)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION.BAD_FLAGS"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        byte[] packet = await EncryptedEchoAsync(tree, tree.Session.SessionId, token).ConfigureAwait(false);
                        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(42, 2), 0x0002);
                        await tree.Connection.SendFrameAsync(packet, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }));
            }
            else
            {
                cases.Add(ComplianceCase.Create(dialect, "Encryption.NotOn2x", "On " + ComplianceDialects.Name(dialect) + " encryption is not available: SMB2_SESSION_FLAG_ENCRYPT_DATA is never set even when the server requires SMB 3.x encryption, and an SMB2 TRANSFORM_HEADER is answered by disconnecting ([MS-SMB2] 3.3.5.2, 3.3.5.2.1.1, 3.3.5.5.3)",
                    ComplianceCase.Ids("FEAT.ENCRYPTION.NOT_ON_2X"),
                    async token =>
                    {
                        await using ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token, options => options.RequireEncryptionForSmb3 = true).ConfigureAwait(false);
                        TestAssertions.Equal(0, tree.Session.SessionFlags & SessionFlagEncryptData, "SMB2_SESSION_FLAG_ENCRYPT_DATA is clear.");
                        await ComplianceFixtures.ExpectSuccessAsync(tree, Smb2Command.Echo, ComplianceRequests.Empty4(), 4, "ECHO without encryption", token).ConfigureAwait(false);
                        byte[] key = new byte[16];
                        RandomNumberGenerator.Fill(key);
                        byte[] packet = await EncryptedEchoAsync(tree, tree.Session.SessionId, token, key).ConfigureAwait(false);
                        await tree.Connection.SendFrameAsync(packet, token).ConfigureAwait(false);
                        TestAssertions.True(await tree.Connection.WaitForDisconnectAsync(token).ConfigureAwait(false), "The server disconnects.");
                    }));
            }

            if (dialect == SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "Preauth.FinalSessionSetupSigned", "The final SESSION_SETUP response is signed with the key derived from the preauthentication integrity hash ([MS-SMB2] 3.2.5.3.1, 3.3.5.5.3)",
                    ComplianceCase.Ids("FEAT.PREAUTH_INTEGRITY"),
                    async token =>
                    {
                        await using ComplianceServer server = await ComplianceServer.StartAsync(null, token).ConfigureAwait(false);
                        await using ComplianceConnection connection = await server.ConnectAsync(token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false), "NEGOTIATE");
                        TestAssertions.True(connection.ConnectionPreauth != null, "The negotiate exchange starts the preauthentication hash.");
                        ComplianceSessionSetupOutcome outcome = await ComplianceSteps.SessionSetupAsync(connection, token).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, outcome.Final, "SESSION_SETUP");
                        TestAssertions.True(outcome.Final.Header.IsSigned, "The final SESSION_SETUP response is signed.");
                        TestAssertions.Equal(true, outcome.FinalSignatureValid, "The signature verifies with the SMB 3.1.1 key derived from Session.PreauthIntegrityHashValue.");
                    }));
            }

            return cases;
        }

        private static string SigningAlgorithmName(SmbDialect dialect)
        {
            switch (dialect)
            {
                case SmbDialect.Smb2002:
                case SmbDialect.Smb21:
                    return "HMAC-SHA256";
                case SmbDialect.Smb311:
                    return "the negotiated signing algorithm";
                default:
                    return "AES-128-CMAC";
            }
        }

        private static async Task ExpectAccessDeniedOrDisconnectAsync(ComplianceTreeContext tree, ComplianceRequest request, string because, CancellationToken token)
        {
            ulong messageId = await tree.Connection.SendAsync(request, token).ConfigureAwait(false);
            ComplianceMessage response = await tree.Connection.ReceiveResponseAsync(messageId, token).ConfigureAwait(false);
            ComplianceAssert.Error(NtStatus.AccessDenied, response, tree.Dialect, because);
        }

        /// <summary>
        /// An ECHO at the next MessageId, wrapped in an SMB2 TRANSFORM_HEADER for <paramref name="sessionId" />. The
        /// plaintext comes from sending one real ECHO, so the header layout is the harness's own.
        /// </summary>
        private static async Task<byte[]> EncryptedEchoAsync(ComplianceTreeContext tree, ulong sessionId, CancellationToken token, byte[]? key = null)
        {
            ComplianceRequest template = tree.Request(Smb2Command.Echo, ComplianceRequests.Empty4());
            template.Encrypt = key == null ? (bool?)null : false;
            ComplianceMessage reply = await tree.Connection.ReceiveResponseAsync(await tree.Connection.SendAsync(template, token).ConfigureAwait(false), token).ConfigureAwait(false);
            ComplianceAssert.Status(NtStatus.Success, reply, "Setup: ECHO");
            byte[] message = (byte[])tree.Connection.LastSentMessages[0].Clone();
            ulong messageId = tree.Connection.NextMessageId;
            tree.Connection.NextMessageId = messageId + 1;
            BinaryPrimitives.WriteUInt64LittleEndian(message.AsSpan(24, 8), messageId);
            BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(16, 4), BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(16, 4)) & ~ComplianceHeader.FlagSigned);
            Array.Clear(message, 48, 16);
            return Smb3MessageTransform.EncryptPacket(message, sessionId, key ?? tree.Session.ClientToServerKey!, key == null ? tree.Session.Cipher : SmbCipherAlgorithmId.Aes128Ccm);
        }
    }
}
