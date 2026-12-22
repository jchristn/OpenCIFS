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
    /// Builds the client compliance cases of one dialect suite (see <see cref="ComplianceClientCases" />).
    /// </summary>
    internal static class ComplianceClientCaseSet
    {
        private static readonly TimeSpan EndToEndTimeout = TimeSpan.FromMinutes(2);

        /// <summary>
        /// Wire checks on the traffic of the signed and (on 3.x) encrypted workload against the in-process server.
        /// </summary>
        internal static void AddWireCases(List<TestCaseDescriptor> cases, SmbDialect dialect)
        {
            AddWire(cases, dialect, "ClientNegotiateDialects", "client NEGOTIATE offers exactly the pinned dialect", "CLIENT.NEGOTIATE.DIALECTS", ComplianceClientWireChecks.NegotiateDialects);
            AddWire(cases, dialect, "ClientNegotiateSecurityMode", "client NEGOTIATE SecurityMode requires signing", "CLIENT.NEGOTIATE.SECURITY_MODE", ComplianceClientWireChecks.NegotiateSecurityMode);
            AddWire(cases, dialect, "ClientNegotiateCapabilities", "client NEGOTIATE Capabilities fit the dialect", "CLIENT.NEGOTIATE.CAPABILITIES", ComplianceClientWireChecks.NegotiateCapabilities);

            if (dialect >= SmbDialect.Smb21)
            {
                AddWire(cases, dialect, "ClientNegotiateClientGuid", "client NEGOTIATE ClientGuid is non-zero", "CLIENT.NEGOTIATE.CLIENT_GUID", ComplianceClientWireChecks.NegotiateClientGuid);
            }

            if (dialect == SmbDialect.Smb311)
            {
                AddWire(cases, dialect, "ClientNegotiateContexts", "client NEGOTIATE carries preauth, encryption and signing contexts", "CLIENT.NEGOTIATE.CONTEXTS", ComplianceClientWireChecks.NegotiateContexts);
            }
            else
            {
                AddWire(cases, dialect, "ClientNegotiateNoContexts", "client NEGOTIATE has ClientStartTime 0 and no contexts", "CLIENT.NEGOTIATE.NO_CONTEXTS", ComplianceClientWireChecks.NegotiateClientStartTime);
            }

            AddWire(cases, dialect, "ClientCreditCharge", "client CreditCharge per request", "CLIENT.HEADER.CREDIT_CHARGE", ComplianceClientWireChecks.CreditCharge);
            AddWire(cases, dialect, "ClientMessageIds", "client MessageIds are sequential, unique and inside the credit window", "CLIENT.HEADER.MESSAGE_ID", ComplianceClientWireChecks.MessageIds);
            AddWire(cases, dialect, "ClientCreditRequest", "client CreditRequest covers each request", "CLIENT.HEADER.CREDIT_REQUEST", ComplianceClientWireChecks.CreditRequest);
            AddWire(cases, dialect, "ClientSessionAndTreeIds", "client SessionId and TreeId on every request", "CLIENT.HEADER.SESSION_TREE_ID", ComplianceClientWireChecks.SessionAndTreeIds);
            AddWire(cases, dialect, "ClientSignedRequests", "client signs every request after SESSION_SETUP with a valid signature", "CLIENT.SIGNING.REQUESTS", ComplianceClientWireChecks.SignedRequests);
            AddWire(cases, dialect, "ClientRelatedCompounds", "client related compounds are aligned, flagged and use the related FileId", "CLIENT.COMPOUND.RELATED", ComplianceClientWireChecks.RelatedCompounds);
            AddWire(cases, dialect, "ClientCancel", "client CANCEL reuses the MessageId and AsyncId", "CLIENT.CANCEL", ComplianceClientWireChecks.Cancel);
            AddWire(cases, dialect, "ClientValidateNegotiate", dialect == SmbDialect.Smb30 || dialect == SmbDialect.Smb302 ? "client sends a signed VALIDATE_NEGOTIATE_INFO" : "client sends no VALIDATE_NEGOTIATE_INFO", "CLIENT.VALIDATE_NEGOTIATE", ComplianceClientWireChecks.ValidateNegotiate);
            AddWire(cases, dialect, "ClientLeaseContexts", "client lease create contexts fit the dialect", "CLIENT.LEASE.CONTEXT", ComplianceClientWireChecks.LeaseContexts);
            AddWire(cases, dialect, "ClientDurableContexts", "client durable create contexts fit the dialect", "CLIENT.DURABLE.CONTEXT", ComplianceClientWireChecks.DurableContexts);
            AddWire(cases, dialect, "ClientSignedWorkload", "client workload against a signing-required server", "CLIENT.E2E.SIGNING_REQUIRED", capture => { });

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(ComplianceCase.Create(
                    dialect,
                    "ClientEncryptedRequests",
                    "client encrypts every request of an encryption-required session",
                    ComplianceCase.Ids("CLIENT.ENCRYPTION.REQUESTS", "CLIENT.E2E.ENCRYPTION_REQUIRED"),
                    async token =>
                    {
                        ComplianceClientCapture capture = await ComplianceClientCaptures.GetAsync(dialect, ComplianceClientLane.InProcessEncrypted).ConfigureAwait(false);
                        ComplianceClientWireChecks.NegotiateDialects(capture);
                        ComplianceClientWireChecks.NegotiateCapabilities(capture);
                        ComplianceClientWireChecks.EncryptedRequests(capture);
                        ComplianceClientWireChecks.MessageIds(capture);
                        ComplianceClientWireChecks.CreditCharge(capture);
                        ComplianceClientWireChecks.RelatedCompounds(capture);
                        ComplianceClientWireChecks.Cancel(capture);
                        ComplianceClientWireChecks.ValidateNegotiate(capture);
                    }));
            }
        }

        /// <summary>
        /// Responses from a scripted server that [MS-SMB2] 3.2.5 says the client must reject or handle.
        /// </summary>
        internal static void AddResponseCases(List<TestCaseDescriptor> cases, SmbDialect dialect)
        {
            cases.Add(ComplianceCase.Create(dialect, "ClientRejectsDialectNotOffered", "client rejects a dialect it did not offer", ComplianceCase.Ids("CLIENT.RESPONSE.DIALECT_NOT_OFFERED"), token => ComplianceClientResponseScenarios.DialectNotOfferedAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDiscardsUnsignedResponse", "client discards an unsigned response on a signed session", ComplianceCase.Ids("CLIENT.RESPONSE.UNSIGNED"), token => ComplianceClientResponseScenarios.BadSignatureAsync(dialect, unsigned: true, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDiscardsBadSignature", "client discards a response with a bad signature", ComplianceCase.Ids("CLIENT.RESPONSE.BAD_SIGNATURE"), token => ComplianceClientResponseScenarios.BadSignatureAsync(dialect, unsigned: false, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientHandlesPendingThenFinal", "client completes a request after STATUS_PENDING then the final response", ComplianceCase.Ids("CLIENT.RESPONSE.PENDING"), token => ComplianceClientResponseScenarios.PendingThenFinalAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientAcceptsZeroCreditGrant", "client accepts responses granting 0 credits", ComplianceCase.Ids("CLIENT.RESPONSE.ZERO_CREDITS"), token => ComplianceClientResponseScenarios.ZeroCreditGrantAsync(dialect, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientReturnsErrorBodyStatus", "client returns the status of an ERROR response", ComplianceCase.Ids("CLIENT.RESPONSE.ERROR_BODY"), token => ComplianceClientResponseScenarios.ErrorResponseAsync(dialect, token)));

            if (dialect == SmbDialect.Smb311)
            {
                cases.Add(ComplianceCase.Create(dialect, "ClientRejectsMissingPreauthContext", "client rejects a NEGOTIATE response without a preauth context", ComplianceCase.Ids("CLIENT.RESPONSE.PREAUTH_CONTEXT"), token => ComplianceClientResponseScenarios.PreauthContextAsync(duplicate: false, token)));
                cases.Add(ComplianceCase.Create(dialect, "ClientRejectsDuplicatePreauthContext", "client rejects a NEGOTIATE response with two preauth contexts", ComplianceCase.Ids("CLIENT.RESPONSE.PREAUTH_CONTEXT"), token => ComplianceClientResponseScenarios.PreauthContextAsync(duplicate: true, token)));
                cases.Add(ComplianceCase.Create(dialect, "ClientHandlesCipherZero", "client runs unencrypted when the server selects cipher 0", ComplianceCase.Ids("CLIENT.RESPONSE.CIPHER_ZERO"), token => ComplianceClientResponseScenarios.CipherNoneAsync(token)));
                cases.Add(ComplianceCase.Create(dialect, "ClientRejectsUnsignedFinalSessionSetup", "client rejects an unsigned final SESSION_SETUP response", ComplianceCase.Ids("CLIENT.RESPONSE.UNSIGNED_SESSION_SETUP"), token => ComplianceClientResponseScenarios.UnsignedFinalSessionSetupAsync(token)));
            }
        }

        /// <summary>
        /// Two-client and reconnect scenarios against the in-process server.
        /// </summary>
        internal static void AddEndToEndCases(List<TestCaseDescriptor> cases, SmbDialect dialect)
        {
            cases.Add(ComplianceCase.Create(dialect, "ClientOplockBreak", "client acknowledges an oplock break", ComplianceCase.Ids("CLIENT.E2E.OPLOCK_BREAK"), token => InProcessAsync(dialect, ComplianceClientEndToEnd.OplockBreakAsync, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientChangeNotify", "client receives a change notification", ComplianceCase.Ids("CLIENT.E2E.CHANGE_NOTIFY"), token => InProcessAsync(dialect, ComplianceClientEndToEnd.ChangeNotifyAsync, token)));
            cases.Add(ComplianceCase.Create(dialect, "ClientDurableReconnect", "client reopens a durable handle after losing the transport", ComplianceCase.Ids("CLIENT.E2E.DURABLE_RECONNECT"), token => InProcessAsync(dialect, ComplianceClientEndToEnd.DurableReconnectAsync, token)));

            if (dialect == SmbDialect.Smb21)
            {
                // The in-process server of this branch grants SMB2_CREATE_REQUEST_LEASE only; the 3.x lease (V2) break
                // runs against Samba below.
                cases.Add(ComplianceCase.Create(dialect, "ClientLeaseBreak", "client acknowledges a lease break", ComplianceCase.Ids("CLIENT.E2E.LEASE_BREAK"), token => InProcessAsync(dialect, ComplianceClientEndToEnd.LeaseBreakAsync, token)));
            }
        }

        /// <summary>
        /// The same wire checks and scenarios against Samba smbd in Docker, pinned to the dialect. Tagged
        /// <c>docker</c>; skipped with the reason when Docker is unavailable or OPENCIFS_SKIP_DOCKER=1.
        /// </summary>
        internal static void AddSambaCases(List<TestCaseDescriptor> cases, SmbDialect dialect)
        {
            string? skipReason = ComplianceClientSambaPeer.SkipReason;
            List<string> wireIds = new List<string>
            {
                "CLIENT.E2E.SAMBA",
                "CLIENT.NEGOTIATE.DIALECTS",
                "CLIENT.NEGOTIATE.SECURITY_MODE",
                "CLIENT.NEGOTIATE.CAPABILITIES",
                "CLIENT.HEADER.CREDIT_CHARGE",
                "CLIENT.HEADER.MESSAGE_ID",
                "CLIENT.HEADER.CREDIT_REQUEST",
                "CLIENT.HEADER.SESSION_TREE_ID",
                "CLIENT.SIGNING.REQUESTS",
                "CLIENT.COMPOUND.RELATED",
                "CLIENT.CANCEL",
                "CLIENT.VALIDATE_NEGOTIATE",
                "CLIENT.LEASE.CONTEXT",
                "CLIENT.DURABLE.CONTEXT"
            };
            cases.Add(Docker(dialect, "ClientSambaSignedWire", "client wire checks against Samba (signing required)", wireIds, skipReason, async token =>
            {
                ComplianceClientCapture capture = await ComplianceClientCaptures.GetAsync(dialect, ComplianceClientLane.SambaSigned).ConfigureAwait(false);
                ComplianceClientWireChecks.NegotiateDialects(capture);
                ComplianceClientWireChecks.NegotiateSecurityMode(capture);
                ComplianceClientWireChecks.NegotiateCapabilities(capture);
                ComplianceClientWireChecks.CreditCharge(capture);
                ComplianceClientWireChecks.MessageIds(capture);
                ComplianceClientWireChecks.CreditRequest(capture);
                ComplianceClientWireChecks.SessionAndTreeIds(capture);
                ComplianceClientWireChecks.SignedRequests(capture);
                ComplianceClientWireChecks.RelatedCompounds(capture);
                ComplianceClientWireChecks.Cancel(capture);
                ComplianceClientWireChecks.ValidateNegotiate(capture);
                ComplianceClientWireChecks.LeaseContexts(capture);
                ComplianceClientWireChecks.DurableContexts(capture);
            }));

            if (dialect >= SmbDialect.Smb30)
            {
                cases.Add(Docker(dialect, "ClientSambaEncrypted", "client workload and encryption checks against Samba (smb encrypt = required)", new List<string> { "CLIENT.E2E.SAMBA_ENCRYPTED", "CLIENT.ENCRYPTION.REQUESTS" }, skipReason, async token =>
                {
                    ComplianceClientCapture capture = await ComplianceClientCaptures.GetAsync(dialect, ComplianceClientLane.SambaEncrypted).ConfigureAwait(false);
                    ComplianceClientWireChecks.NegotiateDialects(capture);
                    ComplianceClientWireChecks.EncryptedRequests(capture);
                    ComplianceClientWireChecks.MessageIds(capture);
                    ComplianceClientWireChecks.Cancel(capture);
                }));
            }

            List<string> scenarioIds = new List<string> { "CLIENT.E2E.SAMBA", "CLIENT.E2E.OPLOCK_BREAK", "CLIENT.E2E.CHANGE_NOTIFY", "CLIENT.E2E.DURABLE_RECONNECT" };

            if (dialect >= SmbDialect.Smb21)
            {
                scenarioIds.Add("CLIENT.E2E.LEASE_BREAK");
            }

            cases.Add(Docker(dialect, "ClientSambaScenarios", "client oplock and lease breaks, change notify and durable reconnect against Samba", scenarioIds, skipReason, async token =>
            {
                using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(EndToEndTimeout);
                await using ComplianceClientSambaPeer samba = await ComplianceClientSambaPeer.StartAsync(dialect, encrypt: false, timeout.Token).ConfigureAwait(false);

                try
                {
                    await ComplianceClientEndToEnd.OplockBreakAsync(dialect, samba.Port, ComplianceClientSambaPeer.ShareName, timeout.Token).ConfigureAwait(false);
                    await ComplianceClientEndToEnd.ChangeNotifyAsync(dialect, samba.Port, ComplianceClientSambaPeer.ShareName, timeout.Token).ConfigureAwait(false);
                    await ComplianceClientEndToEnd.DurableReconnectAsync(dialect, samba.Port, ComplianceClientSambaPeer.ShareName, timeout.Token).ConfigureAwait(false);

                    if (dialect >= SmbDialect.Smb21)
                    {
                        await ComplianceClientEndToEnd.LeaseBreakAsync(dialect, samba.Port, ComplianceClientSambaPeer.ShareName, timeout.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception exception) when (!(exception is OperationCanceledException))
                {
                    string logs = await samba.LogsAsync(CancellationToken.None).ConfigureAwait(false);
                    throw new ComplianceWireException("Samba scenario failed: " + exception.GetType().Name + ": " + exception.Message + Environment.NewLine + "smbd:" + Environment.NewLine + logs, exception);
                }
            }));
        }

        private static void AddWire(List<TestCaseDescriptor> cases, SmbDialect dialect, string caseId, string displayName, string catalogId, Action<ComplianceClientCapture> check)
        {
            cases.Add(ComplianceCase.Create(
                dialect,
                caseId,
                displayName,
                ComplianceCase.Ids(catalogId),
                async token =>
                {
                    ComplianceClientCapture capture = await ComplianceClientCaptures.GetAsync(dialect, ComplianceClientLane.InProcessSigned).ConfigureAwait(false);
                    check(capture);
                }));
        }

        private static async Task InProcessAsync(SmbDialect dialect, Func<SmbDialect, int, string, CancellationToken, Task> scenario, CancellationToken token)
        {
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(EndToEndTimeout);
            await using ComplianceServer server = await ComplianceServer.StartAsync(options => options.RequireSigning = true, timeout.Token).ConfigureAwait(false);

            try
            {
                await scenario(dialect, server.Port, ComplianceServer.ShareName, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception exception) when (!(exception is OperationCanceledException))
            {
                throw new ComplianceWireException(exception.GetType().Name + ": " + exception.Message + Environment.NewLine + "server:" + Environment.NewLine + server.Diagnostics, exception);
            }
        }

        private static TestCaseDescriptor Docker(SmbDialect dialect, string caseId, string displayName, List<string> catalogIds, string? skipReason, Func<CancellationToken, Task> body)
        {
            List<string> tags = new List<string> { ComplianceCase.ComplianceTag, ComplianceClientSupport.DockerTag };

            foreach (string id in catalogIds)
            {
                tags.Add("catalog:" + id);
            }

            return new TestCaseDescriptor(
                suiteId: ComplianceDialects.SuiteId(dialect),
                caseId: caseId,
                displayName: ComplianceDialects.Name(dialect) + ": " + displayName,
                executeAsync: body,
                tags: tags,
                skipReason: skipReason);
        }
    }
}
