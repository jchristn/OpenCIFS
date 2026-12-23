namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Formats.Asn1;
    using System.IO;
    using System.IO.Enumeration;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;
    using SystemFileAttributes = System.IO.FileAttributes;

    /// <summary>
    /// In-memory server host for SMB 2.0.2 through SMB 3.1.1 negotiate, session, tree, and file-I/O processing.
    /// </summary>
    /// <remarks>
    /// One host serves one connection. Thread safety: requests of different sessions, trees, and opens may be
    /// processed concurrently; requests on one open run one at a time through the open's gate, and NEGOTIATE and
    /// SESSION_SETUP of a connection must not overlap (<see cref="OpenCifsDirectTcpServer" /> runs them one at a time).
    /// Message identifiers, the credit window, and pending requests are guarded by a connection lock
    /// ([MS-SMB2] 3.3.1.1, 3.3.5.2.3). State shared with the other connections of the instance (sessions for
    /// reconnects, leases, durable opens) lives in <see cref="OpenCifsServerSharedState" />; share modes, byte-range
    /// locks, oplocks, and leases live in its <see cref="IOpenCifsSharedStateStore" />.
    /// </remarks>
    public sealed partial class OpenCifsServerHost
    {
        // [MS-SMB2] 3.3.1.10: Open.LockSequenceArray has 64 entries, indexed 1 to 64.
        private const int MaximumLockSequenceIndex = 64;

        private const int Smb2HeaderSignatureOffset = 48;
        private const int Smb2HeaderLength = 64;
        private const uint Smb2ProtocolIdentifier = 0x424D53FEU;
        private const int Smb2HeaderSignatureLength = 16;
        private const uint GenericRead = 0x80000000U;
        private const uint GenericWrite = 0x40000000U;
        private const uint GenericExecute = 0x20000000U;
        private const uint GenericAll = 0x10000000U;
        private const uint MaximumAllowed = 0x02000000U;
        private const uint DeleteAccess = 0x00010000U;
        private const uint FileReadData = 0x00000001U;
        private const uint FileWriteData = 0x00000002U;
        private const uint FileAppendData = 0x00000004U;
        private const uint Synchronize = 0x00100000U;
        private const uint FileExecute = 0x00000020U;

        // [MS-FSA] 2.1.5.1 Open.Mode: FILE_WRITE_THROUGH, FILE_SEQUENTIAL_ONLY, FILE_NO_INTERMEDIATE_BUFFERING,
        // FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT and FILE_DELETE_ON_CLOSE.
        private const uint OpenModeMask = 0x0000103EU;
        private const uint FileReadAttributes = 0x00000080U;
        private const uint FileWriteAttributes = 0x00000100U;
        private const uint FileShareRead = 0x00000001U;
        private const uint FileShareWrite = 0x00000002U;
        private const uint FileShareDelete = 0x00000004U;
        private const uint ImplementedMaxTransactSize = 65536;
        private const uint ImplementedMaxReadWriteSize = Smb2CreditChargeHelper.ImplementedLargeReadWriteSize;
        private const ulong WildcardIoctlFileId = UInt64.MaxValue;
        private const ulong StickyDisableFileTimeDirective = UInt64.MaxValue;
        private const ulong StickyEnableFileTimeDirective = UInt64.MaxValue - 1;
        private const uint DefaultDurableHandleTimeoutMs = 300000;
        private const string IpcShareName = "IPC$";

        private readonly OpenCifsServerStaticCredentialResolver _RegisteredAccounts = new OpenCifsServerStaticCredentialResolver();
        private readonly List<string> _RegisteredAccountDomains = new List<string>();
        private readonly AsyncLocal<RequestContext?> _RequestContext = new AsyncLocal<RequestContext?>();
        private readonly object _ConnectionSync = new object();
        private readonly Dictionary<ulong, InFlightRequest> _InFlightRequests = new Dictionary<ulong, InFlightRequest>();
        private int _AsyncOperationCount;
        private readonly SemaphoreSlim _SetupGate = new SemaphoreSlim(1, 1);
        private readonly HashSet<ulong> _AvailableMessageIds = new HashSet<ulong>();
        private readonly CreditState _Credits = new CreditState();
        private readonly Dictionary<ulong, RequestState> _PendingRequests = new Dictionary<ulong, RequestState>();
        private readonly ConcurrentDictionary<ulong, PendingChangeNotifySubscription> _PendingChangeNotifySubscriptions = new ConcurrentDictionary<ulong, PendingChangeNotifySubscription>();
        private const int MaxBufferedChangeNotifyBytes = 65536;
        private readonly ConcurrentDictionary<ulong, ChangeNotifyWatch> _ChangeNotifyWatches = new ConcurrentDictionary<ulong, ChangeNotifyWatch>();
        private readonly ConcurrentQueue<OpenCifsServerAsyncResponse> _ReadyAsyncResponses = new ConcurrentQueue<OpenCifsServerAsyncResponse>();
        private readonly Dictionary<string, RegisteredShareRecord> _RegisteredShares = new Dictionary<string, RegisteredShareRecord>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, OpenCifsServerNamedPipeEndpoint> _NamedPipeEndpoints = new Dictionary<string, OpenCifsServerNamedPipeEndpoint>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<OpenCifsServerDfsReferral>> _DfsReferralsByShare = new Dictionary<string, List<OpenCifsServerDfsReferral>>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<ulong, ServerSessionRecord> _Sessions = new ConcurrentDictionary<ulong, ServerSessionRecord>();
        private readonly ConcurrentDictionary<ulong, byte[]> _RetainedResponseSigningKeys = new ConcurrentDictionary<ulong, byte[]>();
        private readonly ConcurrentDictionary<ulong, SigningAlgorithmId> _BindingSigningAlgorithms = new ConcurrentDictionary<ulong, SigningAlgorithmId>();
        private readonly ConcurrentDictionary<ulong, byte[]> _RetainedResponseEncryptionKeys = new ConcurrentDictionary<ulong, byte[]>();
        private readonly OpenCifsServerSharedState _SharedState;
        private readonly SemaphoreSlim _AsyncResponseSignal = new SemaphoreSlim(0);
        private readonly Guid _HostId = Guid.NewGuid();
        private Guid _NegotiatedClientGuid = Guid.Empty;
        private Smb2GlobalCapabilities _NegotiatedClientCapabilities = Smb2GlobalCapabilities.None;
        private Smb2SecurityMode _NegotiatedClientSecurityMode = Smb2SecurityMode.SigningEnabled;
        private Smb2SecurityMode _NegotiatedServerSecurityMode = Smb2SecurityMode.SigningEnabled;
        private Smb2GlobalCapabilities _NegotiatedServerCapabilities = Smb2GlobalCapabilities.None;
        private SmbDialect[] _NegotiatedClientDialects = Array.Empty<SmbDialect>();
        private SmbDialect? _NegotiatedDialect;
        private PreauthIntegrityHashAccumulator? _PreauthHashAccumulator;
        private SmbCipherAlgorithmId _NegotiatedCipher = SmbCipherAlgorithmId.Aes128Ccm;
        private SmbCipherAlgorithmId? _Smb311Cipher;
        private SigningAlgorithmId _NegotiatedSigningAlgorithm = SigningAlgorithmId.HmacSha256;
        private string? _ReceivedClientNetname;
        private bool _Smb2NegotiateCompleted;
        private int _SessionAuthenticated;
        private bool _Smb1WildcardNegotiated;
        private const byte SessionSetupFlagBinding = 0x01;
        private ulong _NextMessageIdToGrant = 1;
        private int _NextTreeId;
        private ulong _NextAsyncId = 1;
        private long _NextChangeNotifySequenceId;

        /// <summary>
        /// Initialize a server host.
        /// </summary>
        /// <param name="options">Server options.</param>
        /// <param name="sharedState">Optional shared server-wide state for multi-connection direct-TCP hosts.</param>
        public OpenCifsServerHost(OpenCifsServerOptions options, OpenCifsServerSharedState? sharedState = null)
        {
            Options = options ?? throw new ArgumentNullException(nameof(options), "Options cannot be null.");
            Options.Validate();
            _SharedState = sharedState ?? new OpenCifsServerSharedState();

            ServerGuid = _SharedState.ServerGuid;
            _AvailableMessageIds.Add(0);
            _Credits.Grant(1);
            _SharedState.RegisterHost(this);
        }

        /// <summary>
        /// Server options.
        /// </summary>
        public OpenCifsServerOptions Options { get; }

        /// <summary>
        /// Server GUID advertised during negotiation.
        /// </summary>
        public Guid ServerGuid { get; }

        /// <summary>
        /// Currently available SMB2 request credits on the active connection model.
        /// </summary>
        public int AvailableCredits
        {
            get
            {
                return _Credits.AvailableCredits;
            }
        }

        internal Guid HostId => _HostId;

        // Telemetry gauge sources; read from concurrent collections, so the values are snapshots.
        internal long TelemetrySessionCount
        {
            get
            {
                return _Sessions.Count;
            }
        }

        internal long TelemetryTreeCount
        {
            get
            {
                long count = 0;

                foreach (ServerSessionRecord sessionRecord in _Sessions.Values)
                {
                    count += sessionRecord.Trees.Count;
                }

                return count;
            }
        }

        internal long TelemetryOpenCount
        {
            get
            {
                long count = 0;

                foreach (ServerSessionRecord sessionRecord in _Sessions.Values)
                {
                    count += sessionRecord.Opens.Count;
                }

                return count;
            }
        }

        internal long TelemetryPendingChangeNotifyCount
        {
            get
            {
                return _PendingChangeNotifySubscriptions.Count;
            }
        }

        internal long TelemetryQueuedAsyncResponseCount
        {
            get
            {
                return _ReadyAsyncResponses.Count;
            }
        }

        /// <summary>
        /// Register an in-memory account for the current host instance.
        /// </summary>
        /// <param name="account">Account definition.</param>
        public void RegisterAccount(OpenCifsServerAccount account)
        {
            if (account == null)
            {
                throw new ArgumentNullException(nameof(account), "Account cannot be null.");
            }

            if (!account.HasCredential)
            {
                throw new ArgumentException("The account '" + account.UserName + "' has neither a Password nor an NtHash.", nameof(account));
            }

            byte[] ntHash = account.NtHash;

            try
            {
                _RegisteredAccounts.AddUserNtHash(account.UserName, ntHash, account.UserDomain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ntHash);
            }

            _RegisteredAccountDomains.Add(account.UserDomain);
        }

        internal IReadOnlyList<OpenCifsServerCredentialRequest>? CollectSessionSetupCredentialRequests(Smb2CompoundPacket packet)
        {
            ArgumentNullException.ThrowIfNull(packet);

            if (Options.CredentialResolver == null)
            {
                return null;
            }

            List<OpenCifsServerCredentialRequest>? requests = null;

            try
            {
                for (int index = 0; index < packet.Entries.Count; index++)
                {
                    Smb2CompoundPacketEntry entry = packet.Entries[index];

                    if (entry.Header.Command != Smb2Command.SessionSetup || entry.Header.SessionId == 0)
                    {
                        continue;
                    }

                    Smb2SessionSetupRequest sessionSetupRequest = Smb2SessionSetupRequest.ReadFrom(
                        Smb2CompoundPayloadHelper.TrimRequestPayload(Smb2Command.SessionSetup, entry.Payload));

                    if (!TryExtractAuthenticateIdentity(sessionSetupRequest.SecurityBuffer, out string userName, out string userDomain, out string workstation) ||
                        userName.Length == 0 ||
                        _RegisteredAccounts.Resolve(userName, userDomain) != null)
                    {
                        continue;
                    }

                    requests ??= new List<OpenCifsServerCredentialRequest>();
                    requests.Add(new OpenCifsServerCredentialRequest(userName, userDomain, workstation));
                }
            }
            catch (ProtocolEncodingException)
            {
                return null;
            }
            catch (ProtocolValidationException)
            {
                return null;
            }
            catch (ArgumentException)
            {
                return null;
            }

            return requests;
        }

        /// <summary>
        /// Gate that runs NEGOTIATE and SESSION_SETUP of this connection one at a time.
        /// </summary>
        internal SemaphoreSlim SetupGate
        {
            get
            {
                return _SetupGate;
            }
        }

        internal async Task PrefetchSessionSetupCredentialsAsync(IReadOnlyList<OpenCifsServerCredentialRequest> requests, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(requests);
            IOpenCifsCredentialResolver? resolver = Options.CredentialResolver;

            if (resolver == null)
            {
                return;
            }

            List<OpenCifsServerCredentialLookup> lookups = new List<OpenCifsServerCredentialLookup>(requests.Count);

            for (int index = 0; index < requests.Count; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                OpenCifsServerCredentialRequest request = requests[index];

                try
                {
                    OpenCifsServerCredential? credential = await resolver.ResolveAsync(request, cancellationToken).ConfigureAwait(false);
                    lookups.Add(new OpenCifsServerCredentialLookup(credential, failed: false));
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    WriteDiagnostic("The credential resolver failed for '" + request.UserDomain + "\\" + request.UserName + "': " + exception.GetType().Name + ": " + exception.Message);
                    lookups.Add(new OpenCifsServerCredentialLookup(null, failed: true));
                }
            }

            // The lookups belong to the packet being dispatched (BeginPacket), never to the connection.
            RequestContext context = CurrentRequest;

            lock (context.PrefetchedCredentials)
            {
                for (int index = 0; index < requests.Count; index++)
                {
                    OpenCifsServerCredentialRequest request = requests[index];
                    context.PrefetchedCredentials[GetCredentialLookupKey(request.UserName, request.UserDomain, request.Workstation)] = lookups[index];
                }
            }
        }

        /// <summary>
        /// Start the per-packet context of the current asynchronous flow. The direct-TCP server calls it once per
        /// packet, before credential prefetch and dispatch, so concurrent packets never share signing, encryption, or
        /// credential state.
        /// </summary>
        internal void BeginPacket(bool allowAsync)
        {
            _RequestContext.Value = new RequestContext
            {
                AllowAsync = allowAsync,
                DeferredDirectoryBreaks = new OpenCifsServerDeferredDirectoryBreaks()
            };
        }

        /// <summary>
        /// Whether an SMB_COM_NEGOTIATE is processed: only while Connection.NegotiateDialect is 0xFFFF, before any
        /// SMB2 NEGOTIATE completed and before an SMB1 negotiate was answered ([MS-SMB2] 3.3.5.3).
        /// </summary>
        internal bool AcceptsSmb1Negotiate => !_Smb2NegotiateCompleted && !_Smb1WildcardNegotiated;

        /// <summary>
        /// Whether a SESSION_SETUP has completed on this connection at least once. The direct-TCP server uses it for
        /// <see cref="OpenCifsServerOptions.UnauthenticatedConnectionTimeout" /> and to allow full-size frames.
        /// </summary>
        internal bool HasAuthenticatedSession => Volatile.Read(ref _SessionAuthenticated) != 0;

        internal void MarkSmb1WildcardNegotiated()
        {
            // The SMB1 multi-protocol bridge answered "SMB 2.???" with the 0x02FF wildcard (Connection.NegotiateDialect
            // 0x02FF); the client follows with its own SMB2 NEGOTIATE ([MS-SMB2] 3.3.5.3.1), and anything else before it
            // disconnects ([MS-SMB2] 3.3.5.2.2).
            _Smb2NegotiateCompleted = false;
            _Smb1WildcardNegotiated = true;
        }

        internal void ClearPrefetchedCredentials()
        {
            RequestContext? context = _RequestContext.Value;

            if (context == null)
            {
                return;
            }

            lock (context.PrefetchedCredentials)
            {
                context.PrefetchedCredentials.Clear();
            }
        }

        private RequestContext CurrentRequest
        {
            get
            {
                RequestContext? context = _RequestContext.Value;

                if (context == null)
                {
                    context = new RequestContext();
                    _RequestContext.Value = context;
                }

                return context;
            }
        }

        private static bool TryExtractAuthenticateIdentity(ReadOnlyMemory<byte> securityBuffer, out string userName, out string userDomain, out string workstation)
        {
            userName = string.Empty;
            userDomain = string.Empty;
            workstation = string.Empty;
            byte[]? token = null;

            if (StartsWithNtlmSignature(securityBuffer))
            {
                token = securityBuffer.ToArray();
            }
            else
            {
                try
                {
                    token = SpnegoTokenCodec.DecodeNegTokenResp(securityBuffer).ResponseToken;
                }
                catch (ProtocolEncodingException)
                {
                    return false;
                }
            }

            if (token == null)
            {
                return false;
            }

            try
            {
                if (StartsWithNtlmSignature(token))
                {
                    NtlmAuthenticateMessage message = NtlmAuthenticateMessage.ReadFrom(token);
                    userName = message.UserName;
                    userDomain = message.DomainName;
                    workstation = message.Workstation;
                    return true;
                }

                OpenCifsNtlmAuthenticateToken legacyToken = OpenCifsNtlmAuthenticateToken.ReadFrom(token);
                userName = legacyToken.UserName;
                userDomain = legacyToken.UserDomain;
                return true;
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }
        }

        /// <summary>
        /// Get the identity of an authenticated session, for building a per-request caller context.
        /// </summary>
        /// <param name="sessionId">SMB2 session identifier.</param>
        /// <param name="identity">The identity when the session exists and is authenticated; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> when the session exists and is authenticated.</returns>
        /// <remarks>Not thread safe on its own: call it from request processing or while holding the host's state lock.</remarks>
        public bool TryGetSessionIdentity(ulong sessionId, out OpenCifsServerSessionIdentity? identity)
        {
            if (_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord.State.IsAuthenticated &&
                sessionRecord.Identity != null)
            {
                identity = sessionRecord.Identity;
                return true;
            }

            identity = null;
            return false;
        }

        /// <summary>
        /// Register a named-pipe endpoint under the implicit <c>IPC$</c> share.
        /// </summary>
        /// <param name="endpoint">Named-pipe endpoint definition.</param>
        public void RegisterNamedPipeEndpoint(OpenCifsServerNamedPipeEndpoint endpoint)
        {
            if (endpoint == null)
            {
                throw new ArgumentNullException(nameof(endpoint), "Endpoint cannot be null.");
            }

            if (_NamedPipeEndpoints.ContainsKey(endpoint.PipeName))
            {
                throw new OpenCifsServerConfigurationException("A named-pipe endpoint with the same name is already registered.");
            }

            _NamedPipeEndpoints.Add(endpoint.PipeName, endpoint);
        }

        /// <summary>
        /// Register a bounded DFS referral configuration.
        /// </summary>
        /// <param name="referral">DFS referral definition.</param>
        public void RegisterDfsReferral(OpenCifsServerDfsReferral referral)
        {
            if (referral == null)
            {
                throw new ArgumentNullException(nameof(referral), "Referral cannot be null.");
            }

            OpenCifsServerDfsReferral clonedReferral = referral.Clone();

            if (!_DfsReferralsByShare.TryGetValue(clonedReferral.NamespaceShareName, out List<OpenCifsServerDfsReferral>? referrals) || referrals == null)
            {
                referrals = new List<OpenCifsServerDfsReferral>();
                _DfsReferralsByShare.Add(clonedReferral.NamespaceShareName, referrals);
            }

            if (referrals.Exists(existing =>
                StringComparer.OrdinalIgnoreCase.Equals(NormalizeDfsRelativePath(existing.NamespacePath), NormalizeDfsRelativePath(clonedReferral.NamespacePath)) &&
                StringComparer.OrdinalIgnoreCase.Equals(existing.TargetServerName, clonedReferral.TargetServerName) &&
                StringComparer.OrdinalIgnoreCase.Equals(existing.TargetShareName, clonedReferral.TargetShareName) &&
                StringComparer.OrdinalIgnoreCase.Equals(NormalizeDfsRelativePath(existing.TargetPath), NormalizeDfsRelativePath(clonedReferral.TargetPath))))
            {
                throw new OpenCifsServerConfigurationException("An equivalent DFS referral is already registered.");
            }

            referrals.Add(clonedReferral);
        }

        /// <summary>
        /// Try to dequeue a final asynchronous SMB2 response emitted by a pending async request.
        /// </summary>
        /// <param name="response">Dequeued response when one is available.</param>
        /// <returns><c>true</c> when a response was dequeued; otherwise <c>false</c>.</returns>
        public bool TryDequeueAsyncResponse(out OpenCifsServerAsyncResponse? response)
        {
            if (!_ReadyAsyncResponses.TryDequeue(out response))
            {
                return false;
            }

            return true;
        }

        /// <summary>
        /// The next queued asynchronous response, left in the queue.
        /// </summary>
        internal bool TryPeekAsyncResponse(out OpenCifsServerAsyncResponse? response)
        {
            return _ReadyAsyncResponses.TryPeek(out response);
        }

        /// <summary>
        /// Wait until a response is queued or <see cref="SignalAsyncResponses" /> is called. The signal counts every
        /// enqueue, so a response queued before the wait is not missed; a wake-up can find nothing to send.
        /// </summary>
        internal Task WaitForAsyncResponseAsync(CancellationToken cancellationToken)
        {
            return _AsyncResponseSignal.WaitAsync(cancellationToken);
        }

        /// <summary>
        /// Wake the writer of queued asynchronous responses, for example after responses it had to hold back may go.
        /// </summary>
        internal void SignalAsyncResponses()
        {
            _AsyncResponseSignal.Release();
        }

        internal OpenCifsServerSharedState SharedState
        {
            get
            {
                return _SharedState;
            }
        }

        internal void UnregisterFromSharedState()
        {
            _SharedState.UnregisterHost(this);
        }

        private void EnqueueAsyncResponse(OpenCifsServerAsyncResponse response, string telemetryKind)
        {
            if (response == null)
            {
                throw new ArgumentNullException(nameof(response), "Response cannot be null.");
            }

            OpenCifsServerTelemetry.MarkQueued(response, telemetryKind);
            _ReadyAsyncResponses.Enqueue(response);
            _AsyncResponseSignal.Release();
        }

        private static bool CanDetachDurableOpen(ServerOpenRecord openRecord)
        {
            // [MS-SMB2] 3.3.5.9.7 step 6 and 3.3.5.9.12 refuse to reconnect a leased durable open whose lease lost
            // handle caching, and 3.3.4.7 closes such an open when no connection is left: it is closed, not kept.
            return openRecord.State.IsDurable &&
                !openRecord.IsDirectory &&
                !openRecord.IsOplockBreakInProgress &&
                (openRecord.LeaseRecord == null ||
                 (!openRecord.LeaseRecord.IsBreaking && (openRecord.LeaseRecord.LeaseState & Smb2LeaseState.HandleCaching) != 0));
        }

        private static uint GetGrantedDurableHandleTimeoutMs(uint requestedTimeoutMs)
        {
            if (requestedTimeoutMs == 0)
            {
                return DefaultDurableHandleTimeoutMs;
            }

            return Math.Min(requestedTimeoutMs, DefaultDurableHandleTimeoutMs);
        }

        /// <summary>
        /// Get the dialects currently advertised by this host.
        /// </summary>
        /// <returns>Advertised SMB2/3 dialects.</returns>
        public SmbDialect[] GetAdvertisedDialects()
        {
            SmbDialect maximumImplementedDialect = GetMaximumImplementedDialect();
            SmbDialect effectiveMaximumDialect = Options.MaximumDialect < maximumImplementedDialect
                ? Options.MaximumDialect
                : maximumImplementedDialect;

            if (effectiveMaximumDialect < Options.MinimumDialect)
            {
                return Array.Empty<SmbDialect>();
            }

            return SmbDialectCatalog.GetSmb2DialectsInRange(Options.MinimumDialect, effectiveMaximumDialect);
        }

        /// <summary>
        /// Validate an inbound SMB2 request header against the current SMB 2.0.2 credit window and reserve its message identifier.
        /// </summary>
        /// <param name="requestHeader">Request header to validate.</param>
        /// <param name="expectedCommand">Expected command for the paired request body.</param>
        /// <param name="expectedSessionId">Expected session identifier in the request header.</param>
        /// <param name="expectedTreeId">Expected tree identifier in the request header.</param>
        /// <param name="allowedRequestFlags">Additional request flags allowed for the current validation path.</param>
        public void ValidateAndAcceptRequestHeader(Smb2Header requestHeader, Smb2Command expectedCommand, ulong expectedSessionId = 0, uint expectedTreeId = 0, Smb2HeaderFlags allowedRequestFlags = Smb2HeaderFlags.None)
        {
            lock (_ConnectionSync)
            {
                ValidateAndAcceptRequestHeaderCore(requestHeader, expectedCommand, expectedSessionId, expectedTreeId, allowedRequestFlags);
            }
        }

        private void ValidateAndAcceptRequestHeaderCore(Smb2Header requestHeader, Smb2Command expectedCommand, ulong expectedSessionId = 0, uint expectedTreeId = 0, Smb2HeaderFlags allowedRequestFlags = Smb2HeaderFlags.None)
        {
            if (requestHeader == null)
            {
                throw new ArgumentNullException(nameof(requestHeader), "RequestHeader cannot be null.");
            }

            Smb2HeaderValidator.Validate(requestHeader);

            if (requestHeader.Command != expectedCommand)
            {
                throw new ProtocolValidationException("The SMB2 request header command does not match the expected request body.", nameof(requestHeader));
            }

            Smb2HeaderFlags unsupportedFlags = requestHeader.Flags & ~(allowedRequestFlags | Smb2HeaderFlags.Signed | GetAllowedPriorityFlags());

            if (unsupportedFlags != Smb2HeaderFlags.None)
            {
                throw new ProtocolValidationException("The SMB2 request header contains flags that are not supported in the current SMB 2.0.2 slice.", nameof(requestHeader));
            }

            // A command that does not use the SessionId or TreeId ignores it ([MS-SMB2] 2.2.1.2); only an identifier
            // the command uses is checked.
            if (expectedSessionId != 0 && requestHeader.SessionId != expectedSessionId)
            {
                throw new ProtocolValidationException("The SMB2 request header session identifier does not match the expected session.", nameof(requestHeader));
            }

            if (expectedTreeId != 0 && requestHeader.TreeId != expectedTreeId)
            {
                throw new ProtocolValidationException("The SMB2 request header tree identifier does not match the expected tree.", nameof(requestHeader));
            }

            int creditsToConsume = DetermineCreditsToConsume(requestHeader);
            ReserveMessageIdRange(requestHeader.MessageId, creditsToConsume, nameof(requestHeader));

            // A CANCEL consumes no sequence number ([MS-SMB2] 3.3.5.2.3), also inside a compound chain.
            if (creditsToConsume > 0)
            {
                _Credits.Consume(creditsToConsume);
            }

            RequestState requestState = new RequestState();
            requestState.Bind(requestHeader);
            _PendingRequests[requestHeader.MessageId] = requestState;
        }

        /// <summary>
        /// Create an SMB2 response header for a previously accepted request and grant credits back to the client.
        /// </summary>
        /// <param name="requestHeader">Accepted request header.</param>
        /// <param name="status">Response status.</param>
        /// <param name="sessionId">Response session identifier override when the response assigns a new session.</param>
        /// <param name="treeId">Response tree identifier override when the response assigns a new tree.</param>
        /// <param name="additionalFlags">Additional SMB2 response flags to set on the generated header.</param>
        /// <returns>Response header.</returns>
        public Smb2Header CreateResponseHeader(Smb2Header requestHeader, NtStatus status, ulong sessionId = 0, uint treeId = 0, Smb2HeaderFlags additionalFlags = Smb2HeaderFlags.None)
        {
            lock (_ConnectionSync)
            {
                return CreateResponseHeaderCore(requestHeader, status, sessionId, treeId, additionalFlags);
            }
        }

        private Smb2Header CreateResponseHeaderCore(Smb2Header requestHeader, NtStatus status, ulong sessionId = 0, uint treeId = 0, Smb2HeaderFlags additionalFlags = Smb2HeaderFlags.None)
        {
            if (requestHeader == null)
            {
                throw new ArgumentNullException(nameof(requestHeader), "RequestHeader cannot be null.");
            }

            RequestState requestState = GetPendingRequest(requestHeader.MessageId);

            if (requestState.Command != requestHeader.Command)
            {
                throw new ProtocolValidationException("The accepted SMB2 request does not match the response command.", nameof(requestHeader));
            }

            if (requestState.AsyncId != 0)
            {
                ulong asyncId = requestState.AsyncId;
                requestState.Complete();
                requestState.Dispose();
                _PendingRequests.Remove(requestHeader.MessageId);
                _PendingChangeNotifySubscriptions.TryRemove(requestHeader.MessageId, out _);

                Smb2Header asyncResponseHeader = new Smb2Header
                {
                    CreditCharge = 0,
                    Status = status,
                    Command = requestHeader.Command,
                    CreditRequest = 0,
                    Flags = Smb2HeaderFlags.ServerToRedir | Smb2HeaderFlags.AsyncCommand | (requestHeader.Flags & Smb2HeaderFlags.Signed) | additionalFlags,
                    NextCommand = 0,
                    MessageId = requestHeader.MessageId,
                    AsyncId = asyncId,
                    SessionId = sessionId != 0 ? sessionId : requestHeader.SessionId,
                    Signature = new byte[16]
                };

                Smb2HeaderValidator.Validate(asyncResponseHeader);
                return asyncResponseHeader;
            }

            ushort creditsGranted = DetermineCreditsToGrant(requestHeader.CreditRequest);
            GrantCredits(creditsGranted);
            requestState.Complete();
            requestState.Dispose();
            _PendingRequests.Remove(requestHeader.MessageId);

            Smb2Header responseHeader = new Smb2Header
            {
                CreditCharge = 0,
                Status = status,
                Command = requestHeader.Command,
                CreditRequest = creditsGranted,
                Flags = Smb2HeaderFlags.ServerToRedir | (requestHeader.Flags & Smb2HeaderFlags.Signed) | additionalFlags,
                NextCommand = 0,
                MessageId = requestHeader.MessageId,
                ProcessId = requestHeader.ProcessId,
                TreeId = treeId != 0 ? treeId : requestHeader.TreeId,
                SessionId = sessionId != 0 ? sessionId : requestHeader.SessionId,
                Signature = new byte[16]
            };

            Smb2HeaderValidator.Validate(responseHeader);
            return responseHeader;
        }

        /// <summary>
        /// Serialize a response packet and sign any entries that carry the SMB2 Signed flag for an authenticated session with negotiated SMB 2.x key material.
        /// </summary>
        /// <param name="responsePacket">Response packet to serialize.</param>
        /// <returns>Serialized packet bytes with any applicable SMB2 signatures applied.</returns>
        public byte[] FinalizeResponsePacket(Smb2CompoundPacket responsePacket)
        {
            if (responsePacket == null)
            {
                throw new ArgumentNullException(nameof(responsePacket), "ResponsePacket cannot be null.");
            }

            responsePacket = NormalizeErrorResponses(responsePacket);
            byte[] packetBytes = responsePacket.ToByteArray();

            if (TryGetEncryptedResponsePacketSessionId(responsePacket, out ulong encryptedSessionId) &&
                TryGetResponseEncryptionKey(encryptedSessionId, out byte[]? encryptionKey, out bool retainedEncryptionKey) &&
                encryptionKey != null)
            {
                byte[] encryptedPacket = Smb3MessageTransform.EncryptPacket(packetBytes, encryptedSessionId, encryptionKey, _NegotiatedCipher);
                _RetainedResponseSigningKeys.TryRemove(encryptedSessionId, out _);

                if (retainedEncryptionKey)
                {
                    _RetainedResponseEncryptionKeys.TryRemove(encryptedSessionId, out _);
                }

                return encryptedPacket;
            }

            IMessageSigner signer = CreateNegotiatedMessageSigner();
            HashSet<ulong>? consumedRetainedSigningKeys = null;
            int offset = 0;

            for (int index = 0; index < responsePacket.Entries.Count; index++)
            {
                Smb2CompoundPacketEntry responseEntry = responsePacket.Entries[index];
                int entryLength = responseEntry.Header.NextCommand == 0
                    ? packetBytes.Length - offset
                    : checked((int)responseEntry.Header.NextCommand);

                if ((responseEntry.Header.Flags & Smb2HeaderFlags.Signed) != 0 &&
                    TryGetResponseSigningKey(responseEntry.Header.SessionId, out byte[]? signingKey, out bool retainedSigningKey) &&
                    signingKey != null)
                {
                    // A refused session binding is signed with the bound session's key and algorithm (3.3.4.1.1).
                    IMessageSigner entrySigner = retainedSigningKey && _BindingSigningAlgorithms.TryRemove(responseEntry.Header.SessionId, out SigningAlgorithmId bindingAlgorithm)
                        ? MessageSignerFactory.Create(bindingAlgorithm)
                        : signer;
                    Array.Clear(packetBytes, offset + Smb2HeaderSignatureOffset, Smb2HeaderSignatureLength);
                    ReadOnlySpan<byte> serverSignNonce = entrySigner.RequiresNonce
                        ? Smb2SigningNonce.BuildSmb311GmacNonce(responseEntry.Header.MessageId, isServerToClient: true)
                        : ReadOnlySpan<byte>.Empty;
                    byte[] signature = entrySigner.Sign(packetBytes.AsSpan(offset, entryLength), signingKey, serverSignNonce);
                    Buffer.BlockCopy(signature, 0, packetBytes, offset + Smb2HeaderSignatureOffset, signature.Length);

                    if (retainedSigningKey)
                    {
                        consumedRetainedSigningKeys ??= new HashSet<ulong>();
                        consumedRetainedSigningKeys.Add(responseEntry.Header.SessionId);
                    }
                }

                offset += entryLength;
            }

            if (consumedRetainedSigningKeys != null)
            {
                foreach (ulong sessionId in consumedRetainedSigningKeys)
                {
                    _RetainedResponseSigningKeys.TryRemove(sessionId, out _);
                }
            }

            return packetBytes;
        }

        /// <summary>
        /// Validate SMB2 request signatures for a serialized packet against the current server session state.
        /// </summary>
        /// <param name="requestPacket">Parsed SMB2 request packet.</param>
        /// <param name="packetBytes">Serialized SMB2 request bytes.</param>
        /// <param name="wasEncrypted">Whether the supplied SMB2 bytes were decrypted from an SMB3 transform packet.</param>
        public void ValidateRequestPacket(Smb2CompoundPacket requestPacket, ReadOnlyMemory<byte> packetBytes, bool wasEncrypted = false)
        {
            if (requestPacket == null)
            {
                throw new ArgumentNullException(nameof(requestPacket), "RequestPacket cannot be null.");
            }

            IMessageSigner signer = CreateNegotiatedMessageSigner();
            int offset = 0;
            CurrentRequest.Encrypted = wasEncrypted;
            CurrentRequest.FailedEntries = null;
            CurrentRequest.MustDisconnect = false;

            if (requestPacket.Entries.Count > Options.MaximumCompoundRequests)
            {
                throw TerminateConnection("The compounded message chains more than MaximumCompoundRequests requests.");
            }

            for (int index = 0; index < requestPacket.Entries.Count; index++)
            {
                Smb2CompoundPacketEntry requestEntry = requestPacket.Entries[index];
                Smb2Header requestHeader = requestEntry.Header;
                int entryLength = requestHeader.NextCommand == 0
                    ? packetBytes.Length - offset
                    : checked((int)requestHeader.NextCommand);
                ValidateRequestLength(requestHeader.Command, entryLength);
                byte[]? signingKey = null;
                bool requestMustBeSigned = !wasEncrypted && ShouldRequireSignedRequest(requestHeader, out signingKey);

                // [MS-SMB2] 3.3.4.1.4: a response is encrypted when its request was (Request.IsEncrypted), even on a
                // session that does not require encryption; the session remembers whether its latest request was.
                if (requestHeader.SessionId != 0 &&
                    _Sessions.TryGetValue(requestHeader.SessionId, out ServerSessionRecord? requestSessionRecord) &&
                    requestSessionRecord != null)
                {
                    requestSessionRecord.LastRequestEncrypted = wasEncrypted;
                }

                // [MS-SMB2] 3.3.5.2.4: a signed NEGOTIATE fails with STATUS_INVALID_PARAMETER.
                if (requestHeader.Command == Smb2Command.Negotiate && (requestHeader.Flags & Smb2HeaderFlags.Signed) != 0)
                {
                    FailRequestEntry(requestHeader, NtStatus.InvalidParameter);
                    offset += entryLength;
                    continue;
                }

                if ((requestHeader.Flags & Smb2HeaderFlags.Signed) == 0)
                {
                    // [MS-SMB2] 3.3.5.2.4: an unsigned request on a session that requires signing fails with
                    // STATUS_ACCESS_DENIED.
                    if (requestMustBeSigned)
                    {
                        FailRequestEntry(requestHeader, NtStatus.AccessDenied);
                    }

                    offset += entryLength;
                    continue;
                }

                if (wasEncrypted)
                {
                    offset += entryLength;
                    continue;
                }

                if (signingKey == null || signingKey.Length == 0)
                {
                    TryGetSessionSigningKey(requestHeader.SessionId, out signingKey);
                }

                // [MS-SMB2] 3.3.5.2.4: a request for binding a session looks the session up in the GlobalSessionTable, so
                // a session of another connection is found and its key verifies the signature. The key also signs the
                // SESSION_SETUP error response (3.3.4.1.1) that 3.3.5.5 then gives (STATUS_REQUEST_NOT_ACCEPTED for
                // binding without multichannel, STATUS_USER_SESSION_DELETED without the binding flag). Like Samba, any
                // SESSION_SETUP naming a session of another connection is verified this way, so the client, which
                // signs with that session's key, can verify the error response.
                IMessageSigner entrySigner = signer;

                if ((signingKey == null || signingKey.Length == 0) &&
                    requestHeader.Command == Smb2Command.SessionSetup &&
                    TryGetGlobalSessionSigningKey(requestHeader.SessionId, out signingKey, out SigningAlgorithmId bindingAlgorithm) &&
                    signingKey != null)
                {
                    // The key is Session.SigningKey (Session.SessionKey below SMB 3.0), used with the session's signing
                    // algorithm.
                    entrySigner = MessageSignerFactory.Create(bindingAlgorithm);
                    _RetainedResponseSigningKeys[requestHeader.SessionId] = (byte[])signingKey.Clone();
                    _BindingSigningAlgorithms[requestHeader.SessionId] = bindingAlgorithm;
                }

                // [MS-SMB2] 3.3.5.2.4: a signed request for a session that is not found fails with
                // STATUS_USER_SESSION_DELETED; a session without a signing key fails it with STATUS_NOT_SUPPORTED.
                if (signingKey == null || signingKey.Length == 0)
                {
                    FailRequestEntry(requestHeader, _Sessions.ContainsKey(requestHeader.SessionId) ? NtStatus.NotSupported : NtStatus.UserSessionDeleted);
                    offset += entryLength;
                    continue;
                }

                byte[] expectedMessage = packetBytes.Slice(offset, entryLength).ToArray();
                Array.Clear(expectedMessage, Smb2HeaderSignatureOffset, Smb2HeaderSignatureLength);
                ReadOnlySpan<byte> serverVerifyNonce = entrySigner.RequiresNonce
                    ? Smb2SigningNonce.BuildSmb311GmacNonce(requestHeader.MessageId, isServerToClient: false, isCancel: requestHeader.Command == Smb2Command.Cancel)
                    : ReadOnlySpan<byte>.Empty;

                // [MS-SMB2] 3.3.5.2.4: a signature that does not verify fails the request with STATUS_ACCESS_DENIED.
                if (!entrySigner.Verify(expectedMessage, signingKey, serverVerifyNonce, requestHeader.Signature))
                {
                    if (!ReferenceEquals(entrySigner, signer))
                    {
                        _RetainedResponseSigningKeys.TryRemove(requestHeader.SessionId, out _);
                        _BindingSigningAlgorithms.TryRemove(requestHeader.SessionId, out _);
                    }

                    FailRequestEntry(requestHeader, NtStatus.AccessDenied);
                }

                offset += entryLength;
            }
        }

        /// <summary>
        /// Decrypt an inbound SMB3 transform packet when the session requires encryption.
        /// Plain SMB2 packets are returned unchanged.
        /// </summary>
        /// <param name="requestPacketBytes">Inbound direct-TCP packet payload.</param>
        /// <param name="wasEncrypted">Whether the returned SMB2 packet bytes were decrypted from an SMB3 transform packet.</param>
        /// <returns>Plain SMB2 packet bytes.</returns>
        public byte[] UnwrapRequestPacket(ReadOnlyMemory<byte> requestPacketBytes, out bool wasEncrypted)
        {
            if (!Smb2TransformHeader.LooksLikeTransformHeader(requestPacketBytes.Span))
            {
                wasEncrypted = false;
                return requestPacketBytes.ToArray();
            }

            Smb2TransformHeader header = Smb2TransformHeader.ReadFrom(requestPacketBytes);

            if (!TryGetSessionDecryptionKey(header.SessionId, out byte[]? decryptionKey) || decryptionKey == null)
            {
                throw new ProtocolValidationException("The server does not have an SMB3 decryption key for the encrypted request session.", nameof(requestPacketBytes));
            }

            wasEncrypted = true;
            byte[] plain = Smb3MessageTransform.DecryptPacket(requestPacketBytes, decryptionKey, expectedSessionId: header.SessionId, cipher: _NegotiatedCipher);
            ValidateDecryptedRequestSessions(plain, header.SessionId);
            return plain;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.2: when Connection.SupportsMultiCredit is FALSE (before NEGOTIATE completes, and on 2.0.2) a
        /// request longer than 68 KiB terminates the connection; when it is TRUE, so does one longer than 68 KiB that
        /// is not a READ, WRITE, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO or SET_INFO, and one of those longer
        /// than the largest negotiated size (MaxTransactSize, MaxReadSize, MaxWriteSize) plus 256 bytes. The last bound
        /// reads "Connection.MaxTransactSize+256" against the size each command may carry, so a WRITE of MaxWriteSize
        /// and an IOCTL whose InputCount exceeds MaxTransactSize (failed with STATUS_INVALID_PARAMETER by 3.3.5.15)
        /// still reach their command's checks.
        /// </summary>
        private void ValidateRequestLength(Smb2Command command, int length)
        {
            const int UnchargedRequestLimit = 68 * 1024;

            if (length <= UnchargedRequestLimit)
            {
                return;
            }

            bool supportsMultiCredit = _NegotiatedDialect.HasValue && _NegotiatedDialect.Value >= SmbDialect.Smb21;

            if (!supportsMultiCredit)
            {
                throw TerminateConnection("A request longer than 68 KiB arrived on a connection without multi-credit support ([MS-SMB2] 3.3.5.2).");
            }

            switch (command)
            {
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryDirectory:
                case Smb2Command.ChangeNotify:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                    break;
                default:
                    throw TerminateConnection("A " + command + " request longer than 68 KiB arrived ([MS-SMB2] 3.3.5.2).");
            }

            long largest = Math.Max(ImplementedMaxTransactSize, GetImplementedReadWriteSizeForCurrentDialect());

            if (length > largest + 256)
            {
                throw TerminateConnection("A " + command + " request is longer than the negotiated maximum size plus 256 bytes ([MS-SMB2] 3.3.5.2).");
            }
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.2.1.1: after decryption the server disconnects when the message is shorter than an SMB2
        /// header, when the first request has SMB2_FLAGS_RELATED_OPERATIONS set or names a SessionId other than the
        /// TRANSFORM_HEADER's (Request.TransformSessionId), when a later unrelated request names another SessionId,
        /// or when a later request does not start on an 8-byte boundary. Without this check a request encrypted with
        /// one session's key could name another session of the connection and run without that session's signature.
        /// </summary>
        private static void ValidateDecryptedRequestSessions(byte[] plain, ulong transformSessionId)
        {
            int offset = 0;
            bool first = true;

            while (true)
            {
                if (plain.Length - offset < Smb2HeaderLength)
                {
                    throw new ProtocolValidationException("A decrypted SMB2 request is shorter than an SMB2 header ([MS-SMB2] 3.3.5.2.1.1).", nameof(plain));
                }

                if (BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(offset, 4)) != Smb2ProtocolIdentifier)
                {
                    throw new ProtocolValidationException("A decrypted request is not an SMB2 message ([MS-SMB2] 3.3.5.2.1.1).", nameof(plain));
                }

                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(offset + 16, 4));
                uint nextCommand = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(offset + 20, 4));
                ulong sessionId = BinaryPrimitives.ReadUInt64LittleEndian(plain.AsSpan(offset + 40, 8));
                bool related = (flags & (uint)Smb2HeaderFlags.RelatedOperations) != 0;

                if (first && related)
                {
                    throw new ProtocolValidationException("The first decrypted SMB2 request has SMB2_FLAGS_RELATED_OPERATIONS set ([MS-SMB2] 3.3.5.2.1.1).", nameof(plain));
                }

                if ((first || !related) && sessionId != transformSessionId)
                {
                    throw new ProtocolValidationException("A decrypted SMB2 request names a SessionId other than the TRANSFORM_HEADER's ([MS-SMB2] 3.3.5.2.1.1).", nameof(plain));
                }

                if (nextCommand == 0)
                {
                    return;
                }

                if ((nextCommand % 8) != 0 || nextCommand < Smb2HeaderLength || nextCommand > (uint)(plain.Length - offset))
                {
                    throw new ProtocolValidationException("A decrypted compounded SMB2 request does not start on an 8-byte boundary inside the message ([MS-SMB2] 3.3.5.2.1.1).", nameof(plain));
                }

                offset += (int)nextCommand;
                first = false;
            }
        }

        /// <summary>
        /// Handle an SMB2 cancel request against the current pending-request table.
        /// </summary>
        /// <param name="requestHeader">SMB2 cancel request header.</param>
        /// <param name="request">Cancel request body.</param>
        /// <returns>Cancellation result. SMB2 cancel requests do not receive direct responses; any returned header or payload targets the cancelled request.</returns>
        public OpenCifsServerCancelResult HandleCancel(Smb2Header requestHeader, Smb2CancelRequest request)
        {
            lock (_ConnectionSync)
            {
                return HandleCancelCore(requestHeader, request);
            }
        }

        private OpenCifsServerCancelResult HandleCancelCore(Smb2Header requestHeader, Smb2CancelRequest request)
        {
            ValidateCancelRequestHeader(requestHeader, GetAllowedPriorityFlags());
            Smb2CancelRequestValidator.Validate(request);

            OpenCifsServerCancelResult result = new OpenCifsServerCancelResult();

            // [MS-SMB2] 3.3.5.16: a CANCEL by MessageId can reach a CHANGE_NOTIFY that has already gone pending before
            // the client saw its interim response; it completes with STATUS_CANCELLED like a CANCEL by AsyncId.
            if ((requestHeader.Flags & Smb2HeaderFlags.AsyncCommand) == 0 &&
                _PendingChangeNotifySubscriptions.ContainsKey(requestHeader.MessageId) &&
                _PendingRequests.TryGetValue(requestHeader.MessageId, out RequestState? pendingNotifyState) &&
                pendingNotifyState.Header != null &&
                pendingNotifyState.Header.SessionId == requestHeader.SessionId)
            {
                Smb2Header notifyHeader = pendingNotifyState.Header;
                pendingNotifyState.Cancel();
                _PendingChangeNotifySubscriptions.TryRemove(notifyHeader.MessageId, out _);
                Smb2ErrorResponse notifyCancelledResponse = new Smb2ErrorResponse();
                Smb2ErrorResponseValidator.Validate(notifyCancelledResponse);
                result.TargetResponseHeader = CreateResponseHeader(notifyHeader, NtStatus.Cancelled, sessionId: notifyHeader.SessionId, treeId: notifyHeader.TreeId);
                result.TargetResponsePayload = notifyCancelledResponse.ToByteArray();
                result.WasCancelled = true;
                return result;
            }

            // [MS-SMB2] 3.3.5.16: a request that is still being processed is not answered by the CANCEL itself. A
            // cancelable wait (a blocking byte-range lock) ends and the request completes with STATUS_CANCELLED; any
            // other request finishes normally.
            if (TryCancelInFlightRequest(requestHeader))
            {
                return result;
            }

            if ((requestHeader.Flags & Smb2HeaderFlags.AsyncCommand) != 0)
            {
                if (!TryGetPendingRequestByAsyncId(requestHeader.AsyncId, out RequestState? asyncRequestState) ||
                    asyncRequestState == null ||
                    asyncRequestState.Header == null ||
                    asyncRequestState.Command == Smb2Command.Cancel)
                {
                    return result;
                }

                Smb2Header asyncTargetHeader = asyncRequestState.Header;

                if (requestHeader.SessionId != asyncTargetHeader.SessionId)
                {
                    return result;
                }

                asyncRequestState.Cancel();
                _PendingChangeNotifySubscriptions.TryRemove(asyncTargetHeader.MessageId, out _);
                Smb2ErrorResponse cancelledErrorResponse = new Smb2ErrorResponse();
                Smb2ErrorResponseValidator.Validate(cancelledErrorResponse);
                result.TargetResponseHeader = CreateResponseHeader(asyncTargetHeader, NtStatus.Cancelled, sessionId: asyncTargetHeader.SessionId, treeId: asyncTargetHeader.TreeId);
                result.TargetResponsePayload = cancelledErrorResponse.ToByteArray();
                result.WasCancelled = true;
                return result;
            }

            if (!_PendingRequests.TryGetValue(requestHeader.MessageId, out RequestState? requestState) ||
                requestState.Header == null ||
                requestState.Command == Smb2Command.Cancel)
            {
                return result;
            }

            Smb2Header targetHeader = requestState.Header;

            if (requestHeader.SessionId != targetHeader.SessionId)
            {
                return result;
            }

            if (!TryCreateDefaultResponsePayload(targetHeader.Command, out byte[]? payload) || payload == null)
            {
                return result;
            }

            requestState.Cancel();
            result.TargetResponseHeader = CreateResponseHeader(targetHeader, NtStatus.Cancelled, sessionId: targetHeader.SessionId, treeId: targetHeader.TreeId);
            result.TargetResponsePayload = payload;
            result.WasCancelled = true;
            return result;
        }

        /// <summary>
        /// Record that the requests with these message identifiers were received and are about to be processed, so a
        /// CANCEL that arrives while they run is routed to them ([MS-SMB2] 3.3.5.16). The direct-TCP server calls it in
        /// arrival order, before the requests are dispatched concurrently.
        /// </summary>
        internal void BeginInFlight(IReadOnlyList<ulong> messageIds)
        {
            lock (_ConnectionSync)
            {
                for (int index = 0; index < messageIds.Count; index++)
                {
                    _InFlightRequests[messageIds[index]] = new InFlightRequest();
                }
            }
        }

        internal void EndInFlight(IReadOnlyList<ulong> messageIds)
        {
            lock (_ConnectionSync)
            {
                for (int index = 0; index < messageIds.Count; index++)
                {
                    if (_InFlightRequests.Remove(messageIds[index], out InFlightRequest? inFlight))
                    {
                        inFlight.CancelSource?.Dispose();

                        if (inFlight.WentAsync)
                        {
                            _AsyncOperationCount--;
                        }
                    }
                }
            }
        }

        private bool TryCancelInFlightRequest(Smb2Header cancelHeader)
        {
            ulong targetMessageId = cancelHeader.MessageId;

            if ((cancelHeader.Flags & Smb2HeaderFlags.AsyncCommand) != 0)
            {
                if (!TryGetPendingRequestByAsyncId(cancelHeader.AsyncId, out RequestState? asyncRequestState) ||
                    asyncRequestState == null ||
                    asyncRequestState.Header == null)
                {
                    return false;
                }

                targetMessageId = asyncRequestState.Header.MessageId;
            }

            if (!_InFlightRequests.TryGetValue(targetMessageId, out InFlightRequest? inFlight))
            {
                return false;
            }

            if (_PendingRequests.TryGetValue(targetMessageId, out RequestState? targetState) &&
                targetState.Header != null &&
                targetState.Header.SessionId != cancelHeader.SessionId)
            {
                return true;
            }

            inFlight.CancelRequested = true;
            CancellationTokenSource? cancelSource = inFlight.CancelSource;

            if (cancelSource != null)
            {
                // Cancellation callbacks run outside the connection lock.
                _ = Task.Run(() =>
                {
                    try
                    {
                        cancelSource.Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                });
            }

            return true;
        }

        /// <summary>
        /// Token that SMB2 CANCEL of the request being dispatched in this flow cancels; none outside the direct-TCP
        /// path or for compounded requests.
        /// </summary>
        private CancellationToken GetCurrentRequestCancellation()
        {
            Smb2Header? header = _RequestContext.Value?.AsyncCandidateHeader;

            if (header == null)
            {
                return CancellationToken.None;
            }

            lock (_ConnectionSync)
            {
                if (!_InFlightRequests.TryGetValue(header.MessageId, out InFlightRequest? inFlight))
                {
                    return CancellationToken.None;
                }

                inFlight.CancelSource ??= new CancellationTokenSource();

                if (inFlight.CancelRequested)
                {
                    inFlight.CancelSource.Cancel();
                }

                return inFlight.CancelSource.Token;
            }
        }

        /// <summary>
        /// Send the interim STATUS_PENDING response for the request being dispatched in this flow, once, when it is
        /// about to wait ([MS-SMB2] 3.3.4.2). Only a single, uncompounded request on the direct-TCP path goes
        /// asynchronous; any other request waits without one.
        /// </summary>
        private void GoAsync()
        {
            TryGoAsync();
        }

        /// <summary>
        /// <see cref="GoAsync" />, returning <c>false</c> when the connection already has
        /// <see cref="OpenCifsServerOptions.MaximumAsyncOperationsPerConnection" /> asynchronous operations outstanding
        /// (requests that were sent an interim response and pending CHANGE_NOTIFY requests). The request then gets no
        /// interim response: a wait bounded by a timeout runs synchronously, holding the client's credits, and a wait
        /// that is not fails with STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.4.2).
        /// </summary>
        private bool TryGoAsync()
        {
            RequestContext? context = _RequestContext.Value;

            if (context == null || !context.AllowAsync || context.AsyncCandidateHeader == null || context.InterimHeader != null)
            {
                return true;
            }

            lock (_ConnectionSync)
            {
                if (_AsyncOperationCount + _PendingChangeNotifySubscriptions.Count >= Options.MaximumAsyncOperationsPerConnection)
                {
                    WriteDiagnostic("Request " + context.AsyncCandidateHeader.Command + " was not made asynchronous: the connection has reached MaximumAsyncOperationsPerConnection.");
                    return false;
                }

                if (_InFlightRequests.TryGetValue(context.AsyncCandidateHeader.MessageId, out InFlightRequest? inFlight))
                {
                    inFlight.WentAsync = true;
                    _AsyncOperationCount++;
                }
            }

            Smb2Header interimHeader = CreateInterimAsyncResponseHeader(context.AsyncCandidateHeader);
            context.InterimHeader = interimHeader;
            Smb2ErrorResponse interimErrorResponse = new Smb2ErrorResponse();
            Smb2ErrorResponseValidator.Validate(interimErrorResponse);
            EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
            {
                Header = interimHeader,
                Payload = interimErrorResponse.ToByteArray()
            }, OpenCifsServerTelemetry.AsyncKindInterim);
            return true;
        }

        private bool AsyncOperationLimitReached()
        {
            lock (_ConnectionSync)
            {
                return _AsyncOperationCount + _PendingChangeNotifySubscriptions.Count >= Options.MaximumAsyncOperationsPerConnection;
            }
        }

        private bool TryGetPendingRequestHeader(ulong messageId, out Smb2Header? header)
        {
            lock (_ConnectionSync)
            {
                if (_PendingRequests.TryGetValue(messageId, out RequestState? requestState) && requestState.Header != null)
                {
                    header = requestState.Header;
                    return true;
                }
            }

            header = null;
            return false;
        }

        /// <summary>
        /// Handle an SMB2 CHANGE_NOTIFY request through the header-wrapped async path.
        /// </summary>
        /// <param name="requestHeader">SMB2 request header.</param>
        /// <param name="request">CHANGE_NOTIFY request body.</param>
        /// <returns>Immediate response, either an interim async pending response or a final error response.</returns>
        public OpenCifsServerAsyncResponse HandleChangeNotify(Smb2Header requestHeader, Smb2ChangeNotifyRequest request)
        {
            if (requestHeader == null)
            {
                throw new ArgumentNullException(nameof(requestHeader), "RequestHeader cannot be null.");
            }

            Smb2ChangeNotifyRequestValidator.Validate(request);
            ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.ChangeNotify, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
            return HandleChangeNotifyCore(requestHeader, request);
        }

        private OpenCifsServerAsyncResponse HandleChangeNotifyCore(Smb2Header requestHeader, Smb2ChangeNotifyRequest request)
        {

            if (!TryGetAuthenticatedTree(requestHeader.SessionId, requestHeader.TreeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateChangeNotifyErrorResponse(requestHeader, GetTreeLookupFailureStatus(requestHeader.SessionId, requestHeader.TreeId), requestHeader.SessionId, requestHeader.TreeId);
            }

            if (!TryGetOpen(sessionRecord, requestHeader.TreeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.FileClosed, requestHeader.SessionId, requestHeader.TreeId);
            }

            // [MS-SMB2] 3.3.5.19: an OutputBufferLength above Connection.MaxTransactSize, or a CreditCharge below the
            // charge for it (3.3.5.2.5), fails with STATUS_INVALID_PARAMETER.
            if (request.OutputBufferLength > ImplementedMaxTransactSize || !IsCreditChargeSufficient(requestHeader, request.OutputBufferLength))
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.InvalidParameter, requestHeader.SessionId, requestHeader.TreeId);
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.NotSupported, requestHeader.SessionId, requestHeader.TreeId);
            }

            if (!openRecord.IsDirectory)
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.InvalidParameter, requestHeader.SessionId, requestHeader.TreeId);
            }

            if (!CanListDirectory(openRecord.GrantedAccess))
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.AccessDenied, requestHeader.SessionId, requestHeader.TreeId);
            }

            // [MS-SMB2] 3.3.5.16: a CANCEL that arrived while this request was being dispatched completes it now.
            lock (_ConnectionSync)
            {
                if (_InFlightRequests.TryGetValue(requestHeader.MessageId, out InFlightRequest? inFlight) && inFlight.CancelRequested)
                {
                    return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.Cancelled, requestHeader.SessionId, requestHeader.TreeId);
                }
            }

            // [MS-SMB2] 3.3.4.2: a CHANGE_NOTIFY that would go asynchronous beyond
            // OpenCifsServerOptions.MaximumAsyncOperationsPerConnection fails with STATUS_INSUFFICIENT_RESOURCES.
            if (AsyncOperationLimitReached())
            {
                return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.InsufficientResources, requestHeader.SessionId, requestHeader.TreeId);
            }

            PendingChangeNotifySubscription subscription = new PendingChangeNotifySubscription
            {
                SequenceId = (ulong)Interlocked.Increment(ref _NextChangeNotifySequenceId),
                MessageId = requestHeader.MessageId,
                SessionId = requestHeader.SessionId,
                TreeId = requestHeader.TreeId,
                PersistentFileId = request.PersistentFileId,
                VolatileFileId = request.VolatileFileId,
                DirectoryFullPath = openRecord.FullPath,
                IsCaseSensitive = openRecord.FileSystem?.Capabilities.IsCaseSensitive ?? false,
                WatchTree = (request.Flags & Smb2ChangeNotifyFlags.WatchTree) != 0,
                CompletionFilter = request.CompletionFilter,
                OutputBufferLength = request.OutputBufferLength
            };

            // [MS-FSA] 2.1.5.11: a directory open marked deleted completes the request with STATUS_DELETE_PENDING. Windows
            // file systems mark every open of a directory once it is delete-pending (2.1.1.6: "Set TRUE when a
            // directory is marked for deletion"), so a request that reaches the server after another open set the
            // disposition (2.1.5.15.3) completes as one that was already pending would. The check and the
            // registration run under ChangeNotifySync, as does the completion of the pending requests when a directory
            // becomes delete-pending, so a request is either seen by that completion or sees the delete-pending state.
            lock (_SharedState.ChangeNotifySync)
            {
                if (openRecord.ChangeNotifyDirectoryMarkedDeleted || openRecord.State.IsDeletePending)
                {
                    _ChangeNotifyWatches.TryRemove(request.VolatileFileId, out _);
                    return CreateChangeNotifyErrorResponse(requestHeader, NtStatus.DeletePending, requestHeader.SessionId, requestHeader.TreeId);
                }

                // [MS-FSA] 2.1.5.11: the first CHANGE_NOTIFY on an open creates its ChangeNotifyEntry, which then
                // collects every matching change (2.1.4.1) while no request is pending; the next request returns them at
                // once.
                ChangeNotifyWatch watch = _ChangeNotifyWatches.GetOrAdd(request.VolatileFileId, _ => new ChangeNotifyWatch());

                lock (watch)
                {
                    watch.Template = subscription;

                    if (watch.Buffered.Count != 0 || watch.Overflowed)
                    {
                        byte[] encodedEntries = watch.Overflowed ? Array.Empty<byte>() : FileNotifyInformation.EncodeEntries(watch.Buffered);
                        bool enumerateDirectory = watch.Overflowed || request.OutputBufferLength == 0 || encodedEntries.Length > request.OutputBufferLength;
                        watch.Buffered.Clear();
                        watch.BufferedBytes = 0;
                        watch.Overflowed = false;
                        Smb2ChangeNotifyResponse bufferedResponse = new Smb2ChangeNotifyResponse();
                        bufferedResponse.OutputBuffer = enumerateDirectory ? Array.Empty<byte>() : encodedEntries;
                        Smb2ChangeNotifyResponseValidator.Validate(bufferedResponse);
                        return new OpenCifsServerAsyncResponse
                        {
                            Header = CreateResponseHeader(requestHeader, enumerateDirectory ? NtStatus.NotifyEnumDir : NtStatus.Success, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                            Payload = bufferedResponse.ToByteArray()
                        };
                    }

                    Smb2Header interimHeader = CreateInterimAsyncResponseHeader(requestHeader);
                    _PendingChangeNotifySubscriptions[requestHeader.MessageId] = subscription;
                    Smb2ErrorResponse interimErrorResponse = new Smb2ErrorResponse();
                    Smb2ErrorResponseValidator.Validate(interimErrorResponse);
                    return new OpenCifsServerAsyncResponse
                    {
                        Header = interimHeader,
                        Payload = interimErrorResponse.ToByteArray()
                    };
                }
            }
        }

        /// <summary>
        /// Handle an SMB2 request packet, single or compounded ([MS-SMB2] 3.3.5.2.7). The requests of one packet run in
        /// order; packets may be handled concurrently, except that NEGOTIATE and SESSION_SETUP packets of a connection
        /// must not overlap other packets that change the same session.
        /// </summary>
        /// <param name="requestPacket">Request packet.</param>
        /// <param name="cancellationToken">Cancellation token passed to share file systems.</param>
        /// <returns>Response packet.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="requestPacket" /> is null.</exception>
        public async Task<Smb2CompoundPacket> HandleCompoundRequestPacketAsync(Smb2CompoundPacket requestPacket, CancellationToken cancellationToken = default)
        {
            if (requestPacket == null)
            {
                throw new ArgumentNullException(nameof(requestPacket), "RequestPacket cannot be null.");
            }

            try
            {
                return await HandleCompoundRequestPacketCoreAsync(requestPacket, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // The signed and encrypted state describes one packet; ValidateRequestPacket sets it for the next.
                RequestContext? context = _RequestContext.Value;

                if (context != null)
                {
                    context.Signed = false;
                    context.Encrypted = false;
                    context.FailedEntries = null;
                    context.MustDisconnect = false;
                }
            }
        }

        private async Task<Smb2CompoundPacket> HandleCompoundRequestPacketCoreAsync(Smb2CompoundPacket requestPacket, CancellationToken cancellationToken)
        {

            WriteDiagnostic("Dispatching compounded request packet with " + requestPacket.Entries.Count + " entr" + (requestPacket.Entries.Count == 1 ? "y" : "ies") + ".");

            bool firstEntryRelated = (requestPacket.Entries[0].Header.Flags & Smb2HeaderFlags.RelatedOperations) != 0;
            bool anyRelatedEntries = false;
            bool anyUnrelatedEntriesAfterFirst = false;

            for (int index = 1; index < requestPacket.Entries.Count; index++)
            {
                if ((requestPacket.Entries[index].Header.Flags & Smb2HeaderFlags.RelatedOperations) != 0)
                {
                    anyRelatedEntries = true;
                }
                else
                {
                    anyUnrelatedEntriesAfterFirst = true;
                }
            }

            // [MS-SMB2] 3.3.5.2.7: the two styles mixed in one transport send fail each request with
            // STATUS_INVALID_PARAMETER. 3.3.5.2.7.2: a first request with SMB2_FLAGS_RELATED_OPERATIONS has no
            // operation to inherit from; as Windows servers do, it fails with STATUS_INVALID_PARAMETER, and the related
            // requests after it inherit that failure. Neither drops the connection.
            if ((anyRelatedEntries && anyUnrelatedEntriesAfterFirst) || firstEntryRelated)
            {
                List<Smb2CompoundPacketEntry> mixedResponses = new List<Smb2CompoundPacketEntry>(requestPacket.Entries.Count);

                for (int index = 0; index < requestPacket.Entries.Count; index++)
                {
                    mixedResponses.Add(CreateVerificationFailureEntry(requestPacket.Entries[index].Header, NtStatus.InvalidParameter));
                }

                return new Smb2CompoundPacket(mixedResponses);
            }

            if (anyRelatedEntries)
            {
                WriteDiagnostic("Dispatching related compounded request packet.");
                return await HandleRelatedCompoundRequestPacketAsync(requestPacket, cancellationToken).ConfigureAwait(false);
            }

            List<Smb2CompoundPacketEntry> responseEntries = new List<Smb2CompoundPacketEntry>(requestPacket.Entries.Count);
            ulong compoundedSessionId = 0;

            // [MS-SMB2] 3.3.4.2: only a request that is alone in its packet goes asynchronous; compounded requests that
            // wait do so without an interim response.
            CurrentRequest.AsyncCandidateHeader = requestPacket.Entries.Count == 1 ? requestPacket.Entries[0].Header : null;

            for (int index = 0; index < requestPacket.Entries.Count; index++)
            {
                Smb2CompoundPacketEntry requestEntry = requestPacket.Entries[index];
                Smb2Header effectiveHeader = CloneHeader(requestEntry.Header);

                WriteDiagnostic(
                    "Dispatching request entry " +
                    (index + 1).ToString() +
                    "/" +
                    requestPacket.Entries.Count.ToString() +
                    ": command=" +
                    effectiveHeader.Command +
                    ", messageId=" +
                    effectiveHeader.MessageId +
                    ", sessionId=" +
                    effectiveHeader.SessionId +
                    ", treeId=" +
                    effectiveHeader.TreeId +
                    ", flags=" +
                    effectiveHeader.Flags +
                    ".");

                if (compoundedSessionId != 0 &&
                    effectiveHeader.SessionId == 0 &&
                    CommandRequiresSessionId(effectiveHeader.Command))
                {
                    effectiveHeader.SessionId = compoundedSessionId;
                }

                CurrentRequest.CompoundEntryIsLast = index == requestPacket.Entries.Count - 1;
                Smb2CompoundPacketEntry responseEntry = await HandleCompoundRequestEntryAsync(new Smb2CompoundPacketEntry(effectiveHeader, requestEntry.Payload), cancellationToken).ConfigureAwait(false);
                WriteDiagnostic(
                    "Completed request entry " +
                    (index + 1).ToString() +
                    "/" +
                    requestPacket.Entries.Count.ToString() +
                    ": command=" +
                    effectiveHeader.Command +
                    ", status=" +
                    responseEntry.Header.Status +
                    ", responseSessionId=" +
                    responseEntry.Header.SessionId +
                    ", responseTreeId=" +
                    responseEntry.Header.TreeId +
                    ".");
                responseEntries.Add(responseEntry);

                if (effectiveHeader.Command == Smb2Command.SessionSetup &&
                    responseEntry.Header.Status == NtStatus.Success &&
                    responseEntry.Header.SessionId != 0)
                {
                    compoundedSessionId = responseEntry.Header.SessionId;
                }
            }

            return new Smb2CompoundPacket(responseEntries);
        }

        /// <summary>
        /// Handle an SMB2 negotiate request ([MS-SMB2] 3.3.5.4).
        /// </summary>
        /// <param name="request">Client negotiate request.</param>
        /// <returns>Negotiated response.</returns>
        /// <exception cref="OpenCifsServerStateException">Thrown when no common dialect exists (STATUS_NOT_SUPPORTED on the wire).</exception>
        /// <exception cref="ProtocolValidationException">Thrown when the request is malformed or its negotiate contexts are invalid (STATUS_INVALID_PARAMETER or STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP on the wire); the message names the status. The direct-TCP dispatch path answers such requests with an SMB2 error response instead.</exception>
        /// <exception cref="OpenCifsServerConfigurationException">Thrown when the configured dialect range is empty.</exception>
        public Smb2NegotiateResponse HandleNegotiate(Smb2NegotiateRequest request)
        {
            NtStatus status = TryHandleNegotiate(request, out Smb2NegotiateResponse? response, out string failureReason);

            if (status == NtStatus.NotSupported)
            {
                throw new OpenCifsServerStateException("The SMB2 negotiate request failed with " + status + ": " + failureReason);
            }

            if (status != NtStatus.Success || response == null)
            {
                throw new ProtocolValidationException("The SMB2 negotiate request failed with " + status + ": " + failureReason, nameof(request));
            }

            return response;
        }

        private NtStatus TryHandleNegotiate(Smb2NegotiateRequest request, out Smb2NegotiateResponse? response, out string failureReason)
        {
            response = null;
            failureReason = String.Empty;

            if (request == null)
            {
                throw new ArgumentNullException(nameof(request), "Request cannot be null.");
            }

            // [MS-SMB2] 3.3.5.4 fails a received request only for DialectCount 0, with STATUS_INVALID_PARAMETER. The rules
            // in Smb2NegotiateRequestValidator are client-side construction rules (2.2.3): a server stores SecurityMode
            // and ClientGuid as received and selects from the Dialects array, duplicates included.
            if (request.DialectCount == 0)
            {
                failureReason = "The SMB2 negotiate request must carry at least one dialect.";
                return NtStatus.InvalidParameter;
            }

            SmbDialect[] advertisedDialects = GetAdvertisedDialects();
            WriteDiagnostic(
                "Negotiate request received: capabilities=" + request.Capabilities +
                ", dialects=[" + String.Join(", ", request.Dialects) + "]" +
                ", unrecognizedDialects=" + request.UnrecognizedDialectValues.Length +
                ", negotiateContextCount=" + request.NegotiateContextCount +
                ", negotiateContextBytes=" + request.NegotiateContextData.Length +
                ", requireEncryptionForSmb3=" + Options.RequireEncryptionForSmb3 + ".");

            if (advertisedDialects.Length == 0)
            {
                throw new OpenCifsServerConfigurationException("The configured server dialect range does not include any currently implemented SMB2 dialects.");
            }

            SmbDialect maximumAdvertisedDialect = advertisedDialects[advertisedDialects.Length - 1];
            bool clientAdvertisedLegacySmb3Encryption = (request.Capabilities & Smb2GlobalCapabilities.Encryption) != 0;
            bool clientAdvertisedSmb311 = Array.IndexOf(request.Dialects, SmbDialect.Smb311) >= 0;

            // An SMB 3.0.x client that cannot encrypt is held at SMB 2.1 when encryption is required, so it can still
            // connect unencrypted. SMB 3.1.1 clients negotiate encryption through the negotiate contexts instead, and a
            // 3.1.1 connection without a common cipher is refused at SESSION_SETUP ([MS-SMB2] 3.3.5.5).
            if (Options.RequireEncryptionForSmb3 &&
                !clientAdvertisedLegacySmb3Encryption &&
                !clientAdvertisedSmb311 &&
                advertisedDialects[0] <= SmbDialect.Smb21 &&
                maximumAdvertisedDialect > SmbDialect.Smb21)
            {
                maximumAdvertisedDialect = SmbDialect.Smb21;
            }

            if (!SmbDialectCatalog.TrySelectHighestCommonSmb2Dialect(
                clientDialects: request.Dialects,
                minimumServerDialect: advertisedDialects[0],
                maximumServerDialect: maximumAdvertisedDialect,
                negotiatedDialect: out SmbDialect negotiatedDialect))
            {
                failureReason = "No common SMB2 dialect is available for negotiation.";
                return NtStatus.NotSupported;
            }

            OpenCifsServerNegotiateContextResult? contextResult = null;

            if (negotiatedDialect == SmbDialect.Smb311)
            {
                contextResult = OpenCifsServerNegotiateContextProcessor.Process(request, Options.EncryptionCiphers, Options.SigningAlgorithms);

                if (contextResult.Status != NtStatus.Success)
                {
                    failureReason = contextResult.FailureReason;
                    WriteDiagnostic("SMB 3.1.1 negotiate request rejected with " + contextResult.Status + ": " + contextResult.FailureReason);
                    return contextResult.Status;
                }
            }

            Smb2SecurityMode securityMode = Smb2SecurityMode.SigningEnabled;

            if (Options.RequireSigning)
            {
                securityMode |= Smb2SecurityMode.SigningRequired;
            }

            Smb2NegotiateResponse negotiateResponse = new Smb2NegotiateResponse
            {
                SecurityMode = securityMode,
                Dialect = negotiatedDialect,
                ServerGuid = ServerGuid,
                Capabilities = GetNegotiatedServerCapabilities(negotiatedDialect, request.Capabilities),
                MaxTransactSize = ImplementedMaxTransactSize,
                MaxReadSize = GetImplementedReadWriteSizeForDialect(negotiatedDialect),
                MaxWriteSize = GetImplementedReadWriteSizeForDialect(negotiatedDialect),
                SystemTime = ToFileTimeUtc(DateTimeOffset.UtcNow),
                // [MS-SMB2] 3.3.5.4: ServerStartTime SHOULD be set to zero.
                ServerStartTime = 0,
                SecurityBuffer = CreateNegotiateSecurityBuffer()
            };

            _NegotiatedClientGuid = request.ClientGuid;
            _NegotiatedClientCapabilities = request.Capabilities;
            _NegotiatedClientSecurityMode = request.SecurityMode;
            _NegotiatedClientDialects = (SmbDialect[])request.Dialects.Clone();
            _NegotiatedServerSecurityMode = negotiateResponse.SecurityMode;
            _NegotiatedServerCapabilities = negotiateResponse.Capabilities;
            _NegotiatedDialect = negotiateResponse.Dialect;

            if (contextResult != null)
            {
                negotiateResponse.SetNegotiateContextEntries(contextResult.ResponseEntries);
                _PreauthHashAccumulator = new PreauthIntegrityHashAccumulator(contextResult.PreauthHashAlgorithm);
                _Smb311Cipher = contextResult.Cipher;
                _NegotiatedCipher = contextResult.Cipher ?? SmbCipherAlgorithmId.Aes128Ccm;
                _NegotiatedSigningAlgorithm = contextResult.SigningAlgorithm;
                _ReceivedClientNetname = contextResult.ClientNetname;
            }
            else
            {
                _PreauthHashAccumulator = null;
                _Smb311Cipher = null;
                _NegotiatedCipher = SmbCipherAlgorithmId.Aes128Ccm;
                _NegotiatedSigningAlgorithm = negotiatedDialect >= SmbDialect.Smb30 ? SigningAlgorithmId.AesCmac : SigningAlgorithmId.HmacSha256;
                _ReceivedClientNetname = null;
            }

            Smb2NegotiateResponseValidator.Validate(negotiateResponse);
            response = negotiateResponse;
            return NtStatus.Success;
        }

        private Smb2CompoundPacketEntry HandleNegotiateEntry(Smb2Header requestHeader, byte[] rawPayload)
        {
            // [MS-SMB2] 3.3.5.4: a NEGOTIATE on a connection that already completed SMB2 negotiation disconnects the
            // connection without a reply.
            if (_Smb2NegotiateCompleted)
            {
                throw new ProtocolValidationException("A second SMB2 NEGOTIATE was received on a negotiated connection; the connection is terminated ([MS-SMB2] 3.3.5.4).", nameof(requestHeader));
            }

            ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Negotiate);
            Smb2NegotiateRequest negotiateRequest;
            NtStatus status;
            Smb2NegotiateResponse? negotiateResponse = null;

            try
            {
                // [MS-SMB2] 3.3.5.4: a malformed request, including DialectCount 0, fails with STATUS_INVALID_PARAMETER.
                byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(Smb2Command.Negotiate, rawPayload);
                negotiateRequest = Smb2NegotiateRequest.ReadFrom(trimmedPayload);
                status = TryHandleNegotiate(negotiateRequest, out negotiateResponse, out string _);
            }
            catch (ProtocolEncodingException exception)
            {
                WriteDiagnostic("Negotiate request rejected with STATUS_INVALID_PARAMETER: " + exception.Message);
                status = NtStatus.InvalidParameter;
            }

            if (status != NtStatus.Success || negotiateResponse == null)
            {
                Smb2ErrorResponse errorResponse = new Smb2ErrorResponse();
                Smb2ErrorResponseValidator.Validate(errorResponse);
                return new Smb2CompoundPacketEntry(CreateResponseHeader(requestHeader, status), errorResponse.ToByteArray());
            }

            OpenCifsServerTelemetry.RecordNegotiation(_NegotiatedDialect);
            _Smb2NegotiateCompleted = true;
            Smb2Header negotiateResponseHeader = CreateResponseHeader(requestHeader, NtStatus.Success);
            byte[] negotiateResponseBody = negotiateResponse.ToByteArray();

            // [MS-SMB2] 3.3.5.4: the connection preauthentication hash covers the NEGOTIATE request as received and
            // the NEGOTIATE response as sent, from the SMB2 header to the last byte.
            AppendPreauthMessageBytes(requestHeader, rawPayload);
            AppendPreauthMessageBytes(negotiateResponseHeader, negotiateResponseBody);
            return new Smb2CompoundPacketEntry(negotiateResponseHeader, negotiateResponseBody);
        }

        /// <summary>
        /// Append the bytes of an SMB2 message to the SMB 3.1.1 preauthentication transcript hash.
        /// </summary>
        /// <param name="header">Message header.</param>
        /// <param name="body">Message body bytes.</param>
        /// <remarks>
        /// This appends to <c>Connection.PreauthIntegrityHashValue</c>, which covers the NEGOTIATE exchange
        /// ([MS-SMB2] 3.3.5.4); SESSION_SETUP exchanges are hashed per session by the dispatch path. It is a no-op
        /// unless the connection negotiated SMB 3.1.1. The bytes appended are the concatenation of
        /// <see cref="Smb2Header.ToByteArray()" /> and the supplied body, the message as it appears on the wire.
        /// </remarks>
        public void AppendPreauthMessageBytes(Smb2Header header, byte[] body)
        {
            if (_PreauthHashAccumulator == null)
            {
                return;
            }

            if (header == null)
            {
                throw new ArgumentNullException(nameof(header), "Header cannot be null.");
            }

            if (body == null)
            {
                throw new ArgumentNullException(nameof(body), "Body cannot be null.");
            }

            byte[] headerBytes = header.ToByteArray();
            byte[] message = new byte[headerBytes.Length + body.Length];
            Buffer.BlockCopy(headerBytes, 0, message, 0, headerBytes.Length);
            Buffer.BlockCopy(body, 0, message, headerBytes.Length, body.Length);
            _PreauthHashAccumulator.Append(message);
        }

        /// <summary>
        /// Get the connection's SMB 3.1.1 preauthentication integrity hash (<c>Connection.PreauthIntegrityHashValue</c>,
        /// covering the NEGOTIATE exchange), or <c>null</c> when the connection did not negotiate SMB 3.1.1.
        /// </summary>
        /// <returns>Current transcript hash bytes, or <c>null</c>.</returns>
        public byte[]? GetCurrentPreauthIntegrityHash()
        {
            return _PreauthHashAccumulator?.CurrentHash;
        }

        /// <summary>
        /// Get the most-recent <c>SMB2_NETNAME_NEGOTIATE_CONTEXT_ID</c> server name
        /// received from an SMB 3.1.1 client during negotiate.
        /// </summary>
        /// <remarks>
        /// Per MS-SMB2 §3.3.5.4 the NETNAME context is informational; the server SHOULD record
        /// it but is not required to reject mismatches. Returns <c>null</c> when no SMB 3.1.1
        /// negotiate request has been processed or when the request did not carry a NETNAME context.
        /// </remarks>
        /// <returns>Received NETNAME server name, or <c>null</c>.</returns>
        public string? GetReceivedClientNetname()
        {
            return _ReceivedClientNetname;
        }

        /// <summary>
        /// Handle an SMB2 session-setup request.
        /// </summary>
        /// <param name="sessionId">Current session identifier from the SMB2 header.</param>
        /// <param name="request">Session-setup request body.</param>
        /// <returns>Session-setup result.</returns>
        public OpenCifsServerSessionSetupResult HandleSessionSetup(ulong sessionId, Smb2SessionSetupRequest request)
        {
            Smb2SessionSetupRequestValidator.Validate(request);

            // [MS-SMB2] 3.3.5.5 step 2: with encryption required, an SMB 3.x connection that cannot encrypt (no
            // SMB2_GLOBAL_CAP_ENCRYPTION for 3.0.x, Connection.CipherId 0 for 3.1.1) fails with STATUS_ACCESS_DENIED.
            if (Options.RequireEncryptionForSmb3 &&
                _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value >= SmbDialect.Smb30 &&
                !IsConnectionEncryptionCapable())
            {
                WriteDiagnostic("Session setup refused with STATUS_ACCESS_DENIED: encryption is required but the connection negotiated no usable cipher.");
                OpenCifsServerSessionSetupResult refused = CreateSessionSetupResult(NtStatus.AccessDenied, sessionId, new Smb2SessionSetupResponse());
                OpenCifsServerTelemetry.RecordAuthAttempt(OpenCifsTelemetryFormat.Unknown, refused.Status, refused.Response.SessionFlags);
                return refused;
            }

            // [MS-SMB2] 3.3.5.5 step 4: the server is not multichannel capable (IsMultiChannelCapable is FALSE), so a
            // request with SMB2_SESSION_FLAG_BINDING fails with STATUS_REQUEST_NOT_ACCEPTED on every dialect.
            if (sessionId != 0 && (request.Flags & SessionSetupFlagBinding) != 0)
            {
                WriteDiagnostic("Session setup binding refused with STATUS_REQUEST_NOT_ACCEPTED: the server is not multichannel capable.");
                return CreateSessionSetupResult(NtStatus.RequestNotAccepted, sessionId, new Smb2SessionSetupResponse());
            }

            // [MS-SMB2] 3.3.5.5: a SESSION_SETUP that would create a session beyond
            // OpenCifsServerOptions.MaximumSessionsPerConnection fails with STATUS_INSUFFICIENT_RESOURCES.
            if (sessionId == 0 && _Sessions.Count >= Options.MaximumSessionsPerConnection)
            {
                WriteDiagnostic("Session setup refused with STATUS_INSUFFICIENT_RESOURCES: the connection has reached MaximumSessionsPerConnection.");
                OpenCifsServerSessionSetupResult limited = CreateSessionSetupResult(NtStatus.InsufficientResources, 0, new Smb2SessionSetupResponse());
                OpenCifsServerTelemetry.RecordAuthAttempt(OpenCifsTelemetryFormat.Unknown, limited.Status, limited.Response.SessionFlags);
                return limited;
            }

            if (sessionId == 0)
            {
                CurrentRequest.BeginMechanismName = null;
                OpenCifsServerSessionSetupResult beginResult = BeginSessionSetup(request);

                if (beginResult.Status != NtStatus.MoreProcessingRequired)
                {
                    // The handshake ended on its first leg (unsupported mechanism or malformed token).
                    string mechanism = CurrentRequest.BeginMechanismName ?? OpenCifsTelemetryFormat.Unknown;
                    OpenCifsServerTelemetry.RecordAuthAttempt(mechanism, beginResult.Status, beginResult.Response.SessionFlags);
                }

                return beginResult;
            }

            // [MS-SMB2] 3.3.5.5 step 6: a SESSION_SETUP for a session whose Session.State is Valid reauthenticates it
            // (3.3.5.5.2). The server has no session expiry, so Session.State Expired (step 5) never occurs.
            if (_Sessions.TryGetValue(sessionId, out ServerSessionRecord? establishedSessionRecord) &&
                establishedSessionRecord != null &&
                establishedSessionRecord.State.IsAuthenticated)
            {
                OpenCifsServerSessionSetupResult reauthResult = ReauthenticateSession(sessionId, request, establishedSessionRecord);

                if (reauthResult.Status != NtStatus.MoreProcessingRequired)
                {
                    OpenCifsServerTelemetry.RecordAuthAttempt(GetAuthMechanismName(establishedSessionRecord.SessionSetupFlavor), reauthResult.Status, reauthResult.Response.SessionFlags);
                }

                return reauthResult;
            }

            string sessionMechanism = _Sessions.TryGetValue(sessionId, out ServerSessionRecord? pendingSessionRecord) && pendingSessionRecord != null
                ? GetAuthMechanismName(pendingSessionRecord.SessionSetupFlavor)
                : OpenCifsTelemetryFormat.Unknown;
            OpenCifsServerSessionSetupResult completeResult = CompleteSessionSetup(sessionId, request);

            if (completeResult.Status != NtStatus.MoreProcessingRequired)
            {
                OpenCifsServerTelemetry.RecordAuthAttempt(sessionMechanism, completeResult.Status, completeResult.Response.SessionFlags);
            }

            return completeResult;
        }

        private static string GetAuthMechanismName(SessionSetupFlavor flavor)
        {
            switch (flavor)
            {
                case SessionSetupFlavor.LegacyOpenCifs:
                    return "legacy_ntlm";
                case SessionSetupFlavor.RawNtlm:
                    return "ntlm";
                case SessionSetupFlavor.SpnegoNtlm:
                    return "spnego_ntlm";
                case SessionSetupFlavor.SpnegoKerberos:
                    return "kerberos";
                case SessionSetupFlavor.RawKerberos:
                    return "raw_kerberos";
                default:
                    return OpenCifsTelemetryFormat.Unknown;
            }
        }

        /// <summary>
        /// Handle an SMB2 echo request ([MS-SMB2] 3.3.5.17). An echo with session identifier 0 succeeds once the
        /// connection has a session; any other echo needs an authenticated session and otherwise fails with
        /// <see cref="NtStatus.AccessDenied" />.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="request">Echo request body.</param>
        /// <returns>Operation result.</returns>
        public OpenCifsServerOperationResult<Smb2EchoResponse> HandleEcho(ulong sessionId, Smb2EchoRequest request)
        {
            Smb2EchoRequestValidator.Validate(request);

            // [MS-SMB2] 3.3.5.17: an unsigned ECHO with SessionId 0 does not verify a session and MUST be answered. With
            // an empty Connection.SessionTable (for example after LOGOFF) the server SHOULD disconnect; like Samba and
            // Windows before Windows 8 (<406>) this server keeps the connection and answers it.
            if (sessionId == 0)
            {
                Smb2EchoResponse anonymousResponse = new Smb2EchoResponse();
                Smb2EchoResponseValidator.Validate(anonymousResponse);
                return CreateOperationResult(NtStatus.Success, anonymousResponse);
            }

            // [MS-SMB2] 3.3.5.2.9: a SessionId that is not found fails with STATUS_USER_SESSION_DELETED.
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord))
            {
                return CreateOperationResult(NtStatus.UserSessionDeleted, new Smb2EchoResponse());
            }

            if (!sessionRecord.State.IsAuthenticated)
            {
                return CreateOperationResult(NtStatus.AccessDenied, new Smb2EchoResponse());
            }

            Smb2EchoResponse response = new Smb2EchoResponse();
            Smb2EchoResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 oplock-break acknowledgment ([MS-SMB2] 3.3.5.22.1). An acknowledgment with a level the held
        /// oplock cannot break to ends the break with level none and fails with STATUS_INVALID_OPLOCK_PROTOCOL.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Oplock-break acknowledgment body.</param>
        /// <returns>Oplock-break result: STATUS_INVALID_DEVICE_STATE when no break is in progress, STATUS_INVALID_PARAMETER for the lease level, STATUS_INVALID_OPLOCK_PROTOCOL for a level the held oplock cannot break to.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        public OpenCifsServerOperationResult<Smb2OplockBreakResponse> HandleOplockBreakAcknowledgment(ulong sessionId, uint treeId, Smb2OplockBreakAcknowledgment request)
        {
            ArgumentNullException.ThrowIfNull(request);

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2OplockBreakResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2OplockBreakResponse());
            }

            NtStatus status;
            Smb2OplockLevel resultingLevel;
            TaskCompletionSource<bool>? completion;

            lock (openRecord.CachingSync)
            {
                completion = openRecord.OplockBreakCompletion;

                if (!openRecord.IsOplockBreakInProgress || completion == null)
                {
                    // [MS-SMB2] 3.3.5.22.1: no break is in progress.
                    return CreateOperationResult(NtStatus.InvalidDeviceState, new Smb2OplockBreakResponse());
                }

                Smb2OplockLevel held = openRecord.GrantedOplockLevel;
                Smb2OplockLevel acknowledged = request.OplockLevel;

                if (acknowledged == Smb2OplockLevel.Lease)
                {
                    status = NtStatus.InvalidParameter;
                    resultingLevel = Smb2OplockLevel.None;
                }
                else if ((held == Smb2OplockLevel.Exclusive && acknowledged != Smb2OplockLevel.LevelII && acknowledged != Smb2OplockLevel.None) ||
                         (held == Smb2OplockLevel.Batch && acknowledged != Smb2OplockLevel.LevelII && acknowledged != Smb2OplockLevel.None && acknowledged != Smb2OplockLevel.Exclusive) ||
                         (held == Smb2OplockLevel.LevelII && acknowledged != Smb2OplockLevel.None))
                {
                    status = NtStatus.InvalidOplockProtocol;
                    resultingLevel = Smb2OplockLevel.None;
                }
                else
                {
                    // An exclusive acknowledgment of a batch break completes the break with level none.
                    status = NtStatus.Success;
                    resultingLevel = acknowledged == Smb2OplockLevel.Exclusive ? Smb2OplockLevel.None : acknowledged;
                }

                openRecord.GrantedOplockLevel = resultingLevel;
                openRecord.PendingOplockBreakLevel = resultingLevel;
                openRecord.IsOplockBreakInProgress = false;
                openRecord.OplockBreakCompletion = null;
                openRecord.State.SetOplockLevel(resultingLevel);
            }

            // The waiting break (HandleOplockBreakAsync) writes the new level into the shared-state store.
            completion.TrySetResult(true);

            if (status != NtStatus.Success)
            {
                return CreateOperationResult(status, new Smb2OplockBreakResponse());
            }

            Smb2OplockBreakResponse response = new Smb2OplockBreakResponse
            {
                OplockLevel = resultingLevel,
                PersistentFileId = openRecord.State.PersistentFileId,
                VolatileFileId = openRecord.State.VolatileFileId
            };
            Smb2OplockBreakResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 lease-break acknowledgment ([MS-SMB2] 3.3.5.22.2).
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Lease-break acknowledgment body.</param>
        /// <returns>Lease-break result: STATUS_OBJECT_NAME_NOT_FOUND for an unknown lease, STATUS_UNSUCCESSFUL when no break is in progress, STATUS_REQUEST_NOT_ACCEPTED when the state is not a subset of the state the lease breaks to.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        public OpenCifsServerOperationResult<Smb2LeaseBreakResponse> HandleLeaseBreakAcknowledgment(ulong sessionId, uint treeId, Smb2LeaseBreakAcknowledgment request)
        {
            ArgumentNullException.ThrowIfNull(request);

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2LeaseBreakResponse());
            }

            if (request.LeaseKey == null || request.LeaseKey.Length != 16 ||
                !_SharedState.TryGetLeaseRecord(_NegotiatedClientGuid, request.LeaseKey, out OpenCifsServerLeaseRecord? leaseRecord) ||
                leaseRecord == null)
            {
                return CreateOperationResult(NtStatus.ObjectNameNotFound, new Smb2LeaseBreakResponse());
            }

            Smb2LeaseState acknowledged = NormalizeLeaseState(request.LeaseState);
            TaskCompletionSource<bool>? completion;

            lock (leaseRecord)
            {
                if (!leaseRecord.IsBreaking)
                {
                    return CreateOperationResult(NtStatus.Unsuccessful, new Smb2LeaseBreakResponse());
                }

                if ((acknowledged & ~leaseRecord.PendingBreakLeaseState) != 0)
                {
                    return CreateOperationResult(NtStatus.RequestNotAccepted, new Smb2LeaseBreakResponse());
                }

                leaseRecord.LeaseState = acknowledged;
                leaseRecord.PendingBreakLeaseState = acknowledged;
                leaseRecord.IsBreaking = false;
                completion = leaseRecord.BreakCompletion;
                leaseRecord.BreakCompletion = null;
            }

            UpdateLeaseStateForTrackedOpens(leaseRecord);

            // The waiting break (HandleLeaseBreakAsync) writes the new state into the shared-state store.
            completion?.TrySetResult(true);
            Smb2LeaseBreakResponse response = new Smb2LeaseBreakResponse
            {
                LeaseKey = leaseRecord.LeaseKey,
                LeaseState = acknowledged
            };
            Smb2LeaseBreakResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        /// <summary>
        /// Handle an SMB2 LOCK request ([MS-SMB2] 3.3.5.14). A lock request without SMB2_LOCKFLAG_FAIL_IMMEDIATELY that
        /// conflicts waits until the conflicting locks go away; on the direct-TCP path the client first receives an
        /// interim STATUS_PENDING response and may cancel the wait with SMB2 CANCEL.
        /// </summary>
        /// <param name="sessionId">Session identifier from the SMB2 header.</param>
        /// <param name="treeId">Tree identifier from the SMB2 header.</param>
        /// <param name="request">Lock request body.</param>
        /// <param name="cancellationToken">Cancellation token; canceling it abandons a waiting lock.</param>
        /// <returns>Lock result.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="request" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public async Task<OpenCifsServerOperationResult<Smb2LockResponse>> HandleLockAsync(ulong sessionId, uint treeId, Smb2LockRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            if (!TryGetAuthenticatedTree(sessionId, treeId, out ServerSessionRecord? sessionRecord) || sessionRecord == null)
            {
                return CreateOperationResult(GetTreeLookupFailureStatus(sessionId, treeId), new Smb2LockResponse());
            }

            if (!TryGetOpen(sessionRecord, treeId, request.PersistentFileId, request.VolatileFileId, out ServerOpenRecord? openRecord) || openRecord == null)
            {
                return CreateOperationResult(NtStatus.FileClosed, new Smb2LockResponse());
            }

            if (openRecord.IsNamedPipeEndpoint)
            {
                return CreateOperationResult(NtStatus.NotSupported, new Smb2LockResponse());
            }

            // [MS-FSA] 2.1.5.8: byte-range locks are not permitted on directories.
            if (openRecord.IsDirectory || openRecord.FileKey == null || request.Locks.Length == 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, new Smb2LockResponse());
            }

            // [MS-SMB2] 3.3.5.14: lock sequence verification. LockSequenceNumber is the low 4 bits of LockSequence and
            // LockSequenceIndex the other 28; index 0 and indexes past the array are not tracked.
            int lockSequenceIndex = (int)Math.Min(request.LockSequence >> 4, (uint)(MaximumLockSequenceIndex + 1));
            byte lockSequenceNumber = (byte)(request.LockSequence & 0xF);
            bool tracksLockSequence = _NegotiatedDialect.HasValue &&
                _NegotiatedDialect.Value != SmbDialect.Smb2002 &&
                openRecord.State.IsDurable &&
                lockSequenceIndex >= 1 &&
                lockSequenceIndex <= MaximumLockSequenceIndex;

            if (tracksLockSequence)
            {
                lock (openRecord.CachingSync)
                {
                    if (openRecord.LockSequenceValid[lockSequenceIndex])
                    {
                        if (openRecord.LockSequenceNumbers[lockSequenceIndex] == lockSequenceNumber)
                        {
                            // A replay of a request the server already processed succeeds without processing.
                            return CreateOperationResult(NtStatus.Success, new Smb2LockResponse());
                        }

                        openRecord.LockSequenceValid[lockSequenceIndex] = false;
                    }
                }
            }

            NtStatus lockStatus;

            if ((request.Locks[0].Flags & Smb2LockFlags.Unlock) != 0)
            {
                lockStatus = await ApplyUnlocksAsync(openRecord, request.Locks, cancellationToken).ConfigureAwait(false);
            }
            else if (await CountLocksHeldAsync(openRecord, cancellationToken).ConfigureAwait(false) + (long)request.Locks.Length > Options.MaximumLocksPerOpen)
            {
                // A LOCK that would take the open past OpenCifsServerOptions.MaximumLocksPerOpen fails with
                // STATUS_INSUFFICIENT_RESOURCES ([MS-SMB2] 3.3.5.14) before any of its locks is taken.
                WriteDiagnostic("LOCK refused with STATUS_INSUFFICIENT_RESOURCES: the open would hold more than MaximumLocksPerOpen locks.");
                lockStatus = NtStatus.InsufficientResources;
            }
            else
            {
                // [MS-SMB2] 3.3.5.14.2: more than one element requires SMB2_LOCKFLAG_FAIL_IMMEDIATELY on every element.
                for (int index = 0; index < request.Locks.Length && request.Locks.Length > 1; index++)
                {
                    if ((request.Locks[index].Flags & Smb2LockFlags.FailImmediately) == 0)
                    {
                        return CreateOperationResult(NtStatus.InvalidParameter, new Smb2LockResponse());
                    }
                }

                lockStatus = await ApplyLocksAsync(openRecord, request.Locks, cancellationToken).ConfigureAwait(false);
            }

            if (lockStatus != NtStatus.Success)
            {
                return CreateOperationResult(lockStatus, new Smb2LockResponse());
            }

            // [MS-SMB2] 3.3.5.14.1, 3.3.5.14.2: record the processed sequence number.
            if (tracksLockSequence)
            {
                lock (openRecord.CachingSync)
                {
                    openRecord.LockSequenceNumbers[lockSequenceIndex] = lockSequenceNumber;
                    openRecord.LockSequenceValid[lockSequenceIndex] = true;
                }
            }

            Smb2LockResponse response = new Smb2LockResponse();
            Smb2LockResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        private OpenCifsServerSessionSetupResult BeginSessionSetup(Smb2SessionSetupRequest request, ServerSessionRecord? reauthenticationTarget = null)
        {
            if (!TryParseInitialSessionSetupToken(request.SecurityBuffer, out InitialSessionSetupToken? initialToken, out NtStatus parseStatus) || initialToken == null)
            {
                return CreateSessionSetupResult(parseStatus, 0, new Smb2SessionSetupResponse());
            }

            if (initialToken.Flavor == SessionSetupFlavor.LegacyOpenCifs)
            {
                return BeginLegacySessionSetup(initialToken, reauthenticationTarget);
            }

            if (initialToken.Flavor == SessionSetupFlavor.SpnegoKerberos || initialToken.Flavor == SessionSetupFlavor.RawKerberos)
            {
                return BeginKerberosSessionSetup(request, initialToken, reauthenticationTarget);
            }

            if (initialToken.StandardNegotiateMessage == null)
            {
                return BeginSpnegoNtlmSelection(initialToken, reauthenticationTarget);
            }

            return BeginStandardSessionSetup(initialToken, reauthenticationTarget);
        }

        /// <summary>
        /// [RFC4178] 4.2.2: the NegTokenInit carried no mechanism token, so the reply selects NTLM with negState
        /// accept-incomplete and no responseToken; the NTLM NEGOTIATE_MESSAGE arrives in the next negTokenResp.
        /// </summary>
        private OpenCifsServerSessionSetupResult BeginSpnegoNtlmSelection(InitialSessionSetupToken initialToken, ServerSessionRecord? reauthenticationTarget)
        {
            ServerSessionRecord sessionRecord = new ServerSessionRecord
            {
                SessionSetupFlavor = SessionSetupFlavor.SpnegoNtlm,
                SpnegoMechanismTypes = (string[])initialToken.SpnegoInitToken!.MechanismTypes.Clone(),
                AwaitingNtlmNegotiate = true
            };
            ulong assignedSessionId = RegisterSessionSetupRecord(sessionRecord, reauthenticationTarget);

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = Smb2SessionFlags.None,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenResp(SpnegoMechanismNegotiator.CreateNegotiationResponse(
                    request: initialToken.SpnegoInitToken!,
                    supportedMechanisms: new string[] { SpnegoMechanismOid.Ntlm },
                    mechanismResponseToken: null,
                    completed: false))
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            return CreateSessionSetupResult(NtStatus.MoreProcessingRequired, assignedSessionId, response);
        }

        /// <summary>
        /// The leg after <see cref="BeginSpnegoNtlmSelection" />: a negTokenResp whose responseToken is the NTLM
        /// NEGOTIATE_MESSAGE, answered with the CHALLENGE_MESSAGE.
        /// </summary>
        private OpenCifsServerSessionSetupResult ContinueSpnegoNtlmNegotiate(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            byte[]? negotiateBytes;

            try
            {
                negotiateBytes = SpnegoTokenCodec.DecodeNegTokenResp(request.SecurityBuffer).ResponseToken;
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "SPNEGO NTLM session setup failed because the negTokenResp was malformed.");
            }

            if (negotiateBytes == null || !StartsWithNtlmSignature(negotiateBytes))
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "SPNEGO NTLM session setup failed because the negTokenResp did not carry an NTLM NEGOTIATE_MESSAGE.");
            }

            NtlmNegotiateMessage negotiateMessage;
            byte[] serverChallenge = new byte[8];
            RandomNumberGenerator.Fill(serverChallenge);
            string expectedServerName = Options.ServerName;
            string expectedUserDomain = DetermineChallengeTargetDomain();
            NtlmChallengeMessage challengeMessage;

            try
            {
                negotiateMessage = NtlmNegotiateMessage.ReadFrom(negotiateBytes);
                challengeMessage = CreateStandardChallengeMessage(negotiateMessage, serverChallenge, expectedServerName, expectedUserDomain);
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "SPNEGO NTLM session setup failed because the NEGOTIATE_MESSAGE was malformed.");
            }

            byte[] challengeBytes = challengeMessage.ToByteArray();
            sessionRecord.ServerChallenge = serverChallenge;
            sessionRecord.ExpectedServerName = expectedServerName;
            sessionRecord.ExpectedUserDomain = expectedUserDomain;
            sessionRecord.NegotiateMessage = (byte[])negotiateBytes.Clone();
            sessionRecord.ChallengeMessage = challengeBytes;
            sessionRecord.AwaitingNtlmNegotiate = false;

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = Smb2SessionFlags.None,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    NegotiationState = SpnegoNegState.AcceptIncomplete,
                    ResponseToken = challengeBytes
                })
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            return CreateSessionSetupResult(NtStatus.MoreProcessingRequired, sessionId, response);
        }

        private OpenCifsServerSessionSetupResult CompleteSessionSetup(ulong sessionId, Smb2SessionSetupRequest request)
        {
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord))
            {
                return CreateSessionSetupResult(NtStatus.UserSessionDeleted, sessionId, new Smb2SessionSetupResponse());
            }

            // [MS-SMB2] 3.3.5.5.3: the final SESSION_SETUP request is hashed into Session.PreauthIntegrityHashValue
            // before the session keys are derived from it.
            AppendSessionPreauthRequest(sessionRecord);
            return ContinueSessionSetup(sessionId, request, sessionRecord);
        }

        private OpenCifsServerSessionSetupResult ContinueSessionSetup(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            if (sessionRecord.AwaitingNtlmNegotiate)
            {
                return ContinueSpnegoNtlmNegotiate(sessionId, request, sessionRecord);
            }

            if (sessionRecord.AwaitingKerberosApRequest)
            {
                return ContinueKerberosSessionSetup(sessionId, request, sessionRecord);
            }

            if (sessionRecord.SessionSetupFlavor != SessionSetupFlavor.LegacyOpenCifs)
            {
                return CompleteStandardSessionSetup(sessionId, request, sessionRecord);
            }

            return CompleteLegacySessionSetup(sessionId, request, sessionRecord);
        }

        /// <summary>
        /// Registers the record of a new GSS exchange. For a new session ([MS-SMB2] 3.3.5.5.1) a SessionId is allocated
        /// and the session enters the session table with its preauthentication hash. For a reauthentication
        /// ([MS-SMB2] 3.3.5.5.2) the exchange runs under the existing SessionId beside the Valid session, which keeps its
        /// keys, identity, opens and tree connects; on 3.1.1 the session preauthentication hash is not touched, because
        /// 3.3.5.5.3 hashes the legs only when "this is not a session reauthentication request" and the keys derived from
        /// it are not regenerated (steps 7, 8 and 11).
        /// </summary>
        private ulong RegisterSessionSetupRecord(ServerSessionRecord sessionRecord, ServerSessionRecord? reauthenticationTarget)
        {
            if (reauthenticationTarget != null)
            {
                ulong existingSessionId = reauthenticationTarget.State.SessionId;
                sessionRecord.State.Bind(existingSessionId);
                sessionRecord.ReauthenticationTarget = reauthenticationTarget;
                sessionRecord.PreauthHash = null;
                reauthenticationTarget.PendingReauthentication = sessionRecord;
                return existingSessionId;
            }

            ulong assignedSessionId = _SharedState.AllocateSessionId();
            sessionRecord.State.Bind(assignedSessionId);
            _Sessions[assignedSessionId] = sessionRecord;
            InitializeSessionPreauth(sessionRecord);
            return assignedSessionId;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.5.2 and 3.3.5.5.3: one leg of the reauthentication of a Valid session. A leg that carries a new
        /// initial GSS token (an SPNEGO NegTokenInit or a raw NTLM NEGOTIATE_MESSAGE) starts a new exchange; any other
        /// leg continues the exchange in progress. Session.State stays Valid while the exchange runs (3.3.5.5.2 moves
        /// only an Expired session to InProgress), so the session's other requests are processed as usual. If the
        /// authentication protocol indicates an error, the session is removed, its opens are closed, its tree connects
        /// are freed, and the error is returned (3.3.5.5.3).
        /// </summary>
        private OpenCifsServerSessionSetupResult ReauthenticateSession(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            OpenCifsServerSessionSetupResult result;

            if (IsInitialSessionSetupToken(request.SecurityBuffer))
            {
                sessionRecord.PendingReauthentication = null;
                result = BeginSessionSetup(request, sessionRecord);
            }
            else if (sessionRecord.PendingReauthentication != null)
            {
                result = ContinueSessionSetup(sessionId, request, sessionRecord.PendingReauthentication);
            }
            else
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Reauthentication of session " + sessionId + " failed because the SESSION_SETUP carried no initial GSS token and no reauthentication was in progress.");
            }

            if (result.Status != NtStatus.Success &&
                result.Status != NtStatus.MoreProcessingRequired &&
                _Sessions.ContainsKey(sessionId))
            {
                // The exchange ended on its first leg (unsupported mechanism or malformed token).
                return FailSessionSetup(sessionId, sessionRecord, result.Status, "Reauthentication of session " + sessionId + " failed with " + result.Status + ".");
            }

            return result;
        }

        private static bool IsInitialSessionSetupToken(ReadOnlyMemory<byte> securityBuffer)
        {
            ReadOnlySpan<byte> buffer = securityBuffer.Span;

            // [RFC2743] 3.1: an initial context token (the SPNEGO NegTokenInit) is an [APPLICATION 0] constructed tag.
            if (buffer.Length > 0 && buffer[0] == 0x60)
            {
                return true;
            }

            // [MS-NLMP] 2.2.1.1: a raw NTLM NEGOTIATE_MESSAGE has MessageType 0x00000001 after the 8-byte signature.
            return StartsWithNtlmSignature(securityBuffer) &&
                buffer.Length >= 12 &&
                BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(8, 4)) == 1;
        }

        private void InitializeSessionPreauth(ServerSessionRecord sessionRecord)
        {
            if (_NegotiatedDialect != SmbDialect.Smb311 || _PreauthHashAccumulator == null)
            {
                sessionRecord.PreauthHash = null;
                return;
            }

            // [MS-SMB2] 3.3.5.5.1: Session.PreauthIntegrityHashValue starts from Connection.PreauthIntegrityHashValue.
            sessionRecord.PreauthHash = _PreauthHashAccumulator.Clone();
            AppendSessionPreauthRequest(sessionRecord);
        }

        private void AppendSessionPreauthRequest(ServerSessionRecord sessionRecord)
        {
            byte[]? sessionSetupRequestMessage = CurrentRequest.SessionSetupRequestMessage;

            if (sessionRecord.PreauthHash != null && sessionSetupRequestMessage != null && !sessionRecord.State.IsAuthenticated)
            {
                sessionRecord.PreauthHash.Append(sessionSetupRequestMessage);
            }
        }

        private void AppendSessionPreauthResponse(ulong sessionId, Smb2Header responseHeader, byte[] responseBody)
        {
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) || sessionRecord.PreauthHash == null)
            {
                return;
            }

            sessionRecord.PreauthHash.Append(ConcatenateMessage(responseHeader, responseBody));
        }

        private static byte[] ConcatenateMessage(Smb2Header header, byte[] body)
        {
            byte[] headerBytes = header.ToByteArray();
            byte[] message = new byte[headerBytes.Length + body.Length];
            Buffer.BlockCopy(headerBytes, 0, message, 0, headerBytes.Length);
            Buffer.BlockCopy(body, 0, message, headerBytes.Length, body.Length);
            return message;
        }

        private OpenCifsServerSessionSetupResult BeginLegacySessionSetup(InitialSessionSetupToken initialToken, ServerSessionRecord? reauthenticationTarget)
        {
            OpenCifsNtlmNegotiateToken negotiateToken = initialToken.LegacyNegotiateToken!;
            SpnegoNegTokenInit initToken = initialToken.SpnegoInitToken!;
            byte[] serverChallenge = new byte[8];
            RandomNumberGenerator.Fill(serverChallenge);

            ServerSessionRecord sessionRecord = new ServerSessionRecord
            {
                SessionSetupFlavor = SessionSetupFlavor.LegacyOpenCifs,
                SpnegoMechanismTypes = (string[])initToken.MechanismTypes.Clone(),
                UserName = negotiateToken.UserName,
                UserDomain = negotiateToken.UserDomain,
                ServerChallenge = serverChallenge,
                ExpectedServerName = Options.ServerName,
                ExpectedUserDomain = negotiateToken.UserDomain
            };
            ulong assignedSessionId = RegisterSessionSetupRecord(sessionRecord, reauthenticationTarget);

            OpenCifsNtlmChallengeToken challengeToken = new OpenCifsNtlmChallengeToken
            {
                ServerChallenge = serverChallenge,
                ServerName = Options.ServerName,
                TargetDomain = negotiateToken.UserDomain
            };
            SpnegoNegTokenResp responseToken = SpnegoMechanismNegotiator.CreateNegotiationResponse(
                request: initToken,
                supportedMechanisms: new string[] { SpnegoMechanismOid.Ntlm },
                mechanismResponseToken: challengeToken.ToByteArray(),
                completed: false);
            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = Smb2SessionFlags.None,
                SecurityBuffer = SpnegoTokenCodec.EncodeNegTokenResp(responseToken)
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            return CreateSessionSetupResult(NtStatus.MoreProcessingRequired, assignedSessionId, response);
        }

        private OpenCifsServerSessionSetupResult BeginStandardSessionSetup(InitialSessionSetupToken initialToken, ServerSessionRecord? reauthenticationTarget)
        {
            byte[] serverChallenge = new byte[8];
            RandomNumberGenerator.Fill(serverChallenge);
            string expectedServerName = Options.ServerName;
            string expectedUserDomain = DetermineChallengeTargetDomain();
            NtlmChallengeMessage challengeMessage;

            try
            {
                challengeMessage = CreateStandardChallengeMessage(initialToken.StandardNegotiateMessage!, serverChallenge, expectedServerName, expectedUserDomain);
            }
            catch (ProtocolEncodingException)
            {
                return CreateSessionSetupResult(NtStatus.InvalidParameter, 0, new Smb2SessionSetupResponse());
            }

            byte[] challengeBytes = challengeMessage.ToByteArray();
            ServerSessionRecord sessionRecord = new ServerSessionRecord
            {
                SessionSetupFlavor = initialToken.Flavor,
                SpnegoMechanismTypes = initialToken.SpnegoInitToken == null
                    ? null
                    : (string[])initialToken.SpnegoInitToken.MechanismTypes.Clone(),
                ServerChallenge = serverChallenge,
                ExpectedServerName = expectedServerName,
                ExpectedUserDomain = expectedUserDomain,
                NegotiateMessage = initialToken.StandardNegotiateMessageBytes,
                ChallengeMessage = challengeBytes
            };
            ulong assignedSessionId = RegisterSessionSetupRecord(sessionRecord, reauthenticationTarget);

            byte[] responseSecurityBuffer = initialToken.Flavor == SessionSetupFlavor.RawNtlm
                ? challengeBytes
                : SpnegoTokenCodec.EncodeNegTokenResp(SpnegoMechanismNegotiator.CreateNegotiationResponse(
                    request: initialToken.SpnegoInitToken!,
                    supportedMechanisms: new string[] { SpnegoMechanismOid.Ntlm },
                    mechanismResponseToken: challengeBytes,
                    completed: false));

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = Smb2SessionFlags.None,
                SecurityBuffer = responseSecurityBuffer
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            return CreateSessionSetupResult(NtStatus.MoreProcessingRequired, assignedSessionId, response);
        }

        private OpenCifsServerSessionSetupResult FailSessionSetup(ulong sessionId, ServerSessionRecord sessionRecord, NtStatus status, string diagnostic)
        {
            WriteDiagnostic(diagnostic);
            ServerSessionRecord? reauthenticationTarget = sessionRecord.ReauthenticationTarget;

            if (reauthenticationTarget == null && sessionRecord.State.IsAuthenticated)
            {
                reauthenticationTarget = sessionRecord;
            }

            if (reauthenticationTarget != null)
            {
                // [MS-SMB2] 3.3.5.5.3: a failed reauthentication removes the session, closes every open in
                // Session.OpenTable, and frees its tree connects. The error response is still signed (or encrypted) with
                // the keys of the session it answers ([MS-SMB2] 3.3.4.1.1, 3.3.4.1.4).
                reauthenticationTarget.PendingReauthentication = null;

                if (CurrentRequest.Signed)
                {
                    RetainResponseSigningKey(sessionId, reauthenticationTarget);
                }

                if (CurrentRequest.Encrypted)
                {
                    RetainResponseEncryptionKey(sessionId, reauthenticationTarget);
                }

                // The opens are closed as in 3.3.4.17, so a pending CHANGE_NOTIFY completes with
                // STATUS_NOTIFY_CLEANUP ([MS-SMB2] 3.3.5.10), as at LOGOFF.
                _Sessions.TryRemove(sessionId, out _);
                CleanupSessionRecord(reauthenticationTarget, closeOpens: true);
                return CreateSessionSetupResult(status, sessionId, new Smb2SessionSetupResponse());
            }

            CleanupSessionRecord(sessionRecord);
            _Sessions.TryRemove(sessionId, out _);
            return CreateSessionSetupResult(status, sessionId, new Smb2SessionSetupResponse());
        }

        private OpenCifsServerSessionSetupResult CompleteLegacySessionSetup(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            SpnegoNegTokenResp responseToken;

            try
            {
                responseToken = SpnegoTokenCodec.DecodeNegTokenResp(request.SecurityBuffer);
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Legacy NTLM session setup failed because the SPNEGO response token was malformed.");
            }

            if (responseToken.ResponseToken == null)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Legacy NTLM session setup failed because the SPNEGO response token was empty.");
            }

            OpenCifsNtlmAuthenticateToken authenticateToken;

            try
            {
                authenticateToken = OpenCifsNtlmAuthenticateToken.ReadFrom(responseToken.ResponseToken);
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Legacy NTLM session setup failed because the authenticate token was malformed.");
            }

            if (!string.Equals(authenticateToken.UserName, sessionRecord.UserName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(authenticateToken.UserDomain, sessionRecord.UserDomain, StringComparison.OrdinalIgnoreCase))
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.LogonFailure, "Legacy NTLM session setup failed because the authenticate identity differs from the negotiate identity.");
            }

            NtStatus authenticationStatus = AuthenticateNtlmResponse(
                sessionRecord,
                authenticateToken.UserName,
                authenticateToken.UserDomain,
                string.Empty,
                authenticateToken.NtChallengeResponse,
                authenticateToken.LmChallengeResponse,
                isAnonymousShape: false,
                out NtlmV2ChallengeResponseSet? verifiedResponseSet);

            if (authenticationStatus != NtStatus.Success)
            {
                return FailSessionSetup(sessionId, sessionRecord, authenticationStatus, "Legacy NTLM session setup failed with " + authenticationStatus + ".");
            }

            return FinishSessionSetup(
                sessionId,
                request,
                sessionRecord,
                authenticateToken.UserName,
                authenticateToken.UserDomain,
                string.Empty,
                verifiedResponseSet?.SessionBaseKey,
                verifiedResponseSet?.SessionBaseKey,
                mechanismListMic: null,
                encodeSpnegoResponse: true);
        }

        private OpenCifsServerSessionSetupResult CompleteStandardSessionSetup(ulong sessionId, Smb2SessionSetupRequest request, ServerSessionRecord sessionRecord)
        {
            if (!TryExtractStandardAuthenticateToken(
                request.SecurityBuffer,
                sessionRecord.SessionSetupFlavor,
                out byte[]? authenticateBytes,
                out NtStatus extractionStatus) || authenticateBytes == null)
            {
                return FailSessionSetup(sessionId, sessionRecord, extractionStatus, "Standard NTLM session setup failed during authenticate-token extraction with status " + extractionStatus + ".");
            }

            NtlmAuthenticateMessage authenticateMessage;

            try
            {
                authenticateMessage = NtlmAuthenticateMessage.ReadFrom(authenticateBytes);
            }
            catch (ProtocolEncodingException)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Standard NTLM session setup failed because the authenticate message was malformed.");
            }

            string userName = authenticateMessage.UserName;
            string userDomain = authenticateMessage.DomainName;
            string workstation = authenticateMessage.Workstation;

            // [MS-NLMP] 3.2.5.1.2: an anonymous AUTHENTICATE carries an empty user name, an empty NtChallengeResponse,
            // and an empty or Z(1) LmChallengeResponse.
            bool isAnonymousShape = userName.Length == 0 &&
                authenticateMessage.NtChallengeResponse.Length == 0 &&
                (authenticateMessage.LmChallengeResponse.Length == 0 ||
                    (authenticateMessage.LmChallengeResponse.Length == 1 && authenticateMessage.LmChallengeResponse[0] == 0));

            NtStatus authenticationStatus = AuthenticateNtlmResponse(
                sessionRecord,
                userName,
                userDomain,
                workstation,
                authenticateMessage.NtChallengeResponse,
                authenticateMessage.LmChallengeResponse,
                isAnonymousShape,
                out NtlmV2ChallengeResponseSet? verifiedResponseSet);

            if (authenticationStatus != NtStatus.Success)
            {
                return FailSessionSetup(sessionId, sessionRecord, authenticationStatus, "Standard NTLM session setup failed with " + authenticationStatus + " for '" + userDomain + "\\" + userName + "'.");
            }

            byte[]? exportedSessionKey = null;
            byte[]? mechanismListMic = null;

            if (verifiedResponseSet != null)
            {
                exportedSessionKey = verifiedResponseSet.SessionBaseKey;

                if ((authenticateMessage.Flags & NtlmNegotiateFlags.KeyExchange) != 0 &&
                    (authenticateMessage.Flags & (NtlmNegotiateFlags.Sign | NtlmNegotiateFlags.Seal)) != 0)
                {
                    if (authenticateMessage.EncryptedRandomSessionKey.Length == 0)
                    {
                        return FailSessionSetup(sessionId, sessionRecord, NtStatus.InvalidParameter, "Standard NTLM session setup failed because key exchange was negotiated without an encrypted random session key.");
                    }

                    exportedSessionKey = Rc4.Transform(verifiedResponseSet.SessionBaseKey, authenticateMessage.EncryptedRandomSessionKey);
                }

                if (authenticateMessage.MessageIntegrityCodeOffset != 0)
                {
                    if (sessionRecord.NegotiateMessage == null || sessionRecord.ChallengeMessage == null || authenticateMessage.MessageIntegrityCode == null)
                    {
                        return FailSessionSetup(sessionId, sessionRecord, NtStatus.LogonFailure, "Standard NTLM session setup failed because the MIC prerequisites were incomplete.");
                    }

                    byte[] authenticateBytesWithZeroMic = (byte[])authenticateBytes.Clone();
                    Array.Clear(authenticateBytesWithZeroMic, authenticateMessage.MessageIntegrityCodeOffset, 16);

                    if (!NtlmMessageIntegrityCode.Verify(
                        exportedSessionKey: exportedSessionKey,
                        negotiateMessage: sessionRecord.NegotiateMessage,
                        challengeMessage: sessionRecord.ChallengeMessage,
                        authenticateMessageWithZeroMic: authenticateBytesWithZeroMic,
                        messageIntegrityCode: authenticateMessage.MessageIntegrityCode))
                    {
                        return FailSessionSetup(sessionId, sessionRecord, NtStatus.LogonFailure, "Standard NTLM session setup failed because the NTLM MIC did not verify for '" + userDomain + "\\" + userName + "'.");
                    }
                }

                // [RFC4178] 5: a mechListMIC from the initiator is verified over the mechanism list it sent; one that
                // does not verify terminates the negotiation.
                if (sessionRecord.SessionSetupFlavor == SessionSetupFlavor.SpnegoNtlm &&
                    sessionRecord.SpnegoMechanismTypes != null &&
                    sessionRecord.SpnegoMechanismTypes.Length != 0)
                {
                    byte[]? clientMechanismListMic = TryReadSpnegoMechanismListMic(request.SecurityBuffer);

                    if (clientMechanismListMic != null)
                    {
                        byte[] expectedClientMic = ComputeSpnegoMechanismListMic(
                            sessionRecord.SpnegoMechanismTypes,
                            authenticateMessage.Flags,
                            exportedSessionKey,
                            serverToClient: false);

                        if (!CryptographicOperations.FixedTimeEquals(expectedClientMic, clientMechanismListMic))
                        {
                            return FailSessionSetup(sessionId, sessionRecord, NtStatus.LogonFailure, "SPNEGO session setup failed because the initiator's mechListMIC did not verify ([RFC4178] 5).");
                        }
                    }
                }

                if (sessionRecord.SessionSetupFlavor == SessionSetupFlavor.SpnegoNtlm &&
                    authenticateMessage.MessageIntegrityCodeOffset != 0 &&
                    sessionRecord.SpnegoMechanismTypes != null &&
                    sessionRecord.SpnegoMechanismTypes.Length != 0)
                {
                    mechanismListMic = ComputeSpnegoMechanismListMic(
                        sessionRecord.SpnegoMechanismTypes,
                        authenticateMessage.Flags,
                        exportedSessionKey,
                        serverToClient: true);
                }
            }

            return FinishSessionSetup(
                sessionId,
                request,
                sessionRecord,
                userName,
                userDomain,
                workstation,
                verifiedResponseSet?.SessionBaseKey,
                exportedSessionKey,
                mechanismListMic,
                encodeSpnegoResponse: sessionRecord.SessionSetupFlavor == SessionSetupFlavor.SpnegoNtlm);
        }

        private NtStatus AuthenticateNtlmResponse(
            ServerSessionRecord sessionRecord,
            string userName,
            string userDomain,
            string workstation,
            byte[] ntChallengeResponse,
            byte[] lmChallengeResponse,
            bool isAnonymousShape,
            out NtlmV2ChallengeResponseSet? verifiedResponseSet)
        {
            verifiedResponseSet = null;
            sessionRecord.IsGuest = false;
            sessionRecord.IsAnonymous = false;
            sessionRecord.Principal = null;

            if (isAnonymousShape)
            {
                if (!Options.AllowAnonymous)
                {
                    WriteDiagnostic("Anonymous NTLM authentication refused because AllowAnonymous is false.");
                    return NtStatus.LogonFailure;
                }

                sessionRecord.IsAnonymous = true;
                return NtStatus.Success;
            }

            if (userName.Length == 0)
            {
                WriteDiagnostic("NTLM authentication refused because the AUTHENTICATE message carried no user name.");
                return NtStatus.LogonFailure;
            }

            // NTLMv1, NTLM2 session security, and LM-only responses are never accepted.
            if (!NtlmV2Authentication.IsNtlmV2ChallengeResponse(ntChallengeResponse))
            {
                WriteDiagnostic("NTLM authentication refused because the NT challenge response is not NTLMv2 (NTLMv1 and LM are not supported).");
                return NtStatus.LogonFailure;
            }

            OpenCifsServerCredential? credential = ResolveCredential(userName, userDomain, workstation, out bool resolverFailed);

            // An unknown user is verified against a random decoy hash so that the work, and the answer, are the same
            // as for a known user with a wrong password.
            OpenCifsServerCredential effectiveCredential = credential ?? OpenCifsServerCredential.CreateUnknownUserDecoy();
            bool proofVerified = NtlmV2Authentication.TryVerifyChallengeResponseSet(
                effectiveCredential.NtHashSpan,
                userName,
                userDomain,
                sessionRecord.ServerChallenge,
                ntChallengeResponse,
                lmChallengeResponse,
                out NtlmV2ChallengeResponseSet? candidate);
            bool targetVerified = ValidateAuthenticateTokenTargetInfo(ntChallengeResponse, sessionRecord.ExpectedServerName, sessionRecord.ExpectedUserDomain);

            if (credential != null && proofVerified && targetVerified && candidate != null)
            {
                verifiedResponseSet = candidate;
                sessionRecord.Principal = credential.Principal;
                return NtStatus.Success;
            }

            if (credential == null &&
                !resolverFailed &&
                Options.AllowGuest &&
                (Options.MapUnknownUsersToGuest || string.Equals(userName, Options.GuestUserName, StringComparison.OrdinalIgnoreCase)))
            {
                sessionRecord.IsGuest = true;
                return NtStatus.Success;
            }

            return NtStatus.LogonFailure;
        }

        private OpenCifsServerSessionSetupResult FinishSessionSetup(
            ulong sessionId,
            Smb2SessionSetupRequest request,
            ServerSessionRecord sessionRecord,
            string userName,
            string userDomain,
            string workstation,
            byte[]? sessionBaseKey,
            byte[]? exportedSessionKey,
            byte[]? mechanismListMic,
            bool encodeSpnegoResponse,
            string spnegoMechanismOid = SpnegoMechanismOid.Ntlm,
            byte[]? finalResponseToken = null)
        {
            if (sessionRecord.ReauthenticationTarget != null)
            {
                return FinishReauthentication(sessionId, sessionRecord.ReauthenticationTarget, userName, userDomain, mechanismListMic, encodeSpnegoResponse, spnegoMechanismOid, finalResponseToken);
            }

            bool isGuestOrAnonymous = sessionRecord.IsGuest || sessionRecord.IsAnonymous;

            if (isGuestOrAnonymous)
            {
                // A guest or anonymous session has no session key, so it can neither sign nor encrypt. With signing
                // or encryption required it cannot meet Session.SigningRequired / Session.EncryptData and is refused
                // ([MS-SMB2] 3.3.5.5.3 steps 5, 10, and 11).
                bool clientRequiresSigning = (request.SecurityMode & Smb2SecurityMode.SigningRequired) != 0;
                bool encryptionRequired = Options.RequireEncryptionForSmb3 && _NegotiatedDialect.HasValue && _NegotiatedDialect.Value >= SmbDialect.Smb30;

                if (Options.RequireSigning || clientRequiresSigning || encryptionRequired)
                {
                    return FailSessionSetup(
                        sessionId,
                        sessionRecord,
                        NtStatus.AccessDenied,
                        (sessionRecord.IsGuest ? "Guest" : "Anonymous") + " session refused with STATUS_ACCESS_DENIED because " +
                        (Options.RequireSigning ? "RequireSigning is true" : clientRequiresSigning ? "the client requires signing" : "SMB 3.x encryption is required") +
                        " and the session has no session key.");
                }
            }
            else if (sessionBaseKey == null || exportedSessionKey == null)
            {
                return FailSessionSetup(sessionId, sessionRecord, NtStatus.LogonFailure, "Session setup failed because no session key was established.");
            }

            OpenCifsServerSessionIdentity identity = new OpenCifsServerSessionIdentity(
                sessionId,
                sessionRecord.IsAnonymous ? string.Empty : userName,
                userDomain,
                workstation,
                sessionRecord.IsGuest,
                sessionRecord.IsAnonymous,
                GetAuthenticationMechanism(sessionRecord.SessionSetupFlavor),
                hasSessionKey: !isGuestOrAnonymous,
                sessionRecord.Principal);

            NtStatus? callbackStatus = InvokeAuthenticatedSessionCallback(identity, sessionRecord.SessionSetupFlavor);

            if (callbackStatus.HasValue && callbackStatus.Value != NtStatus.Success)
            {
                return FailSessionSetup(sessionId, sessionRecord, callbackStatus.Value, "The authenticated-session callback rejected session " + sessionId + " with " + callbackStatus.Value + ".");
            }

            sessionRecord.UserName = identity.UserName;
            sessionRecord.UserDomain = userDomain;
            sessionRecord.Identity = identity;
            Smb2SessionFlags sessionFlags;

            if (isGuestOrAnonymous)
            {
                sessionRecord.SessionBaseKey = null;
                sessionRecord.SessionKey = null;
                sessionRecord.EncryptionKey = null;
                sessionRecord.DecryptionKey = null;
                sessionRecord.EncryptData = false;
                sessionFlags = sessionRecord.IsGuest ? Smb2SessionFlags.IsGuest : Smb2SessionFlags.IsNull;
            }
            else
            {
                sessionRecord.SessionBaseKey = sessionBaseKey;
                ApplyAuthenticatedSessionKeys(sessionRecord, exportedSessionKey!);
                sessionFlags = sessionRecord.EncryptData ? Smb2SessionFlags.EncryptData : Smb2SessionFlags.None;
            }

            sessionRecord.State.Authenticate();
            Volatile.Write(ref _SessionAuthenticated, 1);
            sessionRecord.PreauthHash = null;

            byte[] responseSecurityBuffer = encodeSpnegoResponse
                ? SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    NegotiationState = SpnegoNegState.AcceptCompleted,
                    SupportedMechanism = spnegoMechanismOid,
                    ResponseToken = finalResponseToken,
                    MechanismListMic = mechanismListMic
                })
                : finalResponseToken ?? Array.Empty<byte>();

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = sessionFlags,
                SecurityBuffer = responseSecurityBuffer
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            WriteDiagnostic(
                GetAuthMechanismName(sessionRecord.SessionSetupFlavor) + " session setup authenticated session " + sessionId + " for '" + userDomain + "\\" + identity.UserName + "'" +
                (identity.IsGuest ? " as guest" : identity.IsAnonymous ? " as anonymous" : string.Empty) + ".");
            return CreateSessionSetupResult(NtStatus.Success, sessionId, response);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.5.3 for a reauthentication that the GSS exchange accepted. Session.SecurityContext is not NULL,
        /// so "no changes are necessary" to it (step 3) and the session keeps its user, guest and anonymous state; the
        /// existing Session.SessionKey is retained (3.3.5.5.2, step 6 sets it only "if Session.SessionKey is NULL"); the
        /// signing, application, encryption and decryption keys are not regenerated (steps 7, 8 and 11 apply only when
        /// "the request is not for session reauthentication"). The final response is signed with the existing
        /// Session.SigningKey (step 12). Because the security context is kept, a reauthentication with another user's
        /// credentials does not change the identity the session acts as.
        /// </summary>
        private OpenCifsServerSessionSetupResult FinishReauthentication(
            ulong sessionId,
            ServerSessionRecord sessionRecord,
            string userName,
            string userDomain,
            byte[]? mechanismListMic,
            bool encodeSpnegoResponse,
            string spnegoMechanismOid,
            byte[]? finalResponseToken)
        {
            sessionRecord.PendingReauthentication = null;
            Smb2SessionFlags sessionFlags;

            if (sessionRecord.IsGuest)
            {
                sessionFlags = Smb2SessionFlags.IsGuest;
            }
            else if (sessionRecord.IsAnonymous)
            {
                sessionFlags = Smb2SessionFlags.IsNull;
            }
            else
            {
                sessionFlags = sessionRecord.EncryptData ? Smb2SessionFlags.EncryptData : Smb2SessionFlags.None;
            }

            byte[] responseSecurityBuffer = encodeSpnegoResponse
                ? SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp
                {
                    NegotiationState = SpnegoNegState.AcceptCompleted,
                    SupportedMechanism = spnegoMechanismOid,
                    ResponseToken = finalResponseToken,
                    MechanismListMic = mechanismListMic
                })
                : finalResponseToken ?? Array.Empty<byte>();

            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse
            {
                SessionFlags = sessionFlags,
                SecurityBuffer = responseSecurityBuffer
            };
            Smb2SessionSetupResponseValidator.Validate(response);
            WriteDiagnostic(
                "Session setup reauthenticated session " + sessionId + " with credentials of '" + userDomain + "\\" + userName +
                "'; the session keeps the identity '" + sessionRecord.UserDomain + "\\" + sessionRecord.UserName + "' and its keys.");
            return CreateSessionSetupResult(NtStatus.Success, sessionId, response);
        }

        private static OpenCifsServerAuthenticationMechanism GetAuthenticationMechanism(SessionSetupFlavor flavor)
        {
            switch (flavor)
            {
                case SessionSetupFlavor.RawNtlm:
                    return OpenCifsServerAuthenticationMechanism.RawNtlm;
                case SessionSetupFlavor.LegacyOpenCifs:
                    return OpenCifsServerAuthenticationMechanism.LegacyOpenCifsNtlm;
                case SessionSetupFlavor.SpnegoKerberos:
                    return OpenCifsServerAuthenticationMechanism.SpnegoKerberos;
                case SessionSetupFlavor.RawKerberos:
                    return OpenCifsServerAuthenticationMechanism.RawKerberos;
                default:
                    return OpenCifsServerAuthenticationMechanism.SpnegoNtlm;
            }
        }

        private OpenCifsServerCredential? ResolveCredential(string userName, string userDomain, string workstation, out bool resolverFailed)
        {
            resolverFailed = false;
            OpenCifsServerCredential? registered = _RegisteredAccounts.Resolve(userName, userDomain);

            if (registered != null)
            {
                return registered;
            }

            IOpenCifsCredentialResolver? resolver = Options.CredentialResolver;

            if (resolver == null)
            {
                return null;
            }

            string key = GetCredentialLookupKey(userName, userDomain, workstation);

            OpenCifsServerCredentialLookup? prefetched;

            RequestContext context = CurrentRequest;

            lock (context.PrefetchedCredentials)
            {
                if (context.PrefetchedCredentials.TryGetValue(key, out prefetched))
                {
                    context.PrefetchedCredentials.Remove(key);
                }
            }

            if (prefetched != null)
            {
                resolverFailed = prefetched.Failed;
                return prefetched.Credential;
            }

            // Direct host callers that bypass the direct-TCP server resolve synchronously here; the direct-TCP server
            // resolves before it takes the dispatch gate (see PrefetchSessionSetupCredentialsAsync).
            try
            {
                ValueTask<OpenCifsServerCredential?> pending = resolver.ResolveAsync(new OpenCifsServerCredentialRequest(userName, userDomain, workstation), CancellationToken.None);
                return pending.IsCompletedSuccessfully ? pending.Result : pending.AsTask().GetAwaiter().GetResult();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                resolverFailed = true;
                WriteDiagnostic("The credential resolver failed for '" + userDomain + "\\" + userName + "': " + exception.GetType().Name + ": " + exception.Message);
                return null;
            }
        }

        private static string GetCredentialLookupKey(string userName, string userDomain, string workstation)
        {
            return userName.ToUpperInvariant() + "\\" + userDomain.ToUpperInvariant() + "\\" + workstation.ToUpperInvariant();
        }

        private static OpenCifsServerSessionSetupResult CreateSessionSetupResult(NtStatus status, ulong sessionId, Smb2SessionSetupResponse response)
        {
            return new OpenCifsServerSessionSetupResult
            {
                Status = status,
                SessionId = sessionId,
                Response = response
            };
        }

        private NtStatus? InvokeAuthenticatedSessionCallback(OpenCifsServerSessionIdentity identity, SessionSetupFlavor flavor)
        {
            if (Options.RequestCallbacks?.AuthenticatedSessionCallback == null)
            {
                return null;
            }

            return Options.RequestCallbacks.AuthenticatedSessionCallback(new OpenCifsServerAuthenticatedSessionContext
            {
                SessionId = identity.SessionId,
                UserName = identity.UserName,
                UserDomain = identity.UserDomain,
                AuthenticationFlavor = flavor.ToString(),
                Identity = identity
            });
        }

        private Smb2HeaderFlags GetAllowedPriorityFlags()
        {
            // [MS-SMB2] 2.2.1.2: SMB2_FLAGS_PRIORITY_MASK is valid for SMB 3.1.1; clients such as smbclient set it on
            // every request. The server accepts and ignores the priority value.
            return _NegotiatedDialect == SmbDialect.Smb311 ? Smb2HeaderFlags.PriorityMask : Smb2HeaderFlags.None;
        }

        private void WriteDiagnostic(string message)
        {
            Options.DiagnosticLogger?.Invoke(message);
        }

        private static OpenCifsServerOperationResult<TResponse> CreateOperationResult<TResponse>(NtStatus status, TResponse response)
            where TResponse : class
        {
            return new OpenCifsServerOperationResult<TResponse>
            {
                Status = status,
                Response = response
            };
        }

        private ushort DetermineCreditsToGrant(ushort requestedCredits)
        {
            int remainingCapacity = Options.MaximumCredits - _Credits.AvailableCredits;
            int boundedGrant = Math.Clamp(requestedCredits, 1, Math.Max(1, remainingCapacity));
            return unchecked((ushort)boundedGrant);
        }

        private int DetermineCreditsToConsume(Smb2Header requestHeader)
        {
            if (requestHeader == null)
            {
                throw new ArgumentNullException(nameof(requestHeader), "RequestHeader cannot be null.");
            }

            if (requestHeader.Command == Smb2Command.Cancel)
            {
                return 0;
            }

            // [MS-SMB2] 2.2.1: on 2.0.2 CreditCharge is reserved and the receiver MUST ignore it; from 2.1 a request
            // consumes CreditCharge sequence numbers, whatever the command ([MS-SMB2] 3.3.5.2.3).
            if (requestHeader.CreditCharge == 0 || _NegotiatedDialect == null || _NegotiatedDialect.Value < SmbDialect.Smb21)
            {
                return 1;
            }

            return requestHeader.CreditCharge;
        }

        private void ReserveMessageIdRange(ulong startingMessageId, int creditsToConsume, string argumentName)
        {
            for (int index = 0; index < creditsToConsume; index++)
            {
                ulong messageId = startingMessageId + unchecked((ulong)index);

                if (!_AvailableMessageIds.Remove(messageId))
                {
                    throw new ProtocolValidationException("The SMB2 request message identifier is outside the current server credit window.", argumentName);
                }
            }
        }

        private static uint GetImplementedReadWriteSizeForDialect(SmbDialect dialect)
        {
            return Smb2CreditChargeHelper.GetImplementedReadWriteSize(dialect);
        }

        private uint GetImplementedReadWriteSizeForCurrentDialect()
        {
            return GetImplementedReadWriteSizeForDialect(_NegotiatedDialect ?? SmbDialect.Smb2002);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.2.5: when Connection.SupportsMultiCredit is TRUE, a CreditCharge of zero with a payload or
        /// maximum response above 64 KiB, or a CreditCharge below the 3.1.5.2 charge, fails the request with
        /// STATUS_INVALID_PARAMETER.
        /// </summary>
        private void ValidateCreditCharge(Smb2Header requestHeader, ulong payloadSize, string argumentName)
        {
            ValidateReadWriteCreditCharge(requestHeader, (uint)Math.Min(payloadSize, UInt32.MaxValue), argumentName);
        }

        private void ValidateReadWriteCreditCharge(Smb2Header requestHeader, uint length, string argumentName)
        {
            if (!IsCreditChargeSufficient(requestHeader, length))
            {
                throw new ProtocolValidationException("The SMB2 request CreditCharge is too small for the bounded large-I/O length.", argumentName);
            }
        }

        private bool IsCreditChargeSufficient(Smb2Header requestHeader, uint length)
        {
            ushort expectedCredits = Smb2CreditChargeHelper.GetRequiredReadWriteCredits(_NegotiatedDialect, length);
            return requestHeader.CreditCharge == 0 ? expectedCredits <= 1 : requestHeader.CreditCharge >= expectedCredits;
        }

        private void GrantCredits(ushort creditCount)
        {
            _Credits.Grant(creditCount);

            for (ushort index = 0; index < creditCount; index++)
            {
                _AvailableMessageIds.Add(_NextMessageIdToGrant);
                _NextMessageIdToGrant++;
            }
        }

        private RequestState GetPendingRequest(ulong messageId)
        {
            if (!_PendingRequests.TryGetValue(messageId, out RequestState? requestState))
            {
                throw new ProtocolValidationException("The SMB2 response header does not match any accepted request on this host.", nameof(messageId));
            }

            return requestState;
        }

        private bool TryGetPendingRequestByAsyncId(ulong asyncId, out RequestState? requestState)
        {
            foreach (RequestState candidate in _PendingRequests.Values)
            {
                if (candidate.AsyncId == asyncId)
                {
                    requestState = candidate;
                    return true;
                }
            }

            requestState = null;
            return false;
        }

        private bool TryGetSessionSigningKey(ulong sessionId, out byte[]? signingKey)
        {
            if (_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord != null &&
                sessionRecord.State.IsAuthenticated &&
                sessionRecord.SessionKey != null &&
                sessionRecord.SessionKey.Length != 0)
            {
                signingKey = sessionRecord.SessionKey;
                return true;
            }

            signingKey = null;
            return false;
        }

        private bool TryGetGlobalSessionSigningKey(ulong sessionId, out byte[]? signingKey, out SigningAlgorithmId algorithm)
        {
            IReadOnlyList<OpenCifsServerHost> hosts = _SharedState.Hosts;

            for (int index = 0; index < hosts.Count; index++)
            {
                if (!ReferenceEquals(hosts[index], this) && hosts[index].TryGetSessionSigningKey(sessionId, out signingKey))
                {
                    algorithm = hosts[index].GetNegotiatedSigningAlgorithm();
                    return true;
                }
            }

            signingKey = null;
            algorithm = SigningAlgorithmId.HmacSha256;
            return false;
        }

        private bool TryGetSessionEncryptionKey(ulong sessionId, out byte[]? encryptionKey)
        {
            if (_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord != null &&
                sessionRecord.State.IsAuthenticated &&
                (sessionRecord.EncryptData || sessionRecord.LastRequestEncrypted) &&
                sessionRecord.EncryptionKey != null &&
                sessionRecord.EncryptionKey.Length != 0)
            {
                encryptionKey = sessionRecord.EncryptionKey;
                return true;
            }

            encryptionKey = null;
            return false;
        }

        private bool TryGetSessionDecryptionKey(ulong sessionId, out byte[]? decryptionKey)
        {
            if (_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord != null &&
                sessionRecord.State.IsAuthenticated &&
                sessionRecord.DecryptionKey != null &&
                sessionRecord.DecryptionKey.Length != 0)
            {
                decryptionKey = sessionRecord.DecryptionKey;
                return true;
            }

            decryptionKey = null;
            return false;
        }

        private bool IsSessionEncryptionActive(ulong sessionId)
        {
            return sessionId != 0 &&
                _Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord != null &&
                sessionRecord.State.IsAuthenticated &&
                sessionRecord.EncryptData;
        }

        private bool IsSessionResponseEncryptionRequested(ulong sessionId)
        {
            return sessionId != 0 &&
                _Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord) &&
                sessionRecord != null &&
                sessionRecord.State.IsAuthenticated &&
                sessionRecord.LastRequestEncrypted &&
                sessionRecord.EncryptionKey != null;
        }

        private SmbDialect GetMaximumImplementedDialect()
        {
            return SmbDialect.Smb311;
        }

        private Smb2GlobalCapabilities GetNegotiatedServerCapabilities(SmbDialect negotiatedDialect, Smb2GlobalCapabilities clientCapabilities)
        {
            Smb2GlobalCapabilities capabilities = Smb2GlobalCapabilities.None;

            if (negotiatedDialect >= SmbDialect.Smb21)
            {
                capabilities |= Smb2GlobalCapabilities.LargeMtu | Smb2GlobalCapabilities.Leasing;

                if (HasAnyDfsReferrals())
                {
                    capabilities |= Smb2GlobalCapabilities.Dfs;
                }
            }

            // [MS-SMB2] 3.3.5.4: SMB2_GLOBAL_CAP_DIRECTORY_LEASING is advertised when the dialect belongs to the SMB 3.x
            // family, the server supports directory leasing, and the client set the capability.
            if (negotiatedDialect >= SmbDialect.Smb30 &&
                Options.EnableDirectoryLeasing &&
                (clientCapabilities & Smb2GlobalCapabilities.DirectoryLeasing) != 0)
            {
                capabilities |= Smb2GlobalCapabilities.DirectoryLeasing;
            }

            // [MS-SMB2] 3.3.5.4: SMB2_GLOBAL_CAP_ENCRYPTION is advertised only for SMB 3.0 and 3.0.2, and only when the
            // client set it. For SMB 3.1.1 encryption is negotiated through SMB2_ENCRYPTION_CAPABILITIES instead.
            if ((negotiatedDialect == SmbDialect.Smb30 || negotiatedDialect == SmbDialect.Smb302) &&
                (clientCapabilities & Smb2GlobalCapabilities.Encryption) != 0)
            {
                capabilities |= Smb2GlobalCapabilities.Encryption;
            }

            return capabilities;
        }

        private bool IsConnectionEncryptionCapable()
        {
            if (!_NegotiatedDialect.HasValue || _NegotiatedDialect.Value < SmbDialect.Smb30)
            {
                return false;
            }

            if (_NegotiatedDialect.Value == SmbDialect.Smb311)
            {
                // Connection.ServerCapabilities gains SMB2_GLOBAL_CAP_ENCRYPTION when Connection.CipherId is nonzero.
                return _Smb311Cipher.HasValue;
            }

            return (_NegotiatedServerCapabilities & Smb2GlobalCapabilities.Encryption) != 0 &&
                (_NegotiatedClientCapabilities & Smb2GlobalCapabilities.Encryption) != 0;
        }

        private bool ShouldEnableSessionEncryptionForNegotiatedSession()
        {
            return Options.RequireEncryptionForSmb3 && IsConnectionEncryptionCapable();
        }

        private void ApplyAuthenticatedSessionKeys(ServerSessionRecord sessionRecord, byte[] sessionKey)
        {
            if (sessionRecord == null)
            {
                throw new ArgumentNullException(nameof(sessionRecord), "SessionRecord cannot be null.");
            }

            if (sessionKey == null)
            {
                throw new ArgumentNullException(nameof(sessionKey), "SessionKey cannot be null.");
            }

            if (_NegotiatedDialect == null || _NegotiatedDialect.Value < SmbDialect.Smb30)
            {
                // [MS-SMB2] 3.3.5.5.3 step 6, 3.3.1.8: Session.SessionKey is the first 16 bytes of the GSS key, right-
                // padded with zeros (a Kerberos AES-256 key is 32 bytes; an NTLM key is 16).
                sessionRecord.SessionKey = new byte[16];
                Buffer.BlockCopy(sessionKey, 0, sessionRecord.SessionKey, 0, Math.Min(16, sessionKey.Length));
                sessionRecord.EncryptionKey = null;
                sessionRecord.DecryptionKey = null;
                sessionRecord.EncryptData = false;
                return;
            }

            // [MS-SMB2] 3.3.5.5.3 step 6: Session.SessionKey is the first 16 bytes of the GSS key (right-padded with
            // zeros); FullSessionKey is the whole key and feeds the AES-256 cipher keys.
            byte[] truncatedSessionKey = new byte[16];
            Buffer.BlockCopy(sessionKey, 0, truncatedSessionKey, 0, Math.Min(16, sessionKey.Length));
            SmbKeyDerivationInputs derivationInputs = new SmbKeyDerivationInputs
            {
                SessionKey = truncatedSessionKey,
                FullSessionKey = (byte[])sessionKey.Clone(),
                Dialect = _NegotiatedDialect.Value,
                CipherAlgorithmId = _NegotiatedCipher
            };

            if (_NegotiatedDialect.Value == SmbDialect.Smb311)
            {
                if (sessionRecord.PreauthHash == null)
                {
                    throw new OpenCifsServerStateException("SMB 3.1.1 session key derivation requires the session preauthentication integrity hash.");
                }

                derivationInputs.PreauthIntegrityHash = sessionRecord.PreauthHash.CurrentHash;
            }

            sessionRecord.SessionKey = SmbSessionKeyDerivation.DeriveSigningKey(derivationInputs);
            sessionRecord.EncryptionKey = null;
            sessionRecord.DecryptionKey = null;
            sessionRecord.EncryptData = false;

            if (IsConnectionEncryptionCapable())
            {
                sessionRecord.EncryptionKey = SmbSessionKeyDerivation.DeriveEncryptionKey(derivationInputs);
                sessionRecord.DecryptionKey = SmbSessionKeyDerivation.DeriveDecryptionKey(derivationInputs);
                sessionRecord.EncryptData = ShouldEnableSessionEncryptionForNegotiatedSession();
            }
        }

        private IMessageSigner CreateNegotiatedMessageSigner()
        {
            return MessageSignerFactory.Create(GetNegotiatedSigningAlgorithm());
        }

        private SigningAlgorithmId GetNegotiatedSigningAlgorithm()
        {
            if (_NegotiatedDialect == null || _NegotiatedDialect.Value < SmbDialect.Smb30)
            {
                return SigningAlgorithmId.HmacSha256;
            }

            // [MS-SMB2] 3.1.4.1: SMB 3.1.1 uses Connection.SigningAlgorithmId (AES-CMAC when no signing context was
            // negotiated); SMB 3.0 and 3.0.2 always use AES-CMAC.
            return _NegotiatedDialect.Value == SmbDialect.Smb311 ? _NegotiatedSigningAlgorithm : SigningAlgorithmId.AesCmac;
        }

        private bool TryGetResponseSigningKey(ulong sessionId, out byte[]? signingKey, out bool retainedSigningKey)
        {
            if (TryGetSessionSigningKey(sessionId, out signingKey))
            {
                retainedSigningKey = false;
                return true;
            }

            if (_RetainedResponseSigningKeys.TryGetValue(sessionId, out byte[]? retainedKey) &&
                retainedKey != null &&
                retainedKey.Length != 0)
            {
                signingKey = retainedKey;
                retainedSigningKey = true;
                return true;
            }

            signingKey = null;
            retainedSigningKey = false;
            return false;
        }

        private bool TryGetResponseEncryptionKey(ulong sessionId, out byte[]? encryptionKey, out bool retainedEncryptionKey)
        {
            if (TryGetSessionEncryptionKey(sessionId, out encryptionKey))
            {
                retainedEncryptionKey = false;
                return true;
            }

            if (_RetainedResponseEncryptionKeys.TryGetValue(sessionId, out byte[]? retainedKey) &&
                retainedKey != null &&
                retainedKey.Length != 0)
            {
                encryptionKey = retainedKey;
                retainedEncryptionKey = true;
                return true;
            }

            encryptionKey = null;
            retainedEncryptionKey = false;
            return false;
        }

        private void RetainResponseSigningKey(ulong sessionId, ServerSessionRecord sessionRecord)
        {
            if (sessionRecord.SessionKey == null || sessionRecord.SessionKey.Length == 0)
            {
                _RetainedResponseSigningKeys.TryRemove(sessionId, out _);
                return;
            }

            _RetainedResponseSigningKeys[sessionId] = (byte[])sessionRecord.SessionKey.Clone();
        }

        private void RetainResponseEncryptionKey(ulong sessionId, ServerSessionRecord sessionRecord)
        {
            if (sessionRecord.EncryptionKey == null || sessionRecord.EncryptionKey.Length == 0 || (!sessionRecord.EncryptData && !sessionRecord.LastRequestEncrypted))
            {
                _RetainedResponseEncryptionKeys.TryRemove(sessionId, out _);
                return;
            }

            _RetainedResponseEncryptionKeys[sessionId] = (byte[])sessionRecord.EncryptionKey.Clone();
        }

        private bool TryGetEncryptedResponsePacketSessionId(Smb2CompoundPacket responsePacket, out ulong sessionId)
        {
            sessionId = 0;

            if (responsePacket.Entries.Count == 0)
            {
                return false;
            }

            ulong candidateSessionId = responsePacket.Entries[0].Header.SessionId;

            if (candidateSessionId == 0 ||
                (!IsSessionEncryptionActive(candidateSessionId) &&
                 !IsSessionResponseEncryptionRequested(candidateSessionId) &&
                 !_RetainedResponseEncryptionKeys.ContainsKey(candidateSessionId)))
            {
                return false;
            }

            for (int index = 0; index < responsePacket.Entries.Count; index++)
            {
                Smb2Header header = responsePacket.Entries[index].Header;

                if (header.SessionId != candidateSessionId)
                {
                    throw new OpenCifsServerStateException("The bounded SMB3 encrypted response path does not support compounded packets that mix SMB2 session identifiers.");
                }

                if (header.Command == Smb2Command.Negotiate)
                {
                    return false;
                }

                // [MS-SMB2] 3.3.4.1.4: Session.EncryptData alone does not encrypt a SESSION_SETUP response, but any
                // response to an encrypted request (a reauthentication of an encrypting session) is encrypted.
                if (header.Command == Smb2Command.SessionSetup &&
                    !IsSessionResponseEncryptionRequested(candidateSessionId) &&
                    !_RetainedResponseEncryptionKeys.ContainsKey(candidateSessionId))
                {
                    return false;
                }
            }

            sessionId = candidateSessionId;
            return true;
        }

        private static bool IsCreateContextName(Smb2CreateContext createContext, byte b0, byte b1, byte b2, byte b3)
        {
            return createContext.Name.Length == 4 &&
                createContext.Name[0] == b0 &&
                createContext.Name[1] == b1 &&
                createContext.Name[2] == b2 &&
                createContext.Name[3] == b3;
        }

        private bool ShouldRequireSignedRequest(Smb2Header requestHeader, out byte[]? signingKey)
        {
            signingKey = null;

            if (requestHeader.SessionId == 0 ||
                requestHeader.Command == Smb2Command.Negotiate ||
                requestHeader.Command == Smb2Command.SessionSetup)
            {
                return false;
            }

            if (!TryGetSessionSigningKey(requestHeader.SessionId, out signingKey))
            {
                return false;
            }

            if (IsSessionEncryptionActive(requestHeader.SessionId))
            {
                return false;
            }

            return Options.RequireSigning || IsSessionSigningRequired();
        }

        private bool IsSessionSigningRequired()
        {
            return (_NegotiatedServerSecurityMode & Smb2SecurityMode.SigningRequired) != 0 ||
                (_NegotiatedClientSecurityMode & Smb2SecurityMode.SigningRequired) != 0;
        }

        /// <summary>
        /// Header of an oplock or lease break notification ([MS-SMB2] 3.3.4.6, 3.3.4.7): MessageId 0xFFFFFFFFFFFFFFFF,
        /// TreeId zero, not signed. An oplock break names the session of the open; a lease break names no session,
        /// unless the session encrypts, in which case the session identifier selects the key that encrypts it
        /// ([MS-SMB2] 3.3.4.1.4).
        /// </summary>
        private Smb2Header CreateBreakNotificationHeader(ulong sessionId, bool isLeaseBreak)
        {
            Smb2Header header = new Smb2Header
            {
                CreditCharge = 0,
                Status = NtStatus.Success,
                Command = Smb2Command.OplockBreak,
                CreditRequest = 0,
                Flags = Smb2HeaderFlags.ServerToRedir,
                NextCommand = 0,
                MessageId = UInt64.MaxValue,
                TreeId = 0,
                SessionId = !isLeaseBreak || IsSessionEncryptionActive(sessionId) ? sessionId : 0,
                Signature = new byte[16]
            };
            Smb2HeaderValidator.Validate(header);
            return header;
        }

        private Smb2Header CreateInterimAsyncResponseHeader(Smb2Header requestHeader)
        {
            lock (_ConnectionSync)
            {
                return CreateInterimAsyncResponseHeaderCore(requestHeader);
            }
        }

        private Smb2Header CreateInterimAsyncResponseHeaderCore(Smb2Header requestHeader)
        {
            RequestState requestState = GetPendingRequest(requestHeader.MessageId);

            if (requestState.Command != requestHeader.Command)
            {
                throw new ProtocolValidationException("The accepted SMB2 request does not match the interim async response command.", nameof(requestHeader));
            }

            ushort creditsGranted = DetermineCreditsToGrant(requestHeader.CreditRequest);
            GrantCredits(creditsGranted);

            ulong asyncId = _NextAsyncId++;
            requestState.MarkAsync(asyncId);

            Smb2Header responseHeader = new Smb2Header
            {
                CreditCharge = 0,
                Status = NtStatus.Pending,
                Command = requestHeader.Command,
                CreditRequest = creditsGranted,
                Flags = Smb2HeaderFlags.ServerToRedir | Smb2HeaderFlags.AsyncCommand | (requestHeader.Flags & Smb2HeaderFlags.Signed),
                NextCommand = 0,
                MessageId = requestHeader.MessageId,
                AsyncId = asyncId,
                SessionId = requestHeader.SessionId,
                Signature = new byte[16]
            };

            Smb2HeaderValidator.Validate(responseHeader);
            return responseHeader;
        }

        /// <summary>
        /// CHANGE_NOTIFY inside a compounded request ([MS-SMB2] 3.3.5.2.7): the server may fail an operation in a chain
        /// that needs asynchronous processing. As Windows servers do (3.3.5.2.7 behavior note), it fails one that is
        /// not last with STATUS_INTERNAL_ERROR; the last one is processed like a lone request, so it completes at once
        /// or is answered with an interim response (3.3.4.2) inside the compounded response and completes later.
        /// </summary>
        private Smb2CompoundPacketEntry HandleCompoundedChangeNotify(Smb2Header requestHeader, Smb2ChangeNotifyRequest request, bool isLastEntry, Smb2HeaderFlags responseFlags)
        {
            OpenCifsServerAsyncResponse result;

            try
            {
                Smb2ChangeNotifyRequestValidator.Validate(request);
            }
            catch (ProtocolValidationException)
            {
                return CreateCompoundedChangeNotifyError(requestHeader, NtStatus.InvalidParameter, responseFlags);
            }

            if (!isLastEntry)
            {
                return CreateCompoundedChangeNotifyError(requestHeader, NtStatus.InternalError, responseFlags);
            }

            result = HandleChangeNotifyCore(requestHeader, request);
            result.Header.Flags |= responseFlags;
            return new Smb2CompoundPacketEntry(result.Header, result.Payload);
        }

        private Smb2CompoundPacketEntry CreateCompoundedChangeNotifyError(Smb2Header requestHeader, NtStatus status, Smb2HeaderFlags responseFlags)
        {
            Smb2ErrorResponse errorResponse = new Smb2ErrorResponse();
            Smb2ErrorResponseValidator.Validate(errorResponse);
            return new Smb2CompoundPacketEntry(
                CreateResponseHeader(requestHeader, status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId, additionalFlags: responseFlags),
                errorResponse.ToByteArray());
        }

        private OpenCifsServerAsyncResponse CreateChangeNotifyErrorResponse(Smb2Header requestHeader, NtStatus status, ulong sessionId, uint treeId)
        {
            Smb2ErrorResponse errorResponse = new Smb2ErrorResponse();
            Smb2ErrorResponseValidator.Validate(errorResponse);
            return new OpenCifsServerAsyncResponse
            {
                Header = CreateResponseHeader(requestHeader, status, sessionId: sessionId, treeId: treeId),
                Payload = errorResponse.ToByteArray()
            };
        }

        private async Task<Smb2CompoundPacketEntry> HandleCompoundRequestEntryAsync(Smb2CompoundPacketEntry requestEntry, CancellationToken cancellationToken)
        {
            Smb2Command command = requestEntry.Header.Command;
            long startTimestamp = Stopwatch.GetTimestamp();
            Activity? activity = OpenCifsServerTelemetry.StartCommand(requestEntry.Header);

            // ValidateRequestPacket verified the signature of every signed entry it was given.
            RequestContext requestContext = CurrentRequest;
            requestContext.Signed = !requestContext.Encrypted && (requestEntry.Header.Flags & Smb2HeaderFlags.Signed) != 0;

            try
            {
                Smb2CompoundPacketEntry responseEntry = TryCreateFailedRequestEntry(requestEntry.Header, out Smb2CompoundPacketEntry? failedEntry) && failedEntry != null
                    ? failedEntry
                    : await HandleWellFormedOrFailAsync(requestEntry, cancellationToken).ConfigureAwait(false);
                OpenCifsServerTelemetry.CompleteCommand(command, responseEntry.Header.Status, startTimestamp, activity);
                return responseEntry;
            }
            catch (Exception exception)
            {
                OpenCifsServerTelemetry.FailCommand(command, exception, startTimestamp, activity);
                throw;
            }
            finally
            {
                activity?.Dispose();
            }
        }

        private async Task<Smb2CompoundPacketEntry> HandleCompoundRequestEntryCoreAsync(Smb2CompoundPacketEntry requestEntry, CancellationToken cancellationToken)
        {
            Smb2Header requestHeader = requestEntry.Header;

            if (requestHeader.Command == Smb2Command.Negotiate)
            {
                return HandleNegotiateEntry(requestHeader, requestEntry.Payload);
            }

            // [MS-SMB2] 3.3.5.2.2: before negotiation completes (Connection.NegotiateDialect 0xFFFF or 0x02FF), any
            // request other than NEGOTIATE disconnects the connection without a reply. This applies to packets read
            // from a connection; a host driven directly by an application sets its own state.
            if (!_Smb2NegotiateCompleted && CurrentRequest.AllowAsync)
            {
                throw new ProtocolValidationException("An SMB2 request other than NEGOTIATE was received before negotiation completed ([MS-SMB2] 3.3.5.2.2).", nameof(requestEntry));
            }

            // [MS-SMB2] 3.3.5.2.5 comes before the session and tree checks of 3.3.5.2.9 and 3.3.5.2.11: a READ or
            // WRITE whose CreditCharge does not cover its length fails with STATUS_INVALID_PARAMETER.
            if ((requestHeader.Command == Smb2Command.Read || requestHeader.Command == Smb2Command.Write) &&
                requestEntry.Payload.Length >= 8 &&
                !IsCreditChargeSufficient(requestHeader, BinaryPrimitives.ReadUInt32LittleEndian(requestEntry.Payload.AsSpan(4, 4))))
            {
                return CreateVerificationFailureEntry(requestHeader, NtStatus.InvalidParameter);
            }

            if (TryFailSessionOrTreeVerification(requestHeader, out Smb2CompoundPacketEntry? verificationFailure) && verificationFailure != null)
            {
                return verificationFailure;
            }

            byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(requestHeader.Command, requestEntry.Payload);

            switch (requestHeader.Command)
            {
                case Smb2Command.SessionSetup:
                    Smb2SessionSetupRequest sessionSetupRequest = Smb2SessionSetupRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.SessionSetup, expectedSessionId: requestHeader.SessionId);
                    OpenCifsServerSessionSetupResult sessionSetupResult;

                    // [MS-SMB2] 3.3.5.5.3: the session preauthentication hash covers each SESSION_SETUP request as
                    // received, from the SMB2 header to its last byte.
                    CurrentRequest.SessionSetupRequestMessage = ConcatenateMessage(requestHeader, requestEntry.Payload);

                    try
                    {
                        // Host key lookups and principal mapping (IOpenCifsKerberosAcceptor) may be slow or remote; they
                        // run here, asynchronously, and the session setup uses their results.
                        await PrepareKerberosSessionSetupAsync(sessionSetupRequest.SecurityBuffer, cancellationToken).ConfigureAwait(false);
                        sessionSetupResult = HandleSessionSetup(requestHeader.SessionId, sessionSetupRequest);
                    }
                    finally
                    {
                        CurrentRequest.SessionSetupRequestMessage = null;
                    }

                    if (sessionSetupResult.Status == NtStatus.Success &&
                        sessionSetupRequest.PreviousSessionId != 0 &&
                        sessionSetupRequest.PreviousSessionId != requestHeader.SessionId &&
                        sessionSetupRequest.PreviousSessionId != sessionSetupResult.SessionId)
                    {
                        await RemovePreviousSessionAsync(sessionSetupRequest.PreviousSessionId, sessionSetupResult.SessionId, cancellationToken).ConfigureAwait(false);
                    }

                    // The final response is signed only when the session has a signing key; guest and anonymous
                    // sessions have none ([MS-SMB2] 3.3.5.5.3 step 12).
                    Smb2HeaderFlags sessionSetupResponseFlags = sessionSetupResult.Status == NtStatus.Success &&
                        TryGetSessionSigningKey(sessionSetupResult.SessionId, out byte[]? _)
                        ? Smb2HeaderFlags.Signed
                        : Smb2HeaderFlags.None;
                    Smb2Header sessionSetupResponseHeader = CreateResponseHeader(requestHeader, sessionSetupResult.Status, sessionId: sessionSetupResult.SessionId, additionalFlags: sessionSetupResponseFlags);
                    byte[] sessionSetupResponseBody = sessionSetupResult.Response.ToByteArray();

                    if (sessionSetupResult.Status == NtStatus.MoreProcessingRequired)
                    {
                        AppendSessionPreauthResponse(sessionSetupResult.SessionId, sessionSetupResponseHeader, sessionSetupResponseBody);
                    }

                    return new Smb2CompoundPacketEntry(
                        sessionSetupResponseHeader,
                        sessionSetupResponseBody);
                case Smb2Command.Logoff:
                    Smb2LogoffRequest logoffRequest = Smb2LogoffRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Logoff, expectedSessionId: requestHeader.SessionId);
                    OpenCifsServerOperationResult<Smb2LogoffResponse> logoffResult = await HandleLogoffAsync(requestHeader.SessionId, logoffRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, logoffResult.Status, sessionId: requestHeader.SessionId),
                        logoffResult.Response.ToByteArray());
                case Smb2Command.Echo:
                    Smb2EchoRequest echoRequest = Smb2EchoRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Echo, expectedSessionId: requestHeader.SessionId);
                    OpenCifsServerOperationResult<Smb2EchoResponse> echoResult = HandleEcho(requestHeader.SessionId, echoRequest);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, echoResult.Status, sessionId: requestHeader.SessionId),
                        echoResult.Response.ToByteArray());
                case Smb2Command.TreeConnect:
                    Smb2TreeConnectRequest treeConnectRequest = Smb2TreeConnectRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.TreeConnect, expectedSessionId: requestHeader.SessionId);
                    OpenCifsServerTreeConnectResult treeConnectResult = await HandleTreeConnectAsync(requestHeader.SessionId, treeConnectRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, treeConnectResult.Status, sessionId: requestHeader.SessionId, treeId: treeConnectResult.TreeId),
                        treeConnectResult.Response.ToByteArray());
                case Smb2Command.TreeDisconnect:
                    Smb2TreeDisconnectRequest treeDisconnectRequest = Smb2TreeDisconnectRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.TreeDisconnect, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    OpenCifsServerOperationResult<Smb2TreeDisconnectResponse> treeDisconnectResult = await HandleTreeDisconnectAsync(requestHeader.SessionId, requestHeader.TreeId, treeDisconnectRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, treeDisconnectResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        treeDisconnectResult.Response.ToByteArray());
                case Smb2Command.Create:
                    Smb2CreateRequest createRequest = Smb2CreateRequest.ReadFrom(trimmedPayload);
                    WriteDiagnostic(
                        "Create request received for session " +
                        requestHeader.SessionId.ToString() +
                        ", tree " +
                        requestHeader.TreeId.ToString() +
                        ", name '" +
                        createRequest.Name +
                        "', disposition " +
                        createRequest.CreateDisposition +
                        ", options " +
                        createRequest.CreateOptions +
                        ", desired access 0x" +
                        createRequest.DesiredAccess.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                        ", share access 0x" +
                        createRequest.ShareAccess.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                        ".");
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Create, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    OpenCifsServerOperationResult<Smb2CreateResponse> createResult = await HandleCreateAsync(requestHeader.SessionId, requestHeader.TreeId, createRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, createResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        createResult.Response.ToByteArray());
                case Smb2Command.Read:
                    Smb2ReadRequest readRequest = Smb2ReadRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Read, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateReadWriteCreditCharge(requestHeader, readRequest.Length, nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2ReadResponse> readResult = await HandleReadAsync(requestHeader.SessionId, requestHeader.TreeId, readRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, readResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        readResult.Response.ToByteArray());
                case Smb2Command.Write:
                    Smb2WriteRequest writeRequest = Smb2WriteRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Write, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateReadWriteCreditCharge(requestHeader, checked((uint)writeRequest.DataBuffer.Length), nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2WriteResponse> writeResult = await HandleWriteAsync(requestHeader.SessionId, requestHeader.TreeId, writeRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, writeResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        writeResult.Response.ToByteArray());
                case Smb2Command.Flush:
                    Smb2FlushRequest flushRequest = Smb2FlushRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Flush, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    OpenCifsServerOperationResult<Smb2FlushResponse> flushResult = await HandleFlushAsync(requestHeader.SessionId, requestHeader.TreeId, flushRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, flushResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        flushResult.Response.ToByteArray());
                case Smb2Command.Close:
                    Smb2CloseRequest closeRequest = Smb2CloseRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Close, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    OpenCifsServerOperationResult<Smb2CloseResponse> closeResult = await HandleCloseAsync(requestHeader.SessionId, requestHeader.TreeId, closeRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, closeResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        closeResult.Response.ToByteArray());
                case Smb2Command.Lock:
                    Smb2LockRequest lockRequest = Smb2LockRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Lock, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    OpenCifsServerOperationResult<Smb2LockResponse> lockResult = await HandleLockAsync(requestHeader.SessionId, requestHeader.TreeId, lockRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, lockResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        lockResult.Response.ToByteArray());
                case Smb2Command.OplockBreak:
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.OplockBreak, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ushort breakStructureSize = new LittleEndianReader(trimmedPayload).ReadUInt16();

                    if (breakStructureSize == 24)
                    {
                        Smb2OplockBreakAcknowledgment oplockBreakAcknowledgment = Smb2OplockBreakAcknowledgment.ReadFrom(trimmedPayload);
                        OpenCifsServerOperationResult<Smb2OplockBreakResponse> oplockBreakResult = HandleOplockBreakAcknowledgment(requestHeader.SessionId, requestHeader.TreeId, oplockBreakAcknowledgment);
                        return new Smb2CompoundPacketEntry(
                            CreateResponseHeader(requestHeader, oplockBreakResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                            oplockBreakResult.Response.ToByteArray());
                    }

                    // [MS-SMB2] 3.3.5.22: a 36-byte acknowledgment is a lease acknowledgment on every dialect but 2.0.2.
                    if (breakStructureSize == 36 && _NegotiatedDialect.HasValue && _NegotiatedDialect.Value != SmbDialect.Smb2002)
                    {
                        Smb2LeaseBreakAcknowledgment leaseBreakAcknowledgment = Smb2LeaseBreakAcknowledgment.ReadFrom(trimmedPayload);
                        OpenCifsServerOperationResult<Smb2LeaseBreakResponse> leaseBreakResult = HandleLeaseBreakAcknowledgment(requestHeader.SessionId, requestHeader.TreeId, leaseBreakAcknowledgment);
                        return new Smb2CompoundPacketEntry(
                            CreateResponseHeader(requestHeader, leaseBreakResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                            leaseBreakResult.Response.ToByteArray());
                    }

                    // [MS-SMB2] 3.3.5.2.6, 3.3.5.22: any other StructureSize is a malformed acknowledgment.
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, NtStatus.InvalidParameter, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        Array.Empty<byte>());
                case Smb2Command.Ioctl:
                    Smb2IoctlRequest ioctlRequest = Smb2IoctlRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.Ioctl, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateCreditCharge(requestHeader, Math.Max((ulong)ioctlRequest.InputBuffer.Length, (ulong)ioctlRequest.MaxInputResponse + ioctlRequest.MaxOutputResponse), nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2IoctlResponse> ioctlResult = await HandleIoctlAsync(requestHeader.SessionId, requestHeader.TreeId, ioctlRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, ioctlResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        ioctlResult.Response.ToByteArray());
                case Smb2Command.QueryInfo:
                    Smb2QueryInfoRequest queryInfoRequest = Smb2QueryInfoRequest.ReadFrom(trimmedPayload);
                    WriteDiagnostic(
                        "Query-info request received for session " +
                        requestHeader.SessionId.ToString() +
                        ", tree " +
                        requestHeader.TreeId.ToString() +
                        ", info type " +
                        queryInfoRequest.InfoType +
                        ", file class " +
                        FormatQueryInfoClass(queryInfoRequest) +
                        ", output length " +
                        queryInfoRequest.OutputBufferLength.ToString() +
                        ", additional information 0x" +
                        queryInfoRequest.AdditionalInformation.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                        ", flags 0x" +
                        queryInfoRequest.Flags.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                        ".");
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.QueryInfo, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateCreditCharge(requestHeader, Math.Max((ulong)queryInfoRequest.InputBuffer.Length, queryInfoRequest.OutputBufferLength), nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2QueryInfoResponse> queryInfoResult = await HandleQueryInfoAsync(requestHeader.SessionId, requestHeader.TreeId, queryInfoRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, queryInfoResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        queryInfoResult.Response.ToByteArray());
                case Smb2Command.SetInfo:
                    Smb2SetInfoRequest setInfoRequest = Smb2SetInfoRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.SetInfo, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateCreditCharge(requestHeader, (ulong)setInfoRequest.Buffer.Length, nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2SetInfoResponse> setInfoResult = await HandleSetInfoAsync(requestHeader.SessionId, requestHeader.TreeId, setInfoRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, setInfoResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        setInfoResult.Response.ToByteArray());
                case Smb2Command.QueryDirectory:
                    Smb2QueryDirectoryRequest queryDirectoryRequest = Smb2QueryDirectoryRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.QueryDirectory, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    ValidateCreditCharge(requestHeader, queryDirectoryRequest.OutputBufferLength, nameof(requestHeader));
                    OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> queryDirectoryResult = await HandleQueryDirectoryAsync(requestHeader.SessionId, requestHeader.TreeId, queryDirectoryRequest, cancellationToken).ConfigureAwait(false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(requestHeader, queryDirectoryResult.Status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        queryDirectoryResult.Response.ToByteArray());
                case Smb2Command.ChangeNotify:
                    Smb2ChangeNotifyRequest unrelatedChangeNotifyRequest = Smb2ChangeNotifyRequest.ReadFrom(trimmedPayload);
                    ValidateAndAcceptRequestHeader(requestHeader, Smb2Command.ChangeNotify, expectedSessionId: requestHeader.SessionId, expectedTreeId: requestHeader.TreeId);
                    return HandleCompoundedChangeNotify(requestHeader, unrelatedChangeNotifyRequest, CurrentRequest.CompoundEntryIsLast, Smb2HeaderFlags.None);
                default:
                    throw new ProtocolValidationException("The SMB2 command is not supported by the current compounded-request surface.", nameof(requestEntry));
            }
        }

        private async Task<Smb2CompoundPacket> HandleRelatedCompoundRequestPacketAsync(Smb2CompoundPacket requestPacket, CancellationToken cancellationToken)
        {
            List<Smb2CompoundPacketEntry> responseEntries = new List<Smb2CompoundPacketEntry>(requestPacket.Entries.Count);
            RelatedCompoundContext context = new RelatedCompoundContext();

            // [MS-SMB2] 3.3.5.2.4: a related chain whose signature verification failed is not processed; the server
            // fails it and disconnects, as the section permits, because later operations inherit the failed identity.
            Dictionary<ulong, NtStatus>? failedEntries = CurrentRequest.FailedEntries;

            if (failedEntries != null && failedEntries.Count != 0)
            {
                throw new ProtocolValidationException("A related compounded request failed signature verification ([MS-SMB2] 3.3.5.2.4).", nameof(requestPacket));
            }

            for (int index = 0; index < requestPacket.Entries.Count; index++)
            {
                context.IsLastEntry = index == requestPacket.Entries.Count - 1;
                responseEntries.Add(await HandleRelatedCompoundRequestEntryAsync(requestPacket.Entries[index], context, index == 0, cancellationToken).ConfigureAwait(false));
            }

            return new Smb2CompoundPacket(responseEntries);
        }

        private async Task<Smb2CompoundPacketEntry> HandleRelatedCompoundRequestEntryAsync(Smb2CompoundPacketEntry requestEntry, RelatedCompoundContext context, bool isFirstEntry, CancellationToken cancellationToken)
        {
            Smb2Command command = requestEntry.Header.Command;
            long startTimestamp = Stopwatch.GetTimestamp();
            Activity? activity = OpenCifsServerTelemetry.StartCommand(requestEntry.Header);

            // ValidateRequestPacket verified the signature of every signed entry it was given.
            RequestContext requestContext = CurrentRequest;
            requestContext.Signed = !requestContext.Encrypted && (requestEntry.Header.Flags & Smb2HeaderFlags.Signed) != 0;

            try
            {
                Smb2CompoundPacketEntry responseEntry = await HandleRelatedCompoundRequestEntryCoreAsync(requestEntry, context, isFirstEntry, cancellationToken).ConfigureAwait(false);
                OpenCifsServerTelemetry.CompleteCommand(command, responseEntry.Header.Status, startTimestamp, activity);
                return responseEntry;
            }
            catch (Exception exception)
            {
                OpenCifsServerTelemetry.FailCommand(command, exception, startTimestamp, activity);
                throw;
            }
            finally
            {
                activity?.Dispose();
            }
        }

        private async Task<Smb2CompoundPacketEntry> HandleRelatedCompoundRequestEntryCoreAsync(Smb2CompoundPacketEntry requestEntry, RelatedCompoundContext context, bool isFirstEntry, CancellationToken cancellationToken)
        {
            Smb2Header requestHeader = requestEntry.Header;
            byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(requestHeader.Command, requestEntry.Payload);
            Smb2Header effectiveHeader = CloneHeader(requestHeader);
            Smb2HeaderFlags responseFlags = isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations;

            WriteDiagnostic(
                "Dispatching related request entry: command=" +
                requestHeader.Command +
                ", messageId=" +
                requestHeader.MessageId +
                ", sessionId=" +
                requestHeader.SessionId +
                ", treeId=" +
                requestHeader.TreeId +
                ", flags=" +
                requestHeader.Flags +
                ", firstEntry=" +
                isFirstEntry +
                ".");

            if (!isFirstEntry)
            {
                effectiveHeader.Flags = (requestHeader.Flags & Smb2HeaderFlags.Signed) | Smb2HeaderFlags.RelatedOperations;

                if (CommandRequiresSessionId(requestHeader.Command))
                {
                    if (!context.HasSessionId)
                    {
                        return CreateRelatedErrorResponseEntry(effectiveHeader, requestHeader.Command, NtStatus.InvalidParameter, context, responseFlags);
                    }

                    effectiveHeader.SessionId = context.SessionId;
                }

                if (CommandRequiresTreeId(requestHeader.Command))
                {
                    if (!context.HasTreeId)
                    {
                        return CreateRelatedErrorResponseEntry(effectiveHeader, requestHeader.Command, NtStatus.InvalidParameter, context, responseFlags);
                    }

                    effectiveHeader.TreeId = context.TreeId;
                }

                if (CommandRequiresFileId(requestHeader.Command) && context.PreviousStatus != NtStatus.Success && (context.HasFileId || context.PreviousCouldGenerateFileId))
                {
                    if (requestHeader.Command == Smb2Command.Close && context.HasFileId)
                    {
                        // [MS-SMB2] 3.3.5.2.7.2: the CLOSE takes the error of the failed operation before it, but the
                        // open the chain generated or named is still closed, as Samba does. A client sends CREATE,
                        // SET_INFO, CLOSE for rmdir and link and treats the CLOSE as done whatever its status, so a
                        // SET_INFO that fails (a non-empty directory, an unsupported hard link) would otherwise leave
                        // the open behind for the life of the session, and the file or directory undeletable.
                        Smb2CloseRequest releaseRequest = new Smb2CloseRequest
                        {
                            PersistentFileId = context.PersistentFileId,
                            VolatileFileId = context.VolatileFileId
                        };

                        await HandleCloseAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, releaseRequest, cancellationToken).ConfigureAwait(false);
                    }

                    return CreateRelatedErrorResponseEntry(effectiveHeader, requestHeader.Command, context.PreviousStatus, context, responseFlags);
                }
            }

            // [MS-SMB2] 3.3.5.2.7.2: the first operation of a related chain takes its FileId from the request itself.
            if (isFirstEntry && CommandRequiresFileId(requestHeader.Command) && TryReadRequestFileId(requestHeader.Command, trimmedPayload, out ulong firstPersistentFileId, out ulong firstVolatileFileId))
            {
                context.Update(
                    status: NtStatus.Success,
                    sessionId: requestHeader.SessionId,
                    hasSessionId: requestHeader.SessionId != 0,
                    treeId: requestHeader.TreeId,
                    hasTreeId: requestHeader.TreeId != 0,
                    persistentFileId: firstPersistentFileId,
                    volatileFileId: firstVolatileFileId,
                    hasFileId: true,
                    previousCouldGenerateFileId: false);
            }

            switch (requestHeader.Command)
            {
                case Smb2Command.Echo:
                {
                    // ECHO neither contains nor generates a FileId, so an operation after it that needs one fails
                    // with STATUS_INVALID_HANDLE ([MS-SMB2] 3.3.5.2.7.2).
                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Echo, expectedSessionId: effectiveHeader.SessionId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2EchoRequest echoRequest = Smb2EchoRequest.ReadFrom(trimmedPayload);
                    OpenCifsServerOperationResult<Smb2EchoResponse> echoResult = HandleEcho(effectiveHeader.SessionId, echoRequest);
                    context.Update(
                        status: echoResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: 0,
                        volatileFileId: 0,
                        hasFileId: false,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, echoResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        echoResult.Response.ToByteArray());
                }
                case Smb2Command.TreeConnect:
                {
                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.TreeConnect, expectedSessionId: effectiveHeader.SessionId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2TreeConnectRequest treeConnectRequest = Smb2TreeConnectRequest.ReadFrom(trimmedPayload);
                    OpenCifsServerTreeConnectResult treeConnectResult = await HandleTreeConnectAsync(effectiveHeader.SessionId, treeConnectRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: treeConnectResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: treeConnectResult.TreeId,
                        hasTreeId: treeConnectResult.TreeId != 0,
                        persistentFileId: 0,
                        volatileFileId: 0,
                        hasFileId: false,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, treeConnectResult.Status, sessionId: effectiveHeader.SessionId, treeId: treeConnectResult.TreeId, additionalFlags: responseFlags),
                        treeConnectResult.Response.ToByteArray());
                }
                case Smb2Command.TreeDisconnect:
                {
                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.TreeDisconnect, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2TreeDisconnectRequest treeDisconnectRequest = Smb2TreeDisconnectRequest.ReadFrom(trimmedPayload);
                    OpenCifsServerOperationResult<Smb2TreeDisconnectResponse> treeDisconnectResult = await HandleTreeDisconnectAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, treeDisconnectRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: treeDisconnectResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: true,
                        persistentFileId: 0,
                        volatileFileId: 0,
                        hasFileId: false,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, treeDisconnectResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        treeDisconnectResult.Response.ToByteArray());
                }
                case Smb2Command.Create:
                {
                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Create, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2CreateRequest createRequest = Smb2CreateRequest.ReadFrom(trimmedPayload);
                    OpenCifsServerOperationResult<Smb2CreateResponse> createResult = await HandleCreateAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, createRequest, cancellationToken).ConfigureAwait(false);
                    bool hasGeneratedFileId = createResult.Status == NtStatus.Success && (createResult.Response.PersistentFileId != 0 || createResult.Response.VolatileFileId != 0);
                    context.Update(
                        status: createResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: createResult.Response.PersistentFileId,
                        volatileFileId: createResult.Response.VolatileFileId,
                        hasFileId: hasGeneratedFileId,
                        previousCouldGenerateFileId: true);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, createResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        createResult.Response.ToByteArray());
                }
                case Smb2Command.Write:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Write, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2WriteRequest writeRequest = Smb2WriteRequest.ReadFrom(trimmedPayload);
                    ValidateReadWriteCreditCharge(effectiveHeader, checked((uint)writeRequest.DataBuffer.Length), nameof(effectiveHeader));
                    writeRequest.PersistentFileId = persistentFileId;
                    writeRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2WriteResponse> writeResult = await HandleWriteAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, writeRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: writeResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, writeResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        writeResult.Response.ToByteArray());
                }
                case Smb2Command.Flush:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Flush, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2FlushRequest flushRequest = Smb2FlushRequest.ReadFrom(trimmedPayload);
                    flushRequest.PersistentFileId = persistentFileId;
                    flushRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2FlushResponse> flushResult = await HandleFlushAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, flushRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: flushResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, flushResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        flushResult.Response.ToByteArray());
                }
                case Smb2Command.Read:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Read, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2ReadRequest readRequest = Smb2ReadRequest.ReadFrom(trimmedPayload);
                    ValidateReadWriteCreditCharge(effectiveHeader, readRequest.Length, nameof(effectiveHeader));
                    readRequest.PersistentFileId = persistentFileId;
                    readRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2ReadResponse> readResult = await HandleReadAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, readRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: readResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, readResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        readResult.Response.ToByteArray());
                }
                case Smb2Command.Close:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Close, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2CloseRequest closeRequest = Smb2CloseRequest.ReadFrom(trimmedPayload);
                    closeRequest.PersistentFileId = persistentFileId;
                    closeRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2CloseResponse> closeResult = await HandleCloseAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, closeRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: closeResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, closeResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        closeResult.Response.ToByteArray());
                }
                case Smb2Command.Lock:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Lock, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2LockRequest lockRequest = Smb2LockRequest.ReadFrom(trimmedPayload);
                    lockRequest.PersistentFileId = persistentFileId;
                    lockRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2LockResponse> lockResult = await HandleLockAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, lockRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: lockResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, lockResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        lockResult.Response.ToByteArray());
                }
                case Smb2Command.QueryInfo:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.QueryInfo, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2QueryInfoRequest queryInfoRequest = Smb2QueryInfoRequest.ReadFrom(trimmedPayload);
                    ValidateCreditCharge(effectiveHeader, Math.Max((ulong)queryInfoRequest.InputBuffer.Length, queryInfoRequest.OutputBufferLength), nameof(effectiveHeader));
                    queryInfoRequest.PersistentFileId = persistentFileId;
                    queryInfoRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2QueryInfoResponse> queryInfoResult = await HandleQueryInfoAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, queryInfoRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: queryInfoResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, queryInfoResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        queryInfoResult.Response.ToByteArray());
                }
                case Smb2Command.SetInfo:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.SetInfo, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2SetInfoRequest setInfoRequest = Smb2SetInfoRequest.ReadFrom(trimmedPayload);
                    ValidateCreditCharge(effectiveHeader, (ulong)setInfoRequest.Buffer.Length, nameof(effectiveHeader));
                    setInfoRequest.PersistentFileId = persistentFileId;
                    setInfoRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2SetInfoResponse> setInfoResult = await HandleSetInfoAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, setInfoRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: setInfoResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, setInfoResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        setInfoResult.Response.ToByteArray());
                }
                case Smb2Command.QueryDirectory:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.QueryDirectory, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2QueryDirectoryRequest queryDirectoryRequest = Smb2QueryDirectoryRequest.ReadFrom(trimmedPayload);
                    ValidateCreditCharge(effectiveHeader, queryDirectoryRequest.OutputBufferLength, nameof(effectiveHeader));
                    queryDirectoryRequest.PersistentFileId = persistentFileId;
                    queryDirectoryRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2QueryDirectoryResponse> queryDirectoryResult = await HandleQueryDirectoryAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, queryDirectoryRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: queryDirectoryResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, queryDirectoryResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        queryDirectoryResult.Response.ToByteArray());
                }
                case Smb2Command.Ioctl:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.Ioctl, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2IoctlRequest ioctlRequest = Smb2IoctlRequest.ReadFrom(trimmedPayload);
                    ValidateCreditCharge(effectiveHeader, Math.Max((ulong)ioctlRequest.InputBuffer.Length, (ulong)ioctlRequest.MaxInputResponse + ioctlRequest.MaxOutputResponse), nameof(effectiveHeader));

                    // [MS-SMB2] 3.3.5.2.7.2: a related IOCTL with the wildcard FileId operates on the open of the previous
                    // operation. Only the connection-scoped FSCTLs, which name no open, are refused in a related chain.
                    if (!isFirstEntry && IsWildcardIoctlFileId(ioctlRequest.PersistentFileId, ioctlRequest.VolatileFileId) && IsConnectionScopedFsctl(ioctlRequest.CtlCode))
                    {
                        Smb2IoctlResponse invalidIoctlResponse = new Smb2IoctlResponse
                        {
                            CtlCode = ioctlRequest.CtlCode,
                            PersistentFileId = persistentFileId,
                            VolatileFileId = volatileFileId,
                            InputBuffer = Array.Empty<byte>(),
                            OutputBuffer = Array.Empty<byte>(),
                            Flags = 0
                        };
                        Smb2IoctlResponseValidator.Validate(invalidIoctlResponse);
                        context.Update(
                            status: NtStatus.InvalidParameter,
                            sessionId: effectiveHeader.SessionId,
                            hasSessionId: effectiveHeader.SessionId != 0,
                            treeId: effectiveHeader.TreeId,
                            hasTreeId: effectiveHeader.TreeId != 0,
                            persistentFileId: persistentFileId,
                            volatileFileId: volatileFileId,
                            hasFileId: true,
                            previousCouldGenerateFileId: false);
                        return new Smb2CompoundPacketEntry(
                            CreateResponseHeader(effectiveHeader, NtStatus.InvalidParameter, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                            invalidIoctlResponse.ToByteArray());
                    }

                    ioctlRequest.PersistentFileId = persistentFileId;
                    ioctlRequest.VolatileFileId = volatileFileId;
                    OpenCifsServerOperationResult<Smb2IoctlResponse> ioctlResult = await HandleIoctlAsync(effectiveHeader.SessionId, effectiveHeader.TreeId, ioctlRequest, cancellationToken).ConfigureAwait(false);
                    context.Update(
                        status: ioctlResult.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return new Smb2CompoundPacketEntry(
                        CreateResponseHeader(effectiveHeader, ioctlResult.Status, sessionId: effectiveHeader.SessionId, treeId: effectiveHeader.TreeId, additionalFlags: responseFlags),
                        ioctlResult.Response.ToByteArray());
                }
                case Smb2Command.ChangeNotify:
                {
                    if (!PrepareRelatedFileId(effectiveHeader, requestHeader.Command, context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, responseFlags))
                    {
                        return errorEntry!;
                    }

                    ValidateAndAcceptRequestHeader(effectiveHeader, Smb2Command.ChangeNotify, expectedSessionId: effectiveHeader.SessionId, expectedTreeId: effectiveHeader.TreeId, allowedRequestFlags: isFirstEntry ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);
                    Smb2ChangeNotifyRequest changeNotifyRequest = Smb2ChangeNotifyRequest.ReadFrom(trimmedPayload);
                    changeNotifyRequest.PersistentFileId = persistentFileId;
                    changeNotifyRequest.VolatileFileId = volatileFileId;
                    Smb2CompoundPacketEntry changeNotifyEntry = HandleCompoundedChangeNotify(effectiveHeader, changeNotifyRequest, context.IsLastEntry, responseFlags);
                    context.Update(
                        status: changeNotifyEntry.Header.Status,
                        sessionId: effectiveHeader.SessionId,
                        hasSessionId: effectiveHeader.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: persistentFileId,
                        volatileFileId: volatileFileId,
                        hasFileId: true,
                        previousCouldGenerateFileId: false);
                    return changeNotifyEntry;
                }
                default:
                {
                    // [MS-SMB2] 3.3.5.2.7.2: every operation of the chain is handled. Commands that take no part in the
                    // related-identifier rules (SESSION_SETUP, LOGOFF, OPLOCK_BREAK, NEGOTIATE) are handled as in an
                    // unrelated chain, with the identifiers the chain has reached.
                    Smb2CompoundPacketEntry otherEntry = await HandleCompoundRequestEntryAsync(new Smb2CompoundPacketEntry(effectiveHeader, requestEntry.Payload), cancellationToken).ConfigureAwait(false);
                    otherEntry.Header.Flags |= responseFlags;
                    context.Update(
                        status: otherEntry.Header.Status,
                        sessionId: otherEntry.Header.SessionId,
                        hasSessionId: otherEntry.Header.SessionId != 0,
                        treeId: effectiveHeader.TreeId,
                        hasTreeId: effectiveHeader.TreeId != 0,
                        persistentFileId: context.PersistentFileId,
                        volatileFileId: context.VolatileFileId,
                        hasFileId: context.HasFileId,
                        previousCouldGenerateFileId: false);
                    return otherEntry;
                }
            }
        }

        private static bool CommandRequiresSessionId(Smb2Command command)
        {
            switch (command)
            {
                case Smb2Command.TreeConnect:
                case Smb2Command.TreeDisconnect:
                case Smb2Command.Create:
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Flush:
                case Smb2Command.Close:
                case Smb2Command.Lock:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                case Smb2Command.QueryDirectory:
                case Smb2Command.Echo:
                case Smb2Command.Logoff:
                    return true;
                default:
                    return false;
            }
        }

        private static bool CommandRequiresTreeId(Smb2Command command)
        {
            switch (command)
            {
                case Smb2Command.TreeDisconnect:
                case Smb2Command.Create:
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Flush:
                case Smb2Command.Close:
                case Smb2Command.Lock:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                case Smb2Command.QueryDirectory:
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>
        /// The FileId of a request body: at offset 8 for CLOSE, FLUSH, LOCK, IOCTL and QUERY_DIRECTORY, 16 for READ,
        /// WRITE and SET_INFO, and 24 for QUERY_INFO ([MS-SMB2] 2.2.15 to 2.2.39).
        /// </summary>
        private static bool TryReadRequestFileId(Smb2Command command, byte[] payload, out ulong persistentFileId, out ulong volatileFileId)
        {
            int offset;

            switch (command)
            {
                case Smb2Command.Close:
                case Smb2Command.Flush:
                case Smb2Command.Lock:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryDirectory:
                case Smb2Command.ChangeNotify:
                    offset = 8;
                    break;
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.SetInfo:
                    offset = 16;
                    break;
                case Smb2Command.QueryInfo:
                    offset = 24;
                    break;
                default:
                    persistentFileId = 0;
                    volatileFileId = 0;
                    return false;
            }

            if (payload.Length < offset + 16)
            {
                persistentFileId = 0;
                volatileFileId = 0;
                return false;
            }

            persistentFileId = BinaryPrimitives.ReadUInt64LittleEndian(payload.AsSpan(offset, 8));
            volatileFileId = BinaryPrimitives.ReadUInt64LittleEndian(payload.AsSpan(offset + 8, 8));
            return true;
        }

        private static bool CommandRequiresFileId(Smb2Command command)
        {
            switch (command)
            {
                case Smb2Command.Read:
                case Smb2Command.Write:
                case Smb2Command.Flush:
                case Smb2Command.Close:
                case Smb2Command.Lock:
                case Smb2Command.Ioctl:
                case Smb2Command.QueryInfo:
                case Smb2Command.SetInfo:
                case Smb2Command.QueryDirectory:
                case Smb2Command.ChangeNotify:
                    return true;
                default:
                    return false;
            }
        }

        private static Smb2Header CloneHeader(Smb2Header header)
        {
            return new Smb2Header
            {
                CreditCharge = header.CreditCharge,
                Status = header.Status,
                Command = header.Command,
                CreditRequest = header.CreditRequest,
                Flags = header.Flags,
                NextCommand = header.NextCommand,
                MessageId = header.MessageId,
                ProcessId = header.ProcessId,
                TreeId = header.TreeId,
                SessionId = header.SessionId,
                Signature = (byte[])header.Signature.Clone()
            };
        }

        private bool PrepareRelatedFileId(Smb2Header effectiveHeader, Smb2Command command, RelatedCompoundContext context, out ulong persistentFileId, out ulong volatileFileId, out Smb2CompoundPacketEntry? errorEntry, Smb2HeaderFlags responseFlags)
        {
            if (!context.HasFileId)
            {
                NtStatus status = context.PreviousStatus != NtStatus.Success && (context.HasFileId || context.PreviousCouldGenerateFileId)
                    ? context.PreviousStatus
                    : NtStatus.InvalidHandle;
                errorEntry = CreateRelatedErrorResponseEntry(effectiveHeader, command, status, context, responseFlags);
                persistentFileId = 0;
                volatileFileId = 0;
                return false;
            }

            persistentFileId = context.PersistentFileId;
            volatileFileId = context.VolatileFileId;
            errorEntry = null;
            return true;
        }

        private Smb2CompoundPacketEntry CreateRelatedErrorResponseEntry(Smb2Header effectiveHeader, Smb2Command command, NtStatus status, RelatedCompoundContext context, Smb2HeaderFlags responseFlags)
        {
            ValidateAndAcceptRequestHeader(
                effectiveHeader,
                command,
                expectedSessionId: effectiveHeader.SessionId,
                expectedTreeId: effectiveHeader.TreeId,
                allowedRequestFlags: responseFlags == Smb2HeaderFlags.None ? Smb2HeaderFlags.None : Smb2HeaderFlags.RelatedOperations);

            byte[] payload = CreateDefaultResponsePayload(command);
            return new Smb2CompoundPacketEntry(
                CreateResponseHeader(
                    effectiveHeader,
                    status,
                    sessionId: effectiveHeader.SessionId != 0 ? effectiveHeader.SessionId : context.SessionId,
                    treeId: effectiveHeader.TreeId != 0 ? effectiveHeader.TreeId : context.TreeId,
                    additionalFlags: responseFlags),
                payload);
        }

        private static byte[] CreateDefaultResponsePayload(Smb2Command command)
        {
            // [MS-SMB2] 2.2.2: the ERROR response body is the same for every command, so a command without a typed
            // default body (CHANGE_NOTIFY, for example) fails within a related chain with the ERROR body.
            if (!TryCreateDefaultResponsePayload(command, out byte[]? payload) || payload == null)
            {
                return new Smb2ErrorResponse().ToByteArray();
            }

            return payload;
        }

        private static bool TryCreateDefaultResponsePayload(Smb2Command command, out byte[]? payload)
        {
            switch (command)
            {
                case Smb2Command.SessionSetup:
                    payload = new Smb2SessionSetupResponse().ToByteArray();
                    return true;
                case Smb2Command.Logoff:
                    payload = new Smb2LogoffResponse().ToByteArray();
                    return true;
                case Smb2Command.Echo:
                    payload = new Smb2EchoResponse().ToByteArray();
                    return true;
                case Smb2Command.TreeConnect:
                    payload = new Smb2TreeConnectResponse().ToByteArray();
                    return true;
                case Smb2Command.TreeDisconnect:
                    payload = new Smb2TreeDisconnectResponse().ToByteArray();
                    return true;
                case Smb2Command.Create:
                    payload = new Smb2CreateResponse().ToByteArray();
                    return true;
                case Smb2Command.Read:
                    payload = new Smb2ReadResponse().ToByteArray();
                    return true;
                case Smb2Command.Write:
                    payload = new Smb2WriteResponse().ToByteArray();
                    return true;
                case Smb2Command.Flush:
                    payload = new Smb2FlushResponse().ToByteArray();
                    return true;
                case Smb2Command.Close:
                    payload = new Smb2CloseResponse().ToByteArray();
                    return true;
                case Smb2Command.Lock:
                    payload = new Smb2LockResponse().ToByteArray();
                    return true;
                case Smb2Command.Ioctl:
                    payload = new Smb2IoctlResponse().ToByteArray();
                    return true;
                case Smb2Command.QueryInfo:
                    payload = new Smb2QueryInfoResponse().ToByteArray();
                    return true;
                case Smb2Command.SetInfo:
                    payload = new Smb2SetInfoResponse().ToByteArray();
                    return true;
                case Smb2Command.QueryDirectory:
                    payload = new Smb2QueryDirectoryResponse().ToByteArray();
                    return true;
                default:
                    payload = null;
                    return false;
            }
        }

        private static void ValidateCancelRequestHeader(Smb2Header requestHeader, Smb2HeaderFlags allowedPriorityFlags)
        {
            if (requestHeader == null)
            {
                throw new ArgumentNullException(nameof(requestHeader), "RequestHeader cannot be null.");
            }

            Smb2HeaderValidator.Validate(requestHeader);

            if (requestHeader.Command != Smb2Command.Cancel)
            {
                throw new ProtocolValidationException("The SMB2 request header command does not identify a cancel request.", nameof(requestHeader));
            }

            if (requestHeader.CreditRequest > 1)
            {
                throw new ProtocolValidationException("The bounded SMB2 cancel request surface only accepts CreditRequest values of 0 or 1.", nameof(requestHeader));
            }

            if (requestHeader.NextCommand != 0)
            {
                throw new ProtocolValidationException("The bounded SMB2 cancel request surface does not support compounding.", nameof(requestHeader));
            }

            if ((requestHeader.Flags & ~(Smb2HeaderFlags.AsyncCommand | Smb2HeaderFlags.Signed | allowedPriorityFlags)) != Smb2HeaderFlags.None)
            {
                throw new ProtocolValidationException("The bounded SMB2 cancel request surface only supports signed or unsigned synchronous or async cancel headers.", nameof(requestHeader));
            }

            if ((requestHeader.Flags & Smb2HeaderFlags.AsyncCommand) != 0 && requestHeader.AsyncId == 0)
            {
                throw new ProtocolValidationException("Asynchronous SMB2 cancel headers must carry a non-zero AsyncId.", nameof(requestHeader));
            }
        }

        /// <summary>
        /// Status for a request whose session or tree lookup failed: STATUS_USER_SESSION_DELETED when the session is
        /// not in the session table ([MS-SMB2] 3.3.5.2.9), STATUS_NETWORK_NAME_DELETED when the tree is not in the
        /// session's tree table ([MS-SMB2] 3.3.5.2.11), and STATUS_ACCESS_DENIED while the session is still being set up
        /// (the implementation-specific error 3.3.5.2.9 allows).
        /// </summary>
        private NtStatus GetTreeLookupFailureStatus(ulong sessionId, uint treeId)
        {
            if (!_Sessions.TryGetValue(sessionId, out ServerSessionRecord? sessionRecord))
            {
                return NtStatus.UserSessionDeleted;
            }

            if (!sessionRecord.State.IsAuthenticated)
            {
                return NtStatus.AccessDenied;
            }

            return sessionRecord.Trees.ContainsKey(treeId) ? NtStatus.AccessDenied : NtStatus.NetworkNameDeleted;
        }

        private bool TryGetAuthenticatedTree(ulong sessionId, uint treeId, out ServerSessionRecord? sessionRecord)
        {
            return TryGetAuthenticatedTree(sessionId, treeId, out sessionRecord, out _);
        }

        private bool TryGetAuthenticatedTree(ulong sessionId, uint treeId, out ServerSessionRecord? sessionRecord, out ServerTreeRecord? treeRecord)
        {
            if (!_Sessions.TryGetValue(sessionId, out sessionRecord) || !sessionRecord.State.IsAuthenticated)
            {
                sessionRecord = null;
                treeRecord = null;
                return false;
            }

            return sessionRecord.Trees.TryGetValue(treeId, out treeRecord);
        }

        private static bool TryGetOpen(ServerSessionRecord sessionRecord, uint treeId, ulong persistentFileId, ulong volatileFileId, out ServerOpenRecord? openRecord)
        {
            if (!sessionRecord.Opens.TryGetValue(volatileFileId, out openRecord))
            {
                openRecord = null;
                return false;
            }

            return openRecord.State.PersistentFileId == persistentFileId && openRecord.TreeId == treeId;
        }

        private static bool TryGetOpenByLeaseKey(ServerSessionRecord sessionRecord, uint treeId, byte[] leaseKey, out ServerOpenRecord? openRecord)
        {
            if (leaseKey == null)
            {
                throw new ArgumentNullException(nameof(leaseKey), "LeaseKey cannot be null.");
            }

            foreach (ServerOpenRecord candidate in sessionRecord.Opens.Values)
            {
                if (candidate.TreeId == treeId &&
                    candidate.LeaseRecord != null &&
                    candidate.LeaseRecord.LeaseKey.AsSpan().SequenceEqual(leaseKey))
                {
                    openRecord = candidate;
                    return true;
                }
            }

            openRecord = null;
            return false;
        }

        private void UpdateLeaseStateForTrackedOpens(OpenCifsServerLeaseRecord leaseRecord)
        {
            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (ServerSessionRecord sessionRecord in host._Sessions.Values)
                {
                    foreach (ServerOpenRecord openRecord in sessionRecord.Opens.Values)
                    {
                        if (!ReferenceEquals(openRecord.LeaseRecord, leaseRecord))
                        {
                            continue;
                        }

                        openRecord.State.SetLeaseState(leaseRecord.LeaseState);
                    }
                }
            }
        }

        private static Smb2IoctlResponse CreateIoctlResponse(Smb2IoctlRequest request)
        {
            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = request.PersistentFileId,
                VolatileFileId = request.VolatileFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = Array.Empty<byte>(),
                Flags = 0
            };

            Smb2IoctlResponseValidator.Validate(response);
            return response;
        }

        private static OpenCifsServerOperationResult<Smb2IoctlResponse> HandleEnumerateSnapshotsIoctl(Smb2IoctlRequest request, ServerOpenRecord openRecord)
        {
            if (request.InputBuffer.Length != 0 || request.MaxInputResponse != 0)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            if (request.MaxOutputResponse < 16)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, CreateIoctlResponse(request));
            }

            SrvSnapshotArray snapshotArray = new SrvSnapshotArray
            {
                NumberOfSnapshots = 0,
                Snapshots = Array.Empty<string>()
            };

            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = openRecord.State.PersistentFileId,
                VolatileFileId = openRecord.State.VolatileFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = snapshotArray.ToByteArray(),
                Flags = 0
            };

            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        private OpenCifsServerOperationResult<Smb2IoctlResponse> HandlePipeTransceiveIoctl(
            ServerSessionRecord sessionRecord,
            uint treeId,
            Smb2IoctlRequest request,
            ServerOpenRecord? openRecord)
        {
            Smb2IoctlResponse defaultResponse = CreateIoctlResponse(request);

            if (openRecord == null || !openRecord.IsNamedPipeEndpoint || openRecord.NamedPipeEndpoint == null)
            {
                return CreateOperationResult(NtStatus.NotSupported, defaultResponse);
            }

            OpenCifsServerNamedPipeRequestContext context = new OpenCifsServerNamedPipeRequestContext(
                Options.ServerName,
                sessionRecord.State.SessionId,
                treeId,
                openRecord.State.Path,
                sessionRecord.UserName,
                sessionRecord.UserDomain,
                _NegotiatedDialect,
                request.InputBuffer,
                request.MaxOutputResponse,
                GetAvailableShares());
            OpenCifsServerNamedPipeResponse endpointResponse = openRecord.NamedPipeEndpoint.Transceive(context);
            byte[] outputBuffer = endpointResponse.OutputBuffer;

            if ((uint)outputBuffer.Length > request.MaxOutputResponse)
            {
                return CreateOperationResult(NtStatus.BufferOverflow, defaultResponse);
            }

            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = request.PersistentFileId,
                VolatileFileId = request.VolatileFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = outputBuffer,
                Flags = 0
            };
            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(endpointResponse.Status, response);
        }

        private OpenCifsServerOperationResult<Smb2IoctlResponse> HandleValidateNegotiateInfoIoctl(Smb2IoctlRequest request)
        {
            Smb2IoctlResponse defaultResponse = CreateIoctlResponse(request);

            if (_NegotiatedDialect == null)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            // [MS-SMB2] 3.3.5.15.12: SMB 3.1.1 protects the negotiation with the preauthentication integrity hash, so
            // a VALIDATE_NEGOTIATE_INFO request on a 3.1.1 connection, a too-small MaxOutputResponse, or any mismatch
            // with the original NEGOTIATE terminates the transport connection.
            if (_NegotiatedDialect.Value == SmbDialect.Smb311)
            {
                throw TerminateConnection("FSCTL_VALIDATE_NEGOTIATE_INFO is not valid on an SMB 3.1.1 connection; the connection is terminated ([MS-SMB2] 3.3.5.15.12).");
            }

            if (request.MaxOutputResponse < 24)
            {
                throw TerminateConnection("FSCTL_VALIDATE_NEGOTIATE_INFO MaxOutputResponse is smaller than the response; the connection is terminated ([MS-SMB2] 3.3.5.15.12).");
            }

            ValidateNegotiateInfoRequest validateRequest;

            try
            {
                validateRequest = ValidateNegotiateInfoRequest.ReadFrom(request.InputBuffer);
            }
            catch (ProtocolEncodingException)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            if (validateRequest.ClientGuid != _NegotiatedClientGuid ||
                validateRequest.SecurityMode != _NegotiatedClientSecurityMode ||
                validateRequest.Capabilities != _NegotiatedClientCapabilities ||
                !HasEquivalentValidateDialects(validateRequest.Dialects) ||
                (ImplementsSmb311() && !HasSameDialects(validateRequest.Dialects, _NegotiatedClientDialects)))
            {
                throw TerminateConnection("FSCTL_VALIDATE_NEGOTIATE_INFO does not match the original NEGOTIATE request; the connection is terminated ([MS-SMB2] 3.3.5.15.12).");
            }

            ValidateNegotiateInfoResponse validateResponse = new ValidateNegotiateInfoResponse
            {
                Capabilities = _NegotiatedServerCapabilities,
                ServerGuid = ServerGuid,
                SecurityMode = _NegotiatedServerSecurityMode,
                Dialect = _NegotiatedDialect.Value
            };

            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = WildcardIoctlFileId,
                VolatileFileId = WildcardIoctlFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = validateResponse.ToByteArray(),
                Flags = 0
            };

            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(NtStatus.Success, response);
        }

        private OpenCifsServerOperationResult<Smb2IoctlResponse> HandleDfsGetReferralsIoctl(Smb2IoctlRequest request)
        {
            Smb2IoctlResponse defaultResponse = CreateIoctlResponse(request);

            // [MS-SMB2] 3.3.5.15.2: without DFS, FSCTL_DFS_GET_REFERRALS and FSCTL_DFS_GET_REFERRALS_EX fail with
            // STATUS_FS_DRIVER_REQUIRED.
            if (!HasAnyDfsReferrals())
            {
                return CreateOperationResult(NtStatus.FsDriverRequired, defaultResponse);
            }

            ushort maxReferralLevel;
            string requestPath;

            try
            {
                if (request.CtlCode == (uint)FsctlCode.DfsGetReferralsEx)
                {
                    DfsReferralRequestEx referralRequestEx = DfsReferralRequestEx.ReadFrom(request.InputBuffer);
                    maxReferralLevel = referralRequestEx.MaxReferralLevel;
                    requestPath = referralRequestEx.RequestFileName;
                }
                else
                {
                    DfsReferralRequest referralRequest = DfsReferralRequest.ReadFrom(request.InputBuffer);
                    maxReferralLevel = referralRequest.MaxReferralLevel;
                    requestPath = referralRequest.RequestPath;
                }
            }
            catch (ProtocolEncodingException)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            if (maxReferralLevel < 2)
            {
                return CreateOperationResult(NtStatus.InvalidParameter, defaultResponse);
            }

            if (!TryCreateDfsReferralResponse(requestPath, out DfsReferralResponse? referralResponse) || referralResponse == null)
            {
                return CreateOperationResult(NtStatus.ObjectPathNotFound, defaultResponse);
            }

            byte[] outputBuffer = referralResponse.ToByteArray();
            NtStatus status = NtStatus.Success;

            if (outputBuffer.Length > request.MaxOutputResponse && request.MaxOutputResponse != 0)
            {
                status = NtStatus.BufferOverflow;
                byte[] truncatedBuffer = new byte[request.MaxOutputResponse];
                Array.Copy(outputBuffer, truncatedBuffer, truncatedBuffer.Length);
                outputBuffer = truncatedBuffer;
            }

            Smb2IoctlResponse response = new Smb2IoctlResponse
            {
                CtlCode = request.CtlCode,
                PersistentFileId = WildcardIoctlFileId,
                VolatileFileId = WildcardIoctlFileId,
                InputBuffer = Array.Empty<byte>(),
                OutputBuffer = outputBuffer,
                Flags = 0
            };
            Smb2IoctlResponseValidator.Validate(response);
            return CreateOperationResult(status, response);
        }

        private bool HasAnyDfsReferrals()
        {
            return _DfsReferralsByShare.Count != 0;
        }

        private Smb2ShareFlags GetShareFlags(string shareName, bool isNamedPipeShare)
        {
            if (isNamedPipeShare)
            {
                return Smb2ShareFlags.None;
            }

            return _DfsReferralsByShare.TryGetValue(shareName, out List<OpenCifsServerDfsReferral>? referrals) && referrals != null && referrals.Count != 0
                ? (Smb2ShareFlags.Dfs | Smb2ShareFlags.DfsRoot)
                : Smb2ShareFlags.None;
        }

        private bool TryCreateDfsReferralResponse(string requestPath, out DfsReferralResponse? response)
        {
            response = null;

            if (!TryMatchDfsReferralByRequestPath(requestPath, out DfsReferralMatch? match) || match == null)
            {
                return false;
            }

            OpenCifsServerDfsReferral[] referrals = match.Referrals;
            DfsReferralEntryV2[] entries = new DfsReferralEntryV2[referrals.Length];
            string matchedDfsPath = BuildDfsRequestPath(match.ServerName, match.ShareName, match.NamespacePath);

            for (int index = 0; index < referrals.Length; index++)
            {
                OpenCifsServerDfsReferral referral = referrals[index];
                string targetPath = NormalizeDfsRelativePath(referral.TargetPath);
                string networkAddress = BuildDfsRequestPath(referral.TargetServerName, referral.TargetShareName, targetPath);
                entries[index] = new DfsReferralEntryV2
                {
                    IsRootTarget = false,
                    TimeToLive = referral.TimeToLiveSeconds,
                    DfsPath = matchedDfsPath,
                    DfsAlternatePath = matchedDfsPath,
                    NetworkAddress = networkAddress
                };
            }

            response = new DfsReferralResponse
            {
                PathConsumed = checked((ushort)(matchedDfsPath.Length * 2)),
                HeaderFlags = DfsReferralHeaderFlags.StorageServers,
                Entries = entries
            };
            return true;
        }

        private static bool IsConnectionScopedFsctl(uint ctlCode)
        {
            switch ((FsctlCode)ctlCode)
            {
                case FsctlCode.DfsGetReferrals:
                case FsctlCode.DfsGetReferralsEx:
                case FsctlCode.QueryNetworkInterfaceInfo:
                case FsctlCode.ValidateNegotiateInfo:
                case FsctlCode.PipeWait:
                    return true;
                default:
                    return false;
            }
        }

        private static bool IsWildcardIoctlFileId(ulong persistentFileId, ulong volatileFileId)
        {
            return persistentFileId == WildcardIoctlFileId && volatileFileId == WildcardIoctlFileId;
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.15.12: a server that implements 3.1.1 compares the Dialects array with
        /// Connection.ClientDialects, element for element.
        /// </summary>
        private static bool HasSameDialects(IReadOnlyList<SmbDialect> requestDialects, SmbDialect[] clientDialects)
        {
            if (requestDialects.Count != clientDialects.Length)
            {
                return false;
            }

            for (int index = 0; index < clientDialects.Length; index++)
            {
                if (requestDialects[index] != clientDialects[index])
                {
                    return false;
                }
            }

            return true;
        }

        private bool ImplementsSmb311()
        {
            SmbDialect[] advertisedDialects = GetAdvertisedDialects();
            return advertisedDialects.Length != 0 && advertisedDialects[advertisedDialects.Length - 1] == SmbDialect.Smb311;
        }

        private bool HasEquivalentValidateDialects(IReadOnlyList<SmbDialect> requestDialects)
        {
            // [MS-SMB2] 3.3.5.15.12: the server determines the greatest common dialect between the dialects it
            // implements and the request's Dialects array; it must exist and equal Connection.Dialect.
            if (!_NegotiatedDialect.HasValue || requestDialects.Count == 0)
            {
                return false;
            }

            SmbDialect[] advertisedDialects = GetAdvertisedDialects();

            if (advertisedDialects.Length == 0)
            {
                return false;
            }

            SmbDialect[] candidateDialects = new SmbDialect[requestDialects.Count];

            for (int index = 0; index < requestDialects.Count; index++)
            {
                candidateDialects[index] = requestDialects[index];
            }

            return SmbDialectCatalog.TrySelectHighestCommonSmb2Dialect(
                    clientDialects: candidateDialects,
                    minimumServerDialect: advertisedDialects[0],
                    maximumServerDialect: advertisedDialects[advertisedDialects.Length - 1],
                    negotiatedDialect: out SmbDialect commonDialect) &&
                commonDialect == _NegotiatedDialect.Value;
        }

        private static Smb2LeaseState NormalizeLeaseState(Smb2LeaseState leaseState)
        {
            return leaseState & (Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching);
        }

        private static bool LeaseStateSupportsDurableReconnect(Smb2LeaseState leaseState)
        {
            return (NormalizeLeaseState(leaseState) & Smb2LeaseState.HandleCaching) != 0;
        }

        private void QueueOplockBreakNotification(ServerOpenRecord openRecord, Smb2OplockLevel newOplockLevel)
        {
            Smb2OplockBreakNotification notification = new Smb2OplockBreakNotification
            {
                OplockLevel = newOplockLevel,
                PersistentFileId = openRecord.State.PersistentFileId,
                VolatileFileId = openRecord.State.VolatileFileId
            };
            Smb2OplockBreakNotificationValidator.Validate(notification);
            openRecord.OwnerHost.EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
            {
                Header = openRecord.OwnerHost.CreateBreakNotificationHeader(openRecord.SessionId, isLeaseBreak: false),
                Payload = notification.ToByteArray()
            }, OpenCifsServerTelemetry.AsyncKindOplockBreak);
        }

        private void QueueLeaseBreakNotification(ulong sessionId, OpenCifsServerLeaseRecord leaseRecord, Smb2LeaseState currentLeaseState, Smb2LeaseState newLeaseState, ushort newEpoch, bool acknowledgmentRequired)
        {
            // [MS-SMB2] 3.3.4.7: a read-only lease break carries Flags zero and needs no acknowledgment.
            Smb2LeaseBreakNotification notification = new Smb2LeaseBreakNotification
            {
                NewEpoch = newEpoch,
                Flags = acknowledgmentRequired ? Smb2LeaseBreakNotificationFlags.AcknowledgmentRequired : 0,
                LeaseKey = leaseRecord.LeaseKey,
                CurrentLeaseState = currentLeaseState,
                NewLeaseState = newLeaseState,
                BreakReason = 0,
                AccessMaskHint = 0,
                ShareMaskHint = 0
            };
            Smb2LeaseBreakNotificationValidator.Validate(notification);
            EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
            {
                Header = CreateBreakNotificationHeader(sessionId, isLeaseBreak: true),
                Payload = notification.ToByteArray()
            }, OpenCifsServerTelemetry.AsyncKindLeaseBreak);
        }

        private static bool CanReadData(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericRead | FileReadData)) != 0;
        }

        private static bool CanRead(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericRead | GenericExecute | FileReadData | FileReadAttributes)) != 0;
        }

        private static bool CanReadAttributes(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericRead | GenericExecute | FileReadAttributes)) != 0;
        }

        private static bool CanListDirectory(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericRead | FileReadData)) != 0;
        }

        private void PublishNameChangeNotification(string fullPath, bool isDirectory, FileNotifyAction action)
        {
            PublishChangeNotifyEvents(new ChangeNotifyEvent
            {
                FullPath = fullPath,
                Action = action,
                Filter = isDirectory ? FileNotifyChangeFilter.DirName : FileNotifyChangeFilter.FileName
            });
        }

        private void PublishModifiedNotification(string fullPath, FileNotifyChangeFilter filter)
        {
            if (filter == FileNotifyChangeFilter.None)
            {
                return;
            }

            PublishChangeNotifyEvents(new ChangeNotifyEvent
            {
                FullPath = fullPath,
                Action = FileNotifyAction.Modified,
                Filter = filter
            });
        }

        private void PublishChangeNotifyEvents(params ChangeNotifyEvent[] events)
        {
            if (events == null || events.Length == 0)
            {
                return;
            }

            List<PendingChangeNotifyDispatchTarget> dispatchableSubscriptions = GetDispatchableChangeNotifySubscriptions();

            HashSet<string> answeredOpens = new HashSet<string>(StringComparer.Ordinal);

            for (int index = 0; index < dispatchableSubscriptions.Count; index++)
            {
                PendingChangeNotifyDispatchTarget target = dispatchableSubscriptions[index];
                answeredOpens.Add(GetChangeNotifyOpenKey(target.OwnerHost, target.Subscription.VolatileFileId));
                TryQueueChangeNotifyResponse(target, events);
            }

            BufferChangeNotifyEventsForIdleWatches(events, answeredOpens);
        }

        /// <summary>
        /// [MS-FSA] 2.1.4.1: a change that matches an open's ChangeNotifyEntry while no CHANGE_NOTIFY is pending on the
        /// open is kept in its NotifyEventList; past <see cref="MaxBufferedChangeNotifyBytes" /> the list is dropped
        /// and the next request completes with STATUS_NOTIFY_ENUM_DIR.
        /// </summary>
        private void BufferChangeNotifyEventsForIdleWatches(IReadOnlyList<ChangeNotifyEvent> events, HashSet<string> answeredOpens)
        {
            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (KeyValuePair<ulong, ChangeNotifyWatch> entry in host._ChangeNotifyWatches)
                {
                    ChangeNotifyWatch watch = entry.Value;

                    lock (watch)
                    {
                        PendingChangeNotifySubscription? template = watch.Template;

                        if (template == null ||
                            answeredOpens.Contains(GetChangeNotifyOpenKey(host, entry.Key)) ||
                            host.HasPendingChangeNotify(entry.Key))
                        {
                            continue;
                        }

                        for (int index = 0; index < events.Count; index++)
                        {
                            ChangeNotifyEvent changeEvent = events[index];

                            if ((template.CompletionFilter & changeEvent.Filter) == 0 ||
                                !TryGetChangeNotifyRelativePath(template, changeEvent.FullPath, out string? relativePath) ||
                                relativePath == null)
                            {
                                continue;
                            }

                            if (watch.Overflowed)
                            {
                                continue;
                            }

                            watch.BufferedBytes += 12 + (relativePath.Length * 2) + 4;

                            if (watch.BufferedBytes > MaxBufferedChangeNotifyBytes)
                            {
                                watch.Overflowed = true;
                                watch.Buffered.Clear();
                                continue;
                            }

                            watch.Buffered.Add(new FileNotifyInformation
                            {
                                Action = changeEvent.Action,
                                FileName = relativePath
                            });
                        }
                    }
                }
            }
        }

        private static string GetChangeNotifyOpenKey(OpenCifsServerHost host, ulong volatileFileId)
        {
            return host._HostId.ToString("N") + ":" + volatileFileId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        private bool HasPendingChangeNotify(ulong volatileFileId)
        {
            foreach (PendingChangeNotifySubscription subscription in _PendingChangeNotifySubscriptions.Values)
            {
                if (subscription.VolatileFileId == volatileFileId)
                {
                    return true;
                }
            }

            return false;
        }

        private List<PendingChangeNotifyDispatchTarget> GetDispatchableChangeNotifySubscriptions()
        {
            Dictionary<string, PendingChangeNotifyDispatchTarget> firstByOpen = new Dictionary<string, PendingChangeNotifyDispatchTarget>(StringComparer.Ordinal);

            foreach (OpenCifsServerHost host in _SharedState.Hosts)
            {
                foreach (PendingChangeNotifySubscription subscription in host._PendingChangeNotifySubscriptions.Values)
                {
                    string key = host._HostId.ToString("N") +
                        ":" +
                        subscription.VolatileFileId.ToString(System.Globalization.CultureInfo.InvariantCulture);

                    if (!firstByOpen.TryGetValue(key, out PendingChangeNotifyDispatchTarget? existingTarget) ||
                        subscription.SequenceId < existingTarget.Subscription.SequenceId)
                    {
                        firstByOpen[key] = new PendingChangeNotifyDispatchTarget
                        {
                            OwnerHost = host,
                            Subscription = subscription
                        };
                    }
                }
            }

            List<PendingChangeNotifyDispatchTarget> subscriptions = new List<PendingChangeNotifyDispatchTarget>(firstByOpen.Values);
            subscriptions.Sort((left, right) => left.Subscription.SequenceId.CompareTo(right.Subscription.SequenceId));
            return subscriptions;
        }

        private void TryQueueChangeNotifyResponse(PendingChangeNotifyDispatchTarget dispatchTarget, IReadOnlyList<ChangeNotifyEvent> events)
        {
            OpenCifsServerHost ownerHost = dispatchTarget.OwnerHost;
            PendingChangeNotifySubscription subscription = dispatchTarget.Subscription;

            if (!ownerHost.TryGetPendingRequestHeader(subscription.MessageId, out Smb2Header? requestHeader) || requestHeader == null)
            {
                ownerHost._PendingChangeNotifySubscriptions.TryRemove(subscription.MessageId, out _);
                return;
            }

            List<FileNotifyInformation> entries = new List<FileNotifyInformation>();

            for (int index = 0; index < events.Count; index++)
            {
                ChangeNotifyEvent changeEvent = events[index];

                if ((subscription.CompletionFilter & changeEvent.Filter) == 0)
                {
                    continue;
                }

                if (!TryGetChangeNotifyRelativePath(subscription, changeEvent.FullPath, out string? relativePath) || relativePath == null)
                {
                    continue;
                }

                entries.Add(new FileNotifyInformation
                {
                    Action = changeEvent.Action,
                    FileName = relativePath
                });
            }

            if (entries.Count == 0)
            {
                return;
            }

            // Events published on other threads may race for the same subscription; the one that removes it answers.
            if (!ownerHost._PendingChangeNotifySubscriptions.TryRemove(subscription.MessageId, out _))
            {
                return;
            }

            byte[] encodedEntries = FileNotifyInformation.EncodeEntries(entries);
            Smb2ChangeNotifyResponse response = new Smb2ChangeNotifyResponse();
            NtStatus status;

            if (subscription.OutputBufferLength == 0 || encodedEntries.Length > subscription.OutputBufferLength)
            {
                status = NtStatus.NotifyEnumDir;
                response.OutputBuffer = Array.Empty<byte>();
            }
            else
            {
                status = NtStatus.Success;
                response.OutputBuffer = encodedEntries;
            }

            Smb2ChangeNotifyResponseValidator.Validate(response);
            ownerHost.EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
            {
                Header = ownerHost.CreateResponseHeader(requestHeader, status, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                Payload = response.ToByteArray()
            }, OpenCifsServerTelemetry.AsyncKindChangeNotify);
        }

        private void QueueCancelledChangeNotifyResponsesForOpen(ulong volatileFileId, bool closedByClient = false)
        {
            // The open is going away, and its ChangeNotifyEntry with it ([MS-FSA] 2.1.5.4 cleanup).
            _ChangeNotifyWatches.TryRemove(volatileFileId, out _);
            List<ulong> messageIds = new List<ulong>();

            foreach (KeyValuePair<ulong, PendingChangeNotifySubscription> entry in _PendingChangeNotifySubscriptions)
            {
                if (entry.Value.VolatileFileId == volatileFileId)
                {
                    messageIds.Add(entry.Key);
                }
            }

            for (int index = 0; index < messageIds.Count; index++)
            {
                ulong messageId = messageIds[index];

                if (!_PendingChangeNotifySubscriptions.TryRemove(messageId, out _))
                {
                    continue;
                }

                Smb2Header? requestHeader;

                lock (_ConnectionSync)
                {
                    if (!_PendingRequests.TryGetValue(messageId, out RequestState? requestState) || requestState == null || requestState.Header == null)
                    {
                        continue;
                    }

                    requestState.Cancel();
                    requestHeader = requestState.Header;
                }

                if (closedByClient)
                {
                    // [MS-SMB2] 3.3.5.10: a CLOSE completes every CHANGE_NOTIFY pending on the FileId with an SMB2
                    // CHANGE_NOTIFY Response carrying STATUS_NOTIFY_CLEANUP.
                    Smb2ChangeNotifyResponse cleanupResponse = new Smb2ChangeNotifyResponse();
                    cleanupResponse.OutputBuffer = Array.Empty<byte>();
                    Smb2ChangeNotifyResponseValidator.Validate(cleanupResponse);
                    EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
                    {
                        Header = CreateResponseHeader(requestHeader, NtStatus.NotifyCleanup, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                        Payload = cleanupResponse.ToByteArray()
                    }, OpenCifsServerTelemetry.AsyncKindChangeNotifyCancelled);
                    continue;
                }

                Smb2ErrorResponse cancelledErrorResponse = new Smb2ErrorResponse();
                Smb2ErrorResponseValidator.Validate(cancelledErrorResponse);
                EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
                {
                    Header = CreateResponseHeader(requestHeader, NtStatus.Cancelled, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                    Payload = cancelledErrorResponse.ToByteArray()
                }, OpenCifsServerTelemetry.AsyncKindChangeNotifyCancelled);
            }
        }

        /// <summary>
        /// [MS-FSA] 2.1.5.15.3 (and the delete-on-close close of 2.1.5.4): once a directory is delete-pending, every
        /// CHANGE_NOTIFY pending on it completes with STATUS_DELETE_PENDING, on whichever connection it waits.
        /// </summary>
        private void CompleteChangeNotifyForDeletePendingDirectory(string directoryFullPath)
        {
            // Under ChangeNotifySync: a CHANGE_NOTIFY registered after this scan sees the delete-pending state, which
            // was set before it (see HandleChangeNotifyCore).
            lock (_SharedState.ChangeNotifySync)
            {
                foreach (OpenCifsServerHost host in _SharedState.Hosts)
                {
                    List<PendingChangeNotifySubscription> matches = new List<PendingChangeNotifySubscription>();

                    foreach (PendingChangeNotifySubscription subscription in host._PendingChangeNotifySubscriptions.Values)
                    {
                        StringComparison comparison = subscription.IsCaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

                        if (string.Equals(subscription.DirectoryFullPath, directoryFullPath, comparison))
                        {
                            matches.Add(subscription);
                        }
                    }

                    for (int index = 0; index < matches.Count; index++)
                    {
                        ulong messageId = matches[index].MessageId;

                        if (!host._PendingChangeNotifySubscriptions.TryRemove(messageId, out _))
                        {
                            continue;
                        }

                        Smb2Header? requestHeader;

                        lock (host._ConnectionSync)
                        {
                            if (!host._PendingRequests.TryGetValue(messageId, out RequestState? requestState) || requestState == null || requestState.Header == null)
                            {
                                continue;
                            }

                            requestState.Cancel();
                            requestHeader = requestState.Header;
                        }

                        Smb2ErrorResponse deletePendingResponse = new Smb2ErrorResponse();
                        Smb2ErrorResponseValidator.Validate(deletePendingResponse);
                        host.EnqueueAsyncResponse(new OpenCifsServerAsyncResponse
                        {
                            Header = host.CreateResponseHeader(requestHeader, NtStatus.DeletePending, sessionId: requestHeader.SessionId, treeId: requestHeader.TreeId),
                            Payload = deletePendingResponse.ToByteArray()
                        }, OpenCifsServerTelemetry.AsyncKindChangeNotify);
                    }
                }
            }
        }

        private static bool CanWrite(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericWrite | FileWriteData | FileAppendData | FileWriteAttributes)) != 0;
        }

        private static bool CanWriteAttributes(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericWrite | FileWriteAttributes)) != 0;
        }

        private static bool CanWriteData(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | GenericWrite | FileWriteData | FileAppendData)) != 0;
        }

        private static bool CanDelete(uint desiredAccess)
        {
            return (desiredAccess & (GenericAll | MaximumAllowed | DeleteAccess)) != 0;
        }

        private static bool ShouldApplyExplicitFileTime(ulong value)
        {
            return value != 0 && !IsStickyFileTimeDirective(value);
        }

        private static bool IsStickyFileTimeDirective(ulong value)
        {
            return value == StickyDisableFileTimeDirective || value == StickyEnableFileTimeDirective;
        }

        private static bool IsEnableStickyFileTimeDirective(ulong value)
        {
            return value == StickyEnableFileTimeDirective;
        }

        private static bool TryConvertFileTimeToUtcDateTime(ulong value, out DateTime utcValue)
        {
            try
            {
                long signedValue = checked((long)value);
                utcValue = DateTime.FromFileTimeUtc(signedValue);
                return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                utcValue = default;
                return false;
            }
            catch (OverflowException)
            {
                utcValue = default;
                return false;
            }
        }

        private static bool ValidateAuthenticateTokenTargetInfo(OpenCifsNtlmAuthenticateToken authenticateToken, string expectedServerName, string expectedUserDomain)
        {
            return ValidateAuthenticateTokenTargetInfo(authenticateToken.NtChallengeResponse, expectedServerName, expectedUserDomain);
        }

        private static bool ValidateAuthenticateTokenTargetInfo(ReadOnlySpan<byte> ntChallengeResponse, string expectedServerName, string expectedUserDomain)
        {
            try
            {
                NtlmV2Response ntlmResponse = NtlmV2Response.ReadFrom(ntChallengeResponse.ToArray());
                string actualServerName = string.Empty;
                string actualDomainName = string.Empty;

                for (int index = 0; index < ntlmResponse.ClientChallenge.AvPairs.Length; index++)
                {
                    NtlmAvPair avPair = ntlmResponse.ClientChallenge.AvPairs[index];

                    if (avPair.AvId == NtlmAvPairId.NetBiosComputerName)
                    {
                        actualServerName = Encoding.Unicode.GetString(avPair.Value);
                    }
                    else if (avPair.AvId == NtlmAvPairId.NetBiosDomainName)
                    {
                        actualDomainName = Encoding.Unicode.GetString(avPair.Value);
                    }
                }

                return string.Equals(actualServerName, expectedServerName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(actualDomainName, expectedUserDomain, StringComparison.OrdinalIgnoreCase);
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }
        }

        private static string ExtractShareName(string path)
        {
            string trimmedPath = path.Trim();

            if (!trimmedPath.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return trimmedPath.Trim('\\');
            }

            string[] parts = trimmedPath.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);

            if (parts.Length < 2)
            {
                return string.Empty;
            }

            return parts[1];
        }

        private bool TryMatchDfsReferral(string shareName, string relativePath, out OpenCifsServerDfsReferral[] referrals, out string matchedNamespacePath)
        {
            referrals = Array.Empty<OpenCifsServerDfsReferral>();
            matchedNamespacePath = string.Empty;

            if (!_DfsReferralsByShare.TryGetValue(shareName, out List<OpenCifsServerDfsReferral>? configuredReferrals) || configuredReferrals == null || configuredReferrals.Count == 0)
            {
                return false;
            }

            string normalizedRelativePath = NormalizeDfsRelativePath(relativePath);
            string? bestNamespacePath = null;
            int bestMatchLength = -1;

            for (int index = 0; index < configuredReferrals.Count; index++)
            {
                string candidateNamespacePath = NormalizeDfsRelativePath(configuredReferrals[index].NamespacePath);

                if (!PathFallsUnderDfsNamespace(candidateNamespacePath, normalizedRelativePath))
                {
                    continue;
                }

                if (candidateNamespacePath.Length > bestMatchLength)
                {
                    bestMatchLength = candidateNamespacePath.Length;
                    bestNamespacePath = candidateNamespacePath;
                }
            }

            if (bestNamespacePath == null)
            {
                return false;
            }

            List<OpenCifsServerDfsReferral> matches = configuredReferrals.FindAll(
                referral => StringComparer.OrdinalIgnoreCase.Equals(NormalizeDfsRelativePath(referral.NamespacePath), bestNamespacePath));

            if (matches.Count == 0)
            {
                return false;
            }

            referrals = matches.ToArray();
            matchedNamespacePath = bestNamespacePath;
            return true;
        }

        private bool TryMatchDfsReferralByRequestPath(string requestPath, out DfsReferralMatch? match)
        {
            match = null;
            string normalizedRequestPath = NormalizeDfsRequestPath(requestPath);
            string[] parts = normalizedRequestPath.Trim('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);

            if (parts.Length < 2)
            {
                return false;
            }

            string serverName = parts[0];
            string shareName = parts[1];
            string relativePath = parts.Length <= 2 ? string.Empty : string.Join("\\", parts, 2, parts.Length - 2);

            if (!TryMatchDfsReferral(shareName, relativePath, out OpenCifsServerDfsReferral[] referrals, out string matchedNamespacePath))
            {
                return false;
            }

            match = new DfsReferralMatch
            {
                ServerName = serverName,
                ShareName = shareName,
                NamespacePath = matchedNamespacePath,
                Referrals = referrals
            };
            return true;
        }

        private static bool PathFallsUnderDfsNamespace(string namespacePath, string relativePath)
        {
            if (string.IsNullOrEmpty(namespacePath))
            {
                return true;
            }

            if (string.Equals(namespacePath, relativePath, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return relativePath.StartsWith(namespacePath + "\\", StringComparison.OrdinalIgnoreCase);
        }

        private static string NormalizeDfsRelativePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || path == "/" || path == "\\")
            {
                return string.Empty;
            }

            return path.Trim().Replace('/', '\\').Trim('\\');
        }

        private static string NormalizeDfsRequestPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                throw new ProtocolEncodingException("The DFS request path cannot be empty.");
            }

            string normalizedPath = path.Trim().Replace('/', '\\');

            while (normalizedPath.StartsWith("\\\\", StringComparison.Ordinal))
            {
                normalizedPath = normalizedPath.Substring(1);
            }

            normalizedPath = "\\" + normalizedPath.Trim('\\');

            while (normalizedPath.Contains("\\\\", StringComparison.Ordinal))
            {
                normalizedPath = normalizedPath.Replace("\\\\", "\\", StringComparison.Ordinal);
            }

            return normalizedPath;
        }

        private static string BuildDfsRequestPath(string serverName, string shareName, string? relativePath = null)
        {
            if (string.IsNullOrWhiteSpace(serverName))
            {
                throw new ArgumentNullException(nameof(serverName), "ServerName cannot be null or whitespace.");
            }

            if (string.IsNullOrWhiteSpace(shareName))
            {
                throw new ArgumentNullException(nameof(shareName), "ShareName cannot be null or whitespace.");
            }

            string normalizedServerName = serverName.Trim().Trim('\\');
            string normalizedShareName = shareName.Trim().Trim('\\');
            string normalizedRelativePath = NormalizeDfsRelativePath(relativePath ?? string.Empty);
            return string.IsNullOrEmpty(normalizedRelativePath)
                ? "\\" + normalizedServerName + "\\" + normalizedShareName
                : "\\" + normalizedServerName + "\\" + normalizedShareName + "\\" + normalizedRelativePath;
        }

        private static string FormatQueryInfoClass(Smb2QueryInfoRequest request)
        {
            if (request.InfoType == Smb2InfoType.FileSystem)
            {
                return ((FileSystemInformationClass)(byte)request.FileInfoClass).ToString();
            }

            return request.FileInfoClass.ToString();
        }

        private static ulong ToFileTimeUtc(DateTimeOffset value)
        {
            return unchecked((ulong)value.UtcDateTime.ToFileTimeUtc());
        }

        private bool TryParseInitialSessionSetupToken(ReadOnlyMemory<byte> securityBuffer, out InitialSessionSetupToken? token, out NtStatus status)
        {
            token = null;
            status = NtStatus.InvalidParameter;

            if (StartsWithNtlmSignature(securityBuffer))
            {
                if (Options.AuthenticationMechanism != OpenCifsAuthenticationMechanism.Ntlm)
                {
                    status = NtStatus.NotSupported;
                    return false;
                }

                try
                {
                    token = new InitialSessionSetupToken
                    {
                        Flavor = SessionSetupFlavor.RawNtlm,
                        StandardNegotiateMessageBytes = securityBuffer.ToArray(),
                        StandardNegotiateMessage = NtlmNegotiateMessage.ReadFrom(securityBuffer)
                    };
                    status = NtStatus.Success;
                    return true;
                }
                catch (ProtocolEncodingException)
                {
                    return false;
                }
            }

            // RFC 4121 section 4.1: a Kerberos V5 initial context token without a SPNEGO wrapper.
            if (TryUnwrapKerberosToken(securityBuffer, out string? rawMechanismOid, out ushort rawTokenId, out ReadOnlyMemory<byte> rawMessage) &&
                KerberosGssToken.IsKerberosOid(rawMechanismOid))
            {
                if (Options.KerberosAcceptor == null)
                {
                    status = NtStatus.NotSupported;
                    return false;
                }

                if (rawTokenId != KerberosGssToken.TokenIdApRequest)
                {
                    status = NtStatus.SecInvalidToken;
                    return false;
                }

                token = new InitialSessionSetupToken
                {
                    Flavor = SessionSetupFlavor.RawKerberos,
                    SelectedMechanismOid = rawMechanismOid,
                    KerberosApRequest = rawMessage.ToArray()
                };
                status = NtStatus.Success;
                return true;
            }

            SpnegoNegTokenInit initToken;

            try
            {
                initToken = SpnegoTokenCodec.DecodeNegTokenInit(securityBuffer);
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }

            bool selected = SpnegoMechanismNegotiator.TrySelectMechanism(
                request: initToken,
                supportedMechanisms: GetSupportedSpnegoMechanisms(),
                selectedMechanism: out string? selectedMechanism);

            if (!selected || string.IsNullOrWhiteSpace(selectedMechanism))
            {
                status = NtStatus.NotSupported;
                return false;
            }

            // [RFC4178] 3.2: the optimistic mechToken belongs to the initiator's first mechanism; when the acceptor selects
            // another one it is ignored and the selected mechanism starts in the next leg.
            bool optimisticTokenApplies = initToken.MechanismToken != null &&
                string.Equals(initToken.MechanismTypes[0], selectedMechanism, StringComparison.Ordinal);

            if (OpenCifsAuthenticationMechanismCatalog.IsKerberosMechanismOid(selectedMechanism))
            {
                byte[]? apRequest = null;

                if (optimisticTokenApplies)
                {
                    if (!TryUnwrapKerberosToken(initToken.MechanismToken!, out string? _, out ushort tokenId, out ReadOnlyMemory<byte> message) ||
                        tokenId != KerberosGssToken.TokenIdApRequest)
                    {
                        WriteDiagnostic("Kerberos session setup refused with SEC_E_INVALID_TOKEN: the optimistic mechToken is not a Kerberos AP-REQ (RFC 4121 section 4.1).");
                        status = NtStatus.SecInvalidToken;
                        return false;
                    }

                    apRequest = message.ToArray();
                }

                token = new InitialSessionSetupToken
                {
                    Flavor = SessionSetupFlavor.SpnegoKerberos,
                    SpnegoInitToken = initToken,
                    SelectedMechanismOid = selectedMechanism,
                    KerberosApRequest = apRequest
                };
                status = NtStatus.Success;
                return true;
            }

            if (!string.Equals(selectedMechanism, SpnegoMechanismOid.Ntlm, StringComparison.Ordinal))
            {
                status = NtStatus.NotSupported;
                return false;
            }

            if (!optimisticTokenApplies)
            {
                // [RFC4178] 3.2, 4.2.2: without an optimistic token (NTLM is not the initiator's first choice, or the
                // initiator sent none) the acceptor selects NTLM in a negTokenResp and the NTLM NEGOTIATE_MESSAGE
                // follows in the next leg.
                token = new InitialSessionSetupToken
                {
                    Flavor = SessionSetupFlavor.SpnegoNtlm,
                    SpnegoInitToken = initToken,
                    SelectedMechanismOid = selectedMechanism
                };
                status = NtStatus.Success;
                return true;
            }

            byte[] optimisticToken = initToken.MechanismToken!;

            if (StartsWithNtlmSignature(optimisticToken))
            {
                try
                {
                    token = new InitialSessionSetupToken
                    {
                        Flavor = SessionSetupFlavor.SpnegoNtlm,
                        SpnegoInitToken = initToken,
                        SelectedMechanismOid = selectedMechanism,
                        StandardNegotiateMessageBytes = (byte[])optimisticToken.Clone(),
                        StandardNegotiateMessage = NtlmNegotiateMessage.ReadFrom(optimisticToken)
                    };
                    status = NtStatus.Success;
                    return true;
                }
                catch (ProtocolEncodingException)
                {
                    return false;
                }
            }

            try
            {
                token = new InitialSessionSetupToken
                {
                    Flavor = SessionSetupFlavor.LegacyOpenCifs,
                    SpnegoInitToken = initToken,
                    SelectedMechanismOid = selectedMechanism,
                    LegacyNegotiateToken = OpenCifsNtlmNegotiateToken.ReadFrom(optimisticToken)
                };
                status = NtStatus.Success;
                return true;
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }
        }

        private static bool TryExtractStandardAuthenticateToken(ReadOnlyMemory<byte> securityBuffer, SessionSetupFlavor flavor, out byte[]? authenticateBytes, out NtStatus status)
        {
            authenticateBytes = null;
            status = NtStatus.InvalidParameter;

            if (flavor == SessionSetupFlavor.RawNtlm)
            {
                if (!StartsWithNtlmSignature(securityBuffer))
                {
                    return false;
                }

                authenticateBytes = securityBuffer.ToArray();
                status = NtStatus.Success;
                return true;
            }

            SpnegoNegTokenResp responseToken;

            try
            {
                responseToken = SpnegoTokenCodec.DecodeNegTokenResp(securityBuffer);
            }
            catch (ProtocolEncodingException)
            {
                return false;
            }

            if (responseToken.ResponseToken == null || !StartsWithNtlmSignature(responseToken.ResponseToken))
            {
                return false;
            }

            authenticateBytes = (byte[])responseToken.ResponseToken.Clone();
            status = NtStatus.Success;
            return true;
        }

        private NtlmChallengeMessage CreateStandardChallengeMessage(NtlmNegotiateMessage negotiateMessage, byte[] serverChallenge, string expectedServerName, string expectedUserDomain)
        {
            NtlmNegotiateFlags flags = negotiateMessage.Flags |
                NtlmNegotiateFlags.RequestTarget |
                NtlmNegotiateFlags.Ntlm |
                NtlmNegotiateFlags.AlwaysSign |
                NtlmNegotiateFlags.TargetInfo |
                NtlmNegotiateFlags.TargetTypeServer;

            if ((flags & NtlmNegotiateFlags.Unicode) != 0)
            {
                flags &= ~NtlmNegotiateFlags.Oem;
            }
            else if ((flags & NtlmNegotiateFlags.Oem) == 0)
            {
                throw new ProtocolEncodingException("The NTLM negotiate message did not advertise a supported text encoding.");
            }

            if ((flags & NtlmNegotiateFlags.ExtendedSessionSecurity) != 0)
            {
                flags &= ~NtlmNegotiateFlags.LmKey;
            }

            LittleEndianWriter timestampWriter = new LittleEndianWriter();
            timestampWriter.WriteUInt64(ToFileTimeUtc(DateTimeOffset.UtcNow));

            return new NtlmChallengeMessage
            {
                Flags = flags,
                // [MS-NLMP] 2.2.1.2, 2.2.2.10, 3.2.5.1.1: with NTLMSSP_NEGOTIATE_VERSION the CHALLENGE carries the
                // server's VERSION structure: product version 10.0, build 20348, NTLMRevisionCurrent 0x0F.
                Version = (flags & NtlmNegotiateFlags.Version) != 0 ? new byte[] { 10, 0, 0x7C, 0x4F, 0, 0, 0, 0x0F } : null,
                ServerChallenge = serverChallenge,
                TargetName = expectedServerName,
                TargetInfo = new NtlmAvPair[]
                {
                    new NtlmAvPair
                    {
                        AvId = NtlmAvPairId.NetBiosComputerName,
                        Value = Encoding.Unicode.GetBytes(expectedServerName)
                    },
                    new NtlmAvPair
                    {
                        AvId = NtlmAvPairId.NetBiosDomainName,
                        Value = Encoding.Unicode.GetBytes(expectedUserDomain)
                    },
                    new NtlmAvPair
                    {
                        AvId = NtlmAvPairId.Timestamp,
                        Value = timestampWriter.ToArray()
                    }
                }
            };
        }

        private string DetermineChallengeTargetDomain()
        {
            string? expectedDomain = null;

            foreach (string candidateDomain in _RegisteredAccountDomains)
            {
                if (string.IsNullOrWhiteSpace(candidateDomain))
                {
                    continue;
                }

                if (expectedDomain == null)
                {
                    expectedDomain = candidateDomain;
                    continue;
                }

                if (!string.Equals(expectedDomain, candidateDomain, StringComparison.OrdinalIgnoreCase))
                {
                    return Options.ServerName;
                }
            }

            return expectedDomain ?? Options.ServerName;
        }

        private static bool StartsWithNtlmSignature(ReadOnlyMemory<byte> token)
        {
            ReadOnlySpan<byte> span = token.Span;
            ReadOnlySpan<byte> signature = "NTLMSSP\0"u8;
            return span.Length >= signature.Length && span.Slice(0, signature.Length).SequenceEqual(signature);
        }

        private static byte[]? TryReadSpnegoMechanismListMic(ReadOnlyMemory<byte> securityBuffer)
        {
            try
            {
                return SpnegoTokenCodec.DecodeNegTokenResp(securityBuffer).MechanismListMic;
            }
            catch (ProtocolEncodingException)
            {
                return null;
            }
        }

        private static byte[] ComputeSpnegoMechanismListMic(IReadOnlyList<string> mechanismTypes, NtlmNegotiateFlags flags, ReadOnlySpan<byte> sessionKey, bool serverToClient)
        {
            if (mechanismTypes == null)
            {
                throw new ArgumentNullException(nameof(mechanismTypes), "MechanismTypes cannot be null.");
            }

            if (mechanismTypes.Count == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(mechanismTypes), "At least one SPNEGO mechanism type is required.");
            }

            if (sessionKey.Length == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(sessionKey), "The exported NTLM session key cannot be empty.");
            }

            byte[] mechanismTypeList = EncodeSpnegoMechanismTypeList(mechanismTypes);
            byte[] signature = new byte[16];
            LittleEndianWriter writer = new LittleEndianWriter();
            writer.WriteUInt32(0);
            writer.WriteBytes(mechanismTypeList);
            byte[] checksum = HmacMd5.HashData(
                CreateNtlmSigningKey(flags, sessionKey, serverToClient),
                writer.ToArray());

            if ((flags & NtlmNegotiateFlags.KeyExchange) != 0)
            {
                checksum = Rc4.Transform(
                    CreateNtlmSealingKey(flags, sessionKey, serverToClient),
                    checksum.AsSpan(0, 8));
            }

            LittleEndianWriter signatureWriter = new LittleEndianWriter();
            signatureWriter.WriteUInt32(1);
            signatureWriter.WriteBytes(checksum.AsSpan(0, 8));
            signatureWriter.WriteUInt32(0);
            return signatureWriter.ToArray();
        }

        private static byte[] EncodeSpnegoMechanismTypeList(IReadOnlyList<string> mechanismTypes)
        {
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();

            for (int index = 0; index < mechanismTypes.Count; index++)
            {
                if (string.IsNullOrWhiteSpace(mechanismTypes[index]))
                {
                    throw new ArgumentException("MechanismTypes cannot contain null or whitespace entries.", nameof(mechanismTypes));
                }

                writer.WriteObjectIdentifier(mechanismTypes[index]);
            }

            writer.PopSequence();
            return writer.Encode();
        }

        private static byte[] CreateNtlmSigningKey(NtlmNegotiateFlags flags, ReadOnlySpan<byte> sessionKey, bool serverToClient)
        {
            if ((flags & NtlmNegotiateFlags.ExtendedSessionSecurity) == 0)
            {
                if ((flags & NtlmNegotiateFlags.AlwaysSign) != 0)
                {
                    return Array.Empty<byte>();
                }

                throw new NotSupportedException("The bounded SPNEGO mechListMIC helper requires NTLM extended session security.");
            }

            string direction = serverToClient ? "server-to-client" : "client-to-server";
            byte[] suffix = Encoding.ASCII.GetBytes("session key to " + direction + " signing key magic constant\0");
            byte[] material = new byte[sessionKey.Length + suffix.Length];
            sessionKey.CopyTo(material);
            suffix.CopyTo(material.AsSpan(sessionKey.Length));
            return MD5.HashData(material);
        }

        private static byte[] CreateNtlmSealingKey(NtlmNegotiateFlags flags, ReadOnlySpan<byte> sessionKey, bool serverToClient)
        {
            ReadOnlySpan<byte> baseSealKey;

            if ((flags & NtlmNegotiateFlags.ExtendedSessionSecurity) != 0)
            {
                if ((flags & NtlmNegotiateFlags.Key128) != 0)
                {
                    baseSealKey = sessionKey;
                }
                else if ((flags & NtlmNegotiateFlags.Key56) != 0)
                {
                    baseSealKey = sessionKey.Slice(0, Math.Min(7, sessionKey.Length));
                }
                else
                {
                    baseSealKey = sessionKey.Slice(0, Math.Min(5, sessionKey.Length));
                }

                string direction = serverToClient ? "server-to-client" : "client-to-server";
                byte[] material = new byte[baseSealKey.Length + ("session key to " + direction + " sealing key magic constant\0").Length];
                baseSealKey.CopyTo(material);
                Encoding.ASCII.GetBytes("session key to " + direction + " sealing key magic constant\0").CopyTo(material.AsSpan(baseSealKey.Length));
                return MD5.HashData(material);
            }

            throw new NotSupportedException("The bounded SPNEGO mechListMIC helper requires NTLM extended session security.");
        }

        private sealed class InitialSessionSetupToken
        {
            public SessionSetupFlavor Flavor { get; set; }

            public SpnegoNegTokenInit? SpnegoInitToken { get; set; }

            public OpenCifsNtlmNegotiateToken? LegacyNegotiateToken { get; set; }

            public NtlmNegotiateMessage? StandardNegotiateMessage { get; set; }

            public byte[]? StandardNegotiateMessageBytes { get; set; }

            public string? SelectedMechanismOid { get; set; }

            public byte[]? KerberosApRequest { get; set; }
        }

        private enum SessionSetupFlavor
        {
            LegacyOpenCifs,
            RawNtlm,
            SpnegoNtlm,
            SpnegoKerberos,
            RawKerberos
        }

        /// <summary>
        /// State of the packet being dispatched in the current asynchronous flow.
        /// </summary>
        private sealed class RequestContext
        {
            public bool Signed { get; set; }

            /// <summary>
            /// Directory lease breaks sent once the packet's response is written, when the transport sends them.
            /// </summary>
            public OpenCifsServerDeferredDirectoryBreaks? DeferredDirectoryBreaks { get; set; }

            public bool Encrypted { get; set; }

            public bool CompoundEntryIsLast { get; set; }

            /// <summary>
            /// Entries of the packet that failed header verification before dispatch ([MS-SMB2] 3.3.5.2.4), by
            /// MessageId, with the status each is failed with.
            /// </summary>
            public Dictionary<ulong, NtStatus>? FailedEntries { get; set; }

            /// <summary>
            /// Whether processing found a condition that the specification answers by disconnecting the connection
            /// without a response.
            /// </summary>
            public bool MustDisconnect { get; set; }

            public byte[]? SessionSetupRequestMessage { get; set; }

            public Dictionary<string, OpenCifsServerCredentialLookup> PrefetchedCredentials { get; } = new Dictionary<string, OpenCifsServerCredentialLookup>(StringComparer.Ordinal);

            /// <summary>
            /// Kerberos AP-REQ validations run before dispatch (<see cref="PrepareKerberosSessionSetupAsync" />), keyed by
            /// the hash of the AP-REQ.
            /// </summary>
            public Dictionary<string, OpenCifsServerKerberosResult> PrefetchedKerberos { get; } = new Dictionary<string, OpenCifsServerKerberosResult>(StringComparer.Ordinal);

            /// <summary>
            /// Telemetry mechanism name of a SESSION_SETUP that ended on its first leg.
            /// </summary>
            public string? BeginMechanismName { get; set; }

            /// <summary>
            /// Header of the single request of the packet, when the packet can go asynchronous ([MS-SMB2] 3.3.4.2).
            /// </summary>
            public Smb2Header? AsyncCandidateHeader { get; set; }

            /// <summary>
            /// Interim response header, once the request went asynchronous.
            /// </summary>
            public Smb2Header? InterimHeader { get; set; }

            /// <summary>
            /// Whether the packet arrived through the direct-TCP server, which can send interim responses.
            /// </summary>
            public bool AllowAsync { get; set; }
        }

        /// <summary>
        /// A received request that is being processed. Guarded by the connection lock.
        /// </summary>
        private sealed class InFlightRequest
        {
            public bool CancelRequested { get; set; }

            public CancellationTokenSource? CancelSource { get; set; }

            public bool WentAsync { get; set; }
        }

        private sealed class ServerSessionRecord
        {
            public SessionState State { get; } = new SessionState();

            public ConcurrentDictionary<uint, ServerTreeRecord> Trees { get; } = new ConcurrentDictionary<uint, ServerTreeRecord>();

            public ConcurrentDictionary<ulong, ServerOpenRecord> Opens { get; } = new ConcurrentDictionary<ulong, ServerOpenRecord>();

            public string UserName { get; set; } = string.Empty;

            public string UserDomain { get; set; } = string.Empty;

            public byte[] ServerChallenge { get; set; } = Array.Empty<byte>();

            public SessionSetupFlavor SessionSetupFlavor { get; set; } = SessionSetupFlavor.LegacyOpenCifs;

            public string ExpectedServerName { get; set; } = string.Empty;

            public string ExpectedUserDomain { get; set; } = string.Empty;

            public byte[]? NegotiateMessage { get; set; }

            public byte[]? ChallengeMessage { get; set; }

            public bool AwaitingNtlmNegotiate { get; set; }

            public bool AwaitingKerberosApRequest { get; set; }

            public string? SelectedMechanismOid { get; set; }

            public byte[]? SessionBaseKey { get; set; }

            public byte[]? SessionKey { get; set; }

            public string[]? SpnegoMechanismTypes { get; set; }

            public byte[]? EncryptionKey { get; set; }

            public byte[]? DecryptionKey { get; set; }

            public bool EncryptData { get; set; }

            public bool LastRequestEncrypted { get; set; }

            public bool IsGuest { get; set; }

            public bool IsAnonymous { get; set; }

            public string? Principal { get; set; }

            public OpenCifsServerSessionIdentity? Identity { get; set; }

            public PreauthIntegrityHashAccumulator? PreauthHash { get; set; }

            public ServerSessionRecord? PendingReauthentication { get; set; }

            public ServerSessionRecord? ReauthenticationTarget { get; set; }
        }

        internal sealed class ServerOpenRecord
        {
            public OpenCifsServerHost OwnerHost { get; set; } = null!;

            public bool LeaseRequestIsVersion2 { get; set; }

            public ulong SessionId { get; set; }

            public uint TreeId { get; set; }

            public string ShareName { get; set; } = string.Empty;

            public IOpenCifsFileSystem? FileSystem { get; set; }

            public IOpenCifsFileHandle? Handle { get; set; }

            public OpenCifsServerCallerContext? CallerContext { get; set; }

            public ulong FileId { get; set; }

            public string RelativePath { get; set; } = string.Empty;

            public string FullPath { get; set; } = string.Empty;

            /// <summary>
            /// Open.GrantedAccess ([MS-SMB2] 3.3.1.10): the CREATE's DesiredAccess with generic rights mapped and
            /// MAXIMUM_ALLOWED resolved against the tree connect's maximal access.
            /// </summary>
            public uint GrantedAccess { get; set; }

            /// <summary>
            /// TreeConnect.MaximalAccess of the tree connect the open was made on.
            /// </summary>
            public uint TreeMaximalAccess { get; set; } = OpenCifsShareAccessMask.FullAccess;

            public uint Mode { get; set; }

            public long CurrentByteOffset { get; set; }

            public OpenCifsServerAppInstance? AppInstance { get; set; }

            public Smb2CreateOptions CreateOptions { get; set; }

            public uint ShareAccess { get; set; }

            public bool CanRead { get; set; }

            public bool CanWrite { get; set; }

            public bool CanReadData { get; set; }

            public bool CanWriteData { get; set; }

            public bool CanDelete { get; set; }

            public bool IsDirectory { get; set; }

            public bool DeleteOnClose { get; set; }

            // [MS-FSA] 2.1.1.6 Open.ChangeNotifyDirectoryMarkedDeleted: set when this directory open is created with
            // FILE_DELETE_ON_CLOSE (2.1.5.1.2) or sets FileDispositionInformation (2.1.5.15.3); never reset.
            public bool ChangeNotifyDirectoryMarkedDeleted { get; set; }

            public bool IsNamedPipeEndpoint { get; set; }

            public OpenCifsServerNamedPipeEndpoint? NamedPipeEndpoint { get; set; }

            public Smb2OplockLevel GrantedOplockLevel { get; set; } = Smb2OplockLevel.None;

            public Smb2OplockLevel PendingOplockBreakLevel { get; set; } = Smb2OplockLevel.None;

            public bool IsOplockBreakInProgress { get; set; }

            public OpenCifsServerLeaseRecord? LeaseRecord { get; set; }

            public OpenCifsServerDirectoryCursor? DirectoryCursor { get; set; }

            public OpenState State { get; set; } = null!;

            /// <summary>
            /// Identifier of the open in the shared-state store: the instance identifier and the persistent file ID.
            /// </summary>
            public string SharedOpenId { get; set; } = string.Empty;

            /// <summary>
            /// Store key of the file, or <c>null</c> for named-pipe opens.
            /// </summary>
            public OpenCifsSharedFileKey? FileKey { get; set; }

            /// <summary>
            /// Open.ResumeKey ([MS-SMB2] 3.3.1.10): the random bytes FSCTL_SRV_REQUEST_RESUME_KEY returned for this
            /// open, or <c>null</c> before the first such request.
            /// </summary>
            public byte[]? ResumeKey
            {
                get
                {
                    return Volatile.Read(ref _ResumeKey);
                }
            }

            /// <summary>
            /// Return Open.ResumeKey, generating it from random bytes on the first call.
            /// </summary>
            public byte[] GetOrCreateResumeKey(int length)
            {
                byte[]? existing = Volatile.Read(ref _ResumeKey);

                if (existing != null)
                {
                    return existing;
                }

                byte[] generated = System.Security.Cryptography.RandomNumberGenerator.GetBytes(length);
                return Interlocked.CompareExchange(ref _ResumeKey, generated, null) ?? generated;
            }

            /// <summary>
            /// Serializes the requests that use this open, so a file system never sees two calls on one handle.
            /// </summary>
            public SemaphoreSlim Gate { get; } = new SemaphoreSlim(1, 1);

            /// <summary>
            /// Guards the oplock fields and the finalized and closed flags.
            /// </summary>
            public object CachingSync { get; } = new object();

            /// <summary>
            /// Whether the CREATE that made the open has decided its response; breaks before that lower the grant.
            /// </summary>
            public bool IsFinalized { get; set; }

            public bool IsClosed { get; set; }

            public TaskCompletionSource<bool>? OplockBreakCompletion { get; set; }

            /// <summary>
            /// Cancellation sources of blocking LOCK requests waiting on this open; canceled when the open closes.
            /// </summary>
            public List<CancellationTokenSource> PendingLockWaits { get; } = new List<CancellationTokenSource>();

            public bool[] LockSequenceValid { get; } = new bool[MaximumLockSequenceIndex + 1];

            public byte[] LockSequenceNumbers { get; } = new byte[MaximumLockSequenceIndex + 1];

            /// <summary>
            /// The detached durable record this open became, set by the detach before the open's break handler is
            /// switched, so a break that reached the live handler meanwhile can be passed on to it.
            /// </summary>
            public OpenCifsServerDurableOpenRecord? DetachedRecord { get; set; }

            public bool SuppressAccessTimeUpdates { get; set; }

            public bool SuppressModificationTimeUpdates { get; set; }

            public bool SuppressChangeTimeUpdates { get; set; }

            /// <summary>
            /// Stable file ID of the directory that holds this open's file, or <c>null</c> when it is not known yet (a
            /// reconnected durable open) or the open is of the share root. Kept up to date by renames.
            /// </summary>
            public ulong? ParentFileId { get; set; }

            /// <summary>
            /// Open.ParentOplockKey ([MS-FSA] 2.1.1.6; [MS-SMB2] 3.3.5.9): the parent lease key of the
            /// SMB2_CREATE_REQUEST_LEASE_V2 that opened the file, or <c>null</c> when the request carried none.
            /// </summary>
            public Guid? ParentLeaseKey { get; set; }

            /// <summary>
            /// Whether data was written through this open, so its close changes the directory entry of the file
            /// ([MS-FSA] 2.1.5.5 updates the duplicated information on close).
            /// </summary>
            public bool WroteData { get; set; }

            private byte[]? _ResumeKey;
        }

        private sealed class RegisteredShareRecord
        {
            public string ShareName { get; set; } = string.Empty;

            public IOpenCifsFileSystem? FileSystem { get; set; }

            public IOpenCifsShareAuthorizer? Authorizer { get; set; }

            public bool IsNamedPipeShare { get; set; }

            public bool IsImplicitOptionsShare { get; set; }
        }

        private sealed class DfsReferralMatch
        {
            public string ServerName { get; set; } = string.Empty;

            public string ShareName { get; set; } = string.Empty;

            public string NamespacePath { get; set; } = string.Empty;

            public OpenCifsServerDfsReferral[] Referrals { get; set; } = Array.Empty<OpenCifsServerDfsReferral>();
        }

        private sealed class ServerTreeRecord
        {
            public TreeConnectState State { get; } = new TreeConnectState();

            public string ShareName { get; set; } = string.Empty;

            public IOpenCifsFileSystem? FileSystem { get; set; }

            public bool IsNamedPipeShare { get; set; }

            /// <summary>
            /// TreeConnect.MaximalAccess ([MS-SMB2] 3.3.1.4), from the share authorizer.
            /// </summary>
            public uint MaximalAccess { get; set; } = OpenCifsShareAccessMask.FullAccess;
        }

        private sealed class PendingChangeNotifySubscription
        {
            public ulong SequenceId { get; set; }

            public ulong MessageId { get; set; }

            public ulong SessionId { get; set; }

            public uint TreeId { get; set; }

            public ulong PersistentFileId { get; set; }

            public ulong VolatileFileId { get; set; }

            public string DirectoryFullPath { get; set; } = string.Empty;

            public bool IsCaseSensitive { get; set; }

            public bool WatchTree { get; set; }

            public FileNotifyChangeFilter CompletionFilter { get; set; } = FileNotifyChangeFilter.None;

            public uint OutputBufferLength { get; set; }
        }

        /// <summary>
        /// The ChangeNotifyEntry of an open ([MS-FSA] 2.1.5.11): the parameters of its latest CHANGE_NOTIFY and the
        /// changes collected while none is pending.
        /// </summary>
        private sealed class ChangeNotifyWatch
        {
            public PendingChangeNotifySubscription? Template { get; set; }

            public List<FileNotifyInformation> Buffered { get; } = new List<FileNotifyInformation>();

            public int BufferedBytes { get; set; }

            public bool Overflowed { get; set; }
        }

        private sealed class PendingChangeNotifyDispatchTarget
        {
            public OpenCifsServerHost OwnerHost { get; set; } = null!;

            public PendingChangeNotifySubscription Subscription { get; set; } = null!;
        }

        private struct ChangeNotifyEvent
        {
            public string FullPath;

            public FileNotifyAction Action;

            public FileNotifyChangeFilter Filter;
        }

        private struct FileMetadata
        {
            public ulong CreationTime;

            public ulong LastAccessTime;

            public ulong LastWriteTime;

            public ulong ChangeTime;

            public ulong AllocationSize;

            public ulong EndOfFile;

            public ProtocolFileAttributes FileAttributes;

            public uint NumberOfLinks;

            public uint ReparseTag;
        }

        private sealed class RelatedCompoundContext
        {
            public ulong SessionId { get; private set; }

            public uint TreeId { get; private set; }

            public ulong PersistentFileId { get; private set; }

            public ulong VolatileFileId { get; private set; }

            public bool HasSessionId { get; private set; }

            public bool HasTreeId { get; private set; }

            public bool HasFileId { get; private set; }

            public bool PreviousCouldGenerateFileId { get; private set; }

            public NtStatus PreviousStatus { get; private set; } = NtStatus.Success;

            public bool IsLastEntry { get; set; }

            public void Update(NtStatus status, ulong sessionId, bool hasSessionId, uint treeId, bool hasTreeId, ulong persistentFileId, ulong volatileFileId, bool hasFileId, bool previousCouldGenerateFileId)
            {
                PreviousStatus = status;
                SessionId = sessionId;
                HasSessionId = hasSessionId;
                TreeId = treeId;
                HasTreeId = hasTreeId;
                PersistentFileId = persistentFileId;
                VolatileFileId = volatileFileId;
                HasFileId = hasFileId;
                PreviousCouldGenerateFileId = previousCouldGenerateFileId;
            }
        }

    }
}
