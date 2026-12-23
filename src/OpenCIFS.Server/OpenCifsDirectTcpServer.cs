namespace OpenCIFS.Server
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading;
    using System.Threading.Channels;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using OpenCIFS.Transport;

    /// <summary>
    /// Direct-TCP SMB server loop that exposes one connection-scoped <see cref="OpenCifsServerHost" /> per accepted
    /// socket while sharing the state of one server instance (<see cref="SharedState" />).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Requests are processed concurrently: every connection reads its packets in order, and each packet is dispatched
    /// on its own task, so a slow storage call on one session does not hold up another session or connection.
    /// Ordering the protocol needs is kept: packets of a connection are decoded and recorded in arrival order,
    /// compounded requests run in order ([MS-SMB2] 3.3.5.2.7), requests on one open run one at a time, and a request
    /// that waits (an oplock or lease break, a blocking byte-range lock) answers with an interim STATUS_PENDING response
    /// first ([MS-SMB2] 3.3.4.2), so responses can complete out of order.
    /// </para>
    /// <para>Thread safety: <see cref="RunAsync" /> may run once at a time; the other members are thread-safe.</para>
    /// </remarks>
    public sealed class OpenCifsDirectTcpServer
    {
        /// <summary>
        /// Initialize the direct-TCP server.
        /// </summary>
        /// <param name="options">Listener and default host options.</param>
        /// <param name="hostFactory">Optional per-connection host factory. Hosts it creates should use <see cref="SharedState" />; a host with other state does not take part in this server's shared-state registration.</param>
        /// <param name="exceptionHandler">Optional callback for per-connection exceptions.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="options" /> is null.</exception>
        public OpenCifsDirectTcpServer(OpenCifsServerOptions options, Func<OpenCifsServerHost>? hostFactory = null, Action<Exception>? exceptionHandler = null)
        {
            _Options = options ?? throw new ArgumentNullException(nameof(options), "Options cannot be null.");
            SharedState = new OpenCifsServerSharedState(_Options);
            OpenCifsServerSharedState sharedState = SharedState;
            _HostFactory = hostFactory ?? (() => new OpenCifsServerHost(_Options, sharedState));
            _ExceptionHandler = exceptionHandler ?? (_ => { });
        }

        /// <summary>
        /// Initialize the direct-TCP server around existing instance state.
        /// </summary>
        /// <param name="options">Listener and default host options.</param>
        /// <param name="sharedState">State of this server instance; every host the factory creates must use it.</param>
        /// <param name="hostFactory">Per-connection host factory, given <paramref name="sharedState" />.</param>
        /// <param name="exceptionHandler">Optional callback for per-connection exceptions.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="options" />, <paramref name="sharedState" />, or <paramref name="hostFactory" /> is null.</exception>
        public OpenCifsDirectTcpServer(OpenCifsServerOptions options, OpenCifsServerSharedState sharedState, Func<OpenCifsServerSharedState, OpenCifsServerHost> hostFactory, Action<Exception>? exceptionHandler = null)
        {
            _Options = options ?? throw new ArgumentNullException(nameof(options), "Options cannot be null.");
            SharedState = sharedState ?? throw new ArgumentNullException(nameof(sharedState), "SharedState cannot be null.");
            ArgumentNullException.ThrowIfNull(hostFactory);
            _HostFactory = () => hostFactory(sharedState);
            _ExceptionHandler = exceptionHandler ?? (_ => { });
        }

        /// <summary>
        /// State of this server instance: its shared-state store registration, durable opens, and leases. Never null.
        /// </summary>
        public OpenCifsServerSharedState SharedState { get; }

        /// <summary>
        /// Number of accepted connections that have not finished closing: their sessions, opens and locks are
        /// released by the time a connection stops counting. Thread-safe.
        /// </summary>
        public int ActiveConnectionCount
        {
            get
            {
                return Volatile.Read(ref _ActiveConnections);
            }
        }

        /// <summary>
        /// Break the oplocks and leases that opens of a file hold, on this instance and on every other instance sharing
        /// its store, before something outside SMB uses the file (see
        /// <see cref="OpenCifsServerSharedState.BreakFileCachingAsync" />).
        /// </summary>
        /// <param name="fileSystem">File system of the share that holds the file.</param>
        /// <param name="fileId">Stable file identifier (<see cref="OpenCifsFileInformation.FileId" />).</param>
        /// <param name="reason">What the external access does.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Number of opens whose caching was broken.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="reason" /> is not defined.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public Task<int> BreakFileCachingAsync(IOpenCifsFileSystem fileSystem, ulong fileId, OpenCifsCachingBreakReason reason, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);
            return SharedState.BreakFileCachingAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, fileId), reason, cancellationToken);
        }

        /// <summary>
        /// Break the directory leases held on a directory, on this instance and on every other instance sharing its
        /// store, after something outside SMB changed the directory's entries (see
        /// <see cref="OpenCifsServerSharedState.BreakDirectoryCachingAsync" />).
        /// </summary>
        /// <param name="fileSystem">File system of the share that holds the directory.</param>
        /// <param name="directoryFileId">Stable file identifier of the directory (<see cref="OpenCifsFileInformation.FileId" />).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Number of opens whose caching was broken.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="fileSystem" /> is null.</exception>
        /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken" /> is canceled.</exception>
        public Task<int> BreakDirectoryCachingAsync(IOpenCifsFileSystem fileSystem, ulong directoryFileId, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(fileSystem);
            return SharedState.BreakDirectoryCachingAsync(OpenCifsServerSharedState.GetFileKey(fileSystem, directoryFileId), cancellationToken);
        }

        /// <summary>
        /// Run the listener until cancellation is requested. While it runs the instance stays registered in its
        /// shared-state store (<see cref="OpenCifsServerSharedState.RunInstanceLeaseAsync" />); when it stops, the
        /// instance unregisters, which releases everything it still holds there.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Completion task.</returns>
        /// <exception cref="OpenCifsServerStateException">Thrown when the server is already running.</exception>
        public async Task RunAsync(CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref _IsRunning, 1) != 0)
            {
                throw new OpenCifsServerStateException("The direct-TCP server is already running.");
            }

            object? listenerTelemetryToken = null;
            using CancellationTokenSource leaseStop = new CancellationTokenSource();
            Task leaseTask = Task.CompletedTask;

            try
            {
                // The listener starts before the first await, so a bind failure faults the returned task at once.
                IPAddress bindAddress = ResolveBindAddress(_Options.BindAddress);
                TcpListener listener = new TcpListener(bindAddress, _Options.BindPort);
                listener.Start();
                listenerTelemetryToken = OpenCifsServerTelemetry.ListenerStarted(_Options);

                try
                {
                    try
                    {
                        await SharedState.EnsureRegisteredAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                    }

                    leaseTask = SharedState.RunInstanceLeaseAsync(leaseStop.Token);

                    while (!cancellationToken.IsCancellationRequested)
                    {
                        TcpClient client;

                        try
                        {
                            client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            break;
                        }
                        catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
                        {
                            break;
                        }
                        catch (SocketException) when (cancellationToken.IsCancellationRequested)
                        {
                            break;
                        }

                        // OpenCifsServerOptions.MaximumConnections: a connection beyond it is closed before anything
                        // is read from it.
                        if (ActiveConnectionCount >= _Options.MaximumConnections)
                        {
                            OpenCifsServerTelemetry.ConnectionClosed(OpenCifsServerTelemetry.ConnectionOpened(), OpenCifsServerTelemetry.CloseReasonLimit);
                            client.Dispose();
                            continue;
                        }

                        TrackConnectionTask(HandleClientAsync(client, cancellationToken));
                    }
                }
                finally
                {
                    listener.Stop();
                    await WaitForTrackedConnectionsAsync().ConfigureAwait(false);
                }
            }
            finally
            {
                leaseStop.Cancel();

                try
                {
                    await leaseTask.ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    _ExceptionHandler(exception);
                }

                OpenCifsServerTelemetry.ListenerStopped(listenerTelemetryToken);
                Volatile.Write(ref _IsRunning, 0);
            }
        }

        /// <summary>
        /// Number of connection tasks the listener still tracks (running ones plus finished ones not yet pruned). For
        /// tests: it stays near <see cref="ActiveConnectionCount" /> however many connections came and went.
        /// </summary>
        internal int TrackedConnectionTaskCount
        {
            get
            {
                lock (_ConnectionSync)
                {
                    return _ConnectionTasks.Count;
                }
            }
        }

        private void TrackConnectionTask(Task task)
        {
            lock (_ConnectionSync)
            {
                // Finished connections are dropped as new ones arrive, so the list holds live connections only and
                // does not grow with every connection a long-running listener has accepted.
                _ConnectionTasks.RemoveAll(candidate => candidate.IsCompleted);
                _ConnectionTasks.Add(task);
            }
        }

        private async Task WaitForTrackedConnectionsAsync()
        {
            Task[] tasks;

            lock (_ConnectionSync)
            {
                tasks = _ConnectionTasks.ToArray();
                _ConnectionTasks.Clear();
            }

            if (tasks.Length == 0)
            {
                return;
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _ActiveConnections);

            try
            {
                await HandleClientCoreAsync(client, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _ActiveConnections);
            }
        }

        private async Task HandleClientCoreAsync(TcpClient client, CancellationToken cancellationToken)
        {
            // Each connection's packets are independent root traces; never parent them on whatever span started the listener.
            Activity.Current = null;
            long connectionTelemetryStart = OpenCifsServerTelemetry.ConnectionOpened();
            IPEndPoint? peerEndPoint = TryGetEndPoint(client, remote: true);
            int localPort = TryGetEndPoint(client, remote: false)?.Port ?? _Options.BindPort;

            using (client)
            using (CancellationTokenSource connectionCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, SharedState.FencedToken))
            {
                client.NoDelay = true;
                using NetworkStream networkStream = client.GetStream();
                // [MS-SMB2] 3.3.5.2: before a session is established no legitimate request is longer than 68 KiB (a
                // longer one terminates the connection), so frames are capped near that until one is, and an
                // unauthenticated client cannot make the server buffer full-size frames.
                DirectTcpFrameProtocol frameProtocol = new DirectTcpFrameProtocol
                {
                    MaximumFrameLength = UnauthenticatedMaximumFrameLength
                };
                FramedPipeConnectionOptions connectionOptions = new FramedPipeConnectionOptions
                {
                    FrameReceiveTimeout = _Options.FrameReceiveTimeout
                };
                FramedPipeConnection connection = FramedPipeConnection.Create(networkStream, frameProtocol, connectionOptions);
                OpenCifsServerHost host = _HostFactory();
                host.RemoteEndPoint = peerEndPoint;
                host.LocalEndPoint = TryGetEndPoint(client, remote: false);
                ConnectionContext context = new ConnectionContext(host, connection, connectionCancellation, peerEndPoint, localPort, frameProtocol);
                connection.Start();
                Task flushTask = FlushAsyncResponsesLoopAsync(context);
                Task authenticationWatch = WatchAuthenticationAsync(context, _Options.UnauthenticatedConnectionTimeout);

                try
                {
                    TaskCompletionSource<bool> previousDecode = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    previousDecode.TrySetResult(true);

                    while (!context.Token.IsCancellationRequested)
                    {
                        byte[] requestPayload;

                        try
                        {
                            requestPayload = await connection.ReadAsync(context.Token).ConfigureAwait(false);
                        }
                        catch (ChannelClosedException exception) when (exception.InnerException is TimeoutException)
                        {
                            // OpenCifsServerOptions.FrameReceiveTimeout: a frame started and did not finish in time.
                            context.Fault(OpenCifsServerTelemetry.CloseReasonTimeout, null);
                            break;
                        }
                        catch (ChannelClosedException exception) when (exception.InnerException is ProtocolValidationException)
                        {
                            // The peer closed the transport partway through a frame: a malformed request, so the
                            // connection is dropped ([MS-SMB2] 3.3.5.2), but nothing in the server failed.
                            context.Fault(OpenCifsServerTelemetry.CloseReasonProtocolError, null);
                            break;
                        }
                        catch (ChannelClosedException)
                        {
                            break;
                        }
                        catch (OperationCanceledException) when (context.Token.IsCancellationRequested)
                        {
                            break;
                        }

                        // Packets are decoded and recorded one after another in arrival order (a CANCEL must find the
                        // request it follows), then dispatched concurrently. A packet runs on this loop until its first
                        // wait that does not complete at once (storage I/O, a lock, a break acknowledgment), so work a
                        // request does without waiting, such as sending the breaks it causes, happens before the next
                        // packet of the connection is read, as a client that sent it first expects.
                        TaskCompletionSource<bool> decoded = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        Task decodeTurn = previousDecode.Task;
                        previousDecode = decoded;
                        context.Track(ProcessPacketAsync(context, requestPayload, decodeTurn, decoded));
                    }
                }
                catch (IOException)
                {
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (ObjectDisposedException)
                {
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (SocketException)
                {
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                finally
                {
                    // Requests still running end first (their waits observe the connection token), then the
                    // connection's sessions and opens are released.
                    context.Cancel();
                    await context.WaitForPacketsAsync().ConfigureAwait(false);

                    try
                    {
                        await flushTask.ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                    }

                    await authenticationWatch.ConfigureAwait(false);

                    string closeReason = context.CloseReason;

                    if (closeReason == OpenCifsServerTelemetry.CloseReasonClientClosed && cancellationToken.IsCancellationRequested)
                    {
                        closeReason = OpenCifsServerTelemetry.CloseReasonShutdown;
                    }

                    if (context.FaultException != null)
                    {
                        _ExceptionHandler(context.FaultException);
                    }

                    // Cleanup runs to completion even when the listener is stopping, so it does not observe the token.
                    try
                    {
                        await host.HandleTransportDisconnectAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                        _ExceptionHandler(exception);
                    }

                    host.UnregisterFromSharedState();

                    try
                    {
                        connection.CompleteWrites();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                    catch (InvalidOperationException)
                    {
                    }

                    try
                    {
                        await connection.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                    catch (IOException)
                    {
                    }
                    catch (ProtocolValidationException)
                    {
                        // The read loop ended on a frame the peer never finished; that was handled as a disconnect above.
                    }
                    catch (Exception exception) when (context.FaultException != null)
                    {
                        _ = exception;
                    }
                    catch (Exception exception)
                    {
                        _ExceptionHandler(exception);
                    }

                    OpenCifsServerTelemetry.ConnectionClosed(connectionTelemetryStart, closeReason);
                }
            }
        }

        private static async Task ProcessPacketAsync(ConnectionContext context, byte[] requestPayload, Task decodeTurn, TaskCompletionSource<bool> decoded)
        {
            Activity.Current = null;
            OpenCifsServerHost host = context.Host;
            host.BeginPacket(allowAsync: true);
            DecodedPacket? packet = null;
            bool holdsSetupGate = false;
            IReadOnlyList<ulong>? heldMessageIds = null;

            using (OpenCifsServerPacketScope packetScope = new OpenCifsServerPacketScope(context.PeerEndPoint, context.LocalPort, requestPayload.Length))
            {
                try
                {
                    packetScope.BeginStage(OpenCifsServerTelemetry.StageQueued);

                    try
                    {
                        await decodeTurn.ConfigureAwait(false);
                        packetScope.BeginStage(OpenCifsServerTelemetry.StageDecode);
                        packet = DecodePacket(host, requestPayload, packetScope);
                    }
                    finally
                    {
                        decoded.TrySetResult(true);
                    }

                    byte[]? responsePayload;

                    if (packet.IsCancel)
                    {
                        packetScope.BeginStage(OpenCifsServerTelemetry.StageDispatch);
                        responsePayload = DispatchCancelPacket(host, packet, packetScope);
                    }
                    else
                    {
                        IReadOnlyList<OpenCifsServerCredentialRequest>? credentialRequests = packet.Smb2Packet != null
                            ? host.CollectSessionSetupCredentialRequests(packet.Smb2Packet)
                            : null;

                        // Host credential lookups (IOpenCifsCredentialResolver) may be slow or remote; they run before
                        // the session setup is dispatched and their results are handed to it.
                        if (credentialRequests != null)
                        {
                            await host.PrefetchSessionSetupCredentialsAsync(credentialRequests, context.Token).ConfigureAwait(false);
                        }

                        if (packet.IsSetup)
                        {
                            // NEGOTIATE and SESSION_SETUP change connection-wide state; they run one at a time.
                            packetScope.BeginStage(OpenCifsServerTelemetry.StageQueued);
                            await host.SetupGate.WaitAsync(context.Token).ConfigureAwait(false);
                            holdsSetupGate = true;
                        }

                        heldMessageIds = GetChangeNotifyMessageIds(packet);

                        if (heldMessageIds != null)
                        {
                            // The response may carry the CHANGE_NOTIFY's interim response; its final response waits for it.
                            context.HoldAsyncResponses(heldMessageIds);
                        }

                        packetScope.BeginStage(OpenCifsServerTelemetry.StageDispatch);
                        responsePayload = await DispatchDecodedAsync(host, packet, packetScope, context.Token).ConfigureAwait(false);

                        // Full-size frames are allowed from the first established session on, before its SESSION_SETUP
                        // response is sent, so the client's next request is read with the larger limit.
                        if (packet.IsSetup && host.HasAuthenticatedSession)
                        {
                            context.FrameProtocol.MaximumFrameLength = AuthenticatedMaximumFrameLength;
                        }
                    }

                    if (responsePayload != null)
                    {
                        packetScope.BeginStage(OpenCifsServerTelemetry.StageSend);
                        await context.SendFinalAsync(responsePayload, heldMessageIds).ConfigureAwait(false);
                        packetScope.ResponseWritten(responsePayload.Length);
                    }

                    packetScope.Complete();
                }
                catch (OperationCanceledException) when (context.Token.IsCancellationRequested)
                {
                    packetScope.Complete();
                }
                catch (ChannelClosedException)
                {
                    packetScope.Complete();
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (IOException exception)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (ObjectDisposedException exception)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (SocketException exception)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
                }
                catch (ProtocolEncodingException exception)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonProtocolError, exception);
                }
                catch (ProtocolValidationException exception)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonProtocolError, exception);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    packetScope.Fail(exception);
                    context.Fault(OpenCifsServerTelemetry.CloseReasonServerError, exception);
                }
                finally
                {
                    if (holdsSetupGate)
                    {
                        host.SetupGate.Release();
                    }

                    if (heldMessageIds != null)
                    {
                        // Also when the response was not written (the connection is ending), so nothing stays held.
                        context.ReleaseAsyncResponses(heldMessageIds);
                    }

                    // Directory lease breaks of the packet follow its response; they also go out when the response was
                    // not written, since they reach other connections' leases.
                    await host.SendDeferredDirectoryLeaseBreaksAsync(CancellationToken.None).ConfigureAwait(false);

                    if (packet != null && packet.MessageIds.Count != 0)
                    {
                        host.EndInFlight(packet.MessageIds);
                    }

                    host.ClearPrefetchedCredentials();
                }
            }
        }

        private static async Task FlushAsyncResponsesLoopAsync(ConnectionContext context)
        {
            try
            {
                while (!context.Token.IsCancellationRequested)
                {
                    await context.Host.WaitForAsyncResponseAsync(context.Token).ConfigureAwait(false);
                    await context.FlushAsync().ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (context.Token.IsCancellationRequested)
            {
            }
            catch (ChannelClosedException)
            {
                context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
            }
            catch (IOException)
            {
                context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
            }
            catch (ObjectDisposedException)
            {
                context.Fault(OpenCifsServerTelemetry.CloseReasonTransportError, null);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                context.Fault(OpenCifsServerTelemetry.CloseReasonServerError, exception);
            }
        }

        /// <summary>
        /// OpenCifsServerOptions.UnauthenticatedConnectionTimeout: close a connection that has not completed a
        /// SESSION_SETUP within the timeout of being accepted.
        /// </summary>
        private static async Task WatchAuthenticationAsync(ConnectionContext context, TimeSpan timeout)
        {
            if (timeout == Timeout.InfiniteTimeSpan)
            {
                return;
            }

            try
            {
                await Task.Delay(timeout, context.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (!context.Host.HasAuthenticatedSession)
            {
                context.Fault(OpenCifsServerTelemetry.CloseReasonTimeout, null);
            }
        }

        private static IPEndPoint? TryGetEndPoint(TcpClient client, bool remote)
        {
            try
            {
                return (remote ? client.Client.RemoteEndPoint : client.Client.LocalEndPoint) as IPEndPoint;
            }
            catch (ObjectDisposedException)
            {
                return null;
            }
            catch (SocketException)
            {
                return null;
            }
        }

        private static async Task FlushReadyAsyncResponsesAsync(ConnectionContext context)
        {
            OpenCifsServerHost host = context.Host;

            // Queued responses go in order. One for a request whose own interim response has not been written yet
            // waits, and the ones behind it with it (see ConnectionContext.HoldAsyncResponses).
            while (host.TryPeekAsyncResponse(out OpenCifsServerAsyncResponse? queued) && queued != null && !context.IsHeld(queued.Header.MessageId))
            {
                if (!host.TryDequeueAsyncResponse(out OpenCifsServerAsyncResponse? asyncResponse) || asyncResponse == null)
                {
                    break;
                }

                using (Activity? activity = OpenCifsServerTelemetry.StartAsyncResponseSend(asyncResponse))
                {
                    try
                    {
                        byte[] packet = CreateSingleResponsePacket(host, asyncResponse.Header, asyncResponse.Payload);

                        await context.Connection.WriteAsync(packet, context.Token).ConfigureAwait(false);
                        OpenCifsServerTelemetry.RecordNetworkIo(packet.Length, transmit: true);
                        OpenCifsServerTelemetry.CompleteAsyncResponseSend(asyncResponse, activity);
                    }
                    catch (Exception exception)
                    {
                        OpenCifsServerTelemetry.MarkFailed(activity, exception);
                        throw;
                    }
                }
            }
        }

        private static IReadOnlyList<ulong>? GetChangeNotifyMessageIds(DecodedPacket packet)
        {
            if (packet.Smb2Packet == null)
            {
                return null;
            }

            List<ulong>? messageIds = null;

            for (int index = 0; index < packet.Smb2Packet.Entries.Count; index++)
            {
                Smb2Header header = packet.Smb2Packet.Entries[index].Header;

                if (header.Command == Smb2Command.ChangeNotify)
                {
                    messageIds ??= new List<ulong>();
                    messageIds.Add(header.MessageId);
                }
            }

            return messageIds;
        }

        private static DecodedPacket DecodePacket(OpenCifsServerHost host, byte[] requestPayload, OpenCifsServerPacketScope packetScope)
        {
            try
            {
                if (LooksLikeSmb1Packet(requestPayload))
                {
                    return new DecodedPacket(requestPayload, null, Array.Empty<ulong>(), isSetup: true, isCancel: false);
                }

                byte[] plainRequestPayload = host.UnwrapRequestPacket(requestPayload, out bool wasEncrypted);
                Smb2CompoundPacket requestPacket = Smb2CompoundPacket.ReadFrom(plainRequestPayload);
                host.ValidateRequestPacket(requestPacket, plainRequestPayload, wasEncrypted);
                packetScope.Describe(
                    requestPacket.Entries.Count > 1 ? OpenCifsServerTelemetry.PacketKindSmb2Compound : OpenCifsServerTelemetry.PacketKindSmb2,
                    requestPacket.Entries.Count > 0 ? requestPacket.Entries[0].Header : null,
                    requestPacket.Entries.Count,
                    wasEncrypted);
                bool isCancel = requestPacket.Entries.Count == 1 && requestPacket.Entries[0].Header.Command == Smb2Command.Cancel;
                bool isSetup = false;
                List<ulong> messageIds = new List<ulong>(requestPacket.Entries.Count);

                for (int index = 0; index < requestPacket.Entries.Count; index++)
                {
                    Smb2Header header = requestPacket.Entries[index].Header;

                    if (header.Command == Smb2Command.Negotiate || header.Command == Smb2Command.SessionSetup)
                    {
                        isSetup = true;
                    }

                    if (header.Command != Smb2Command.Cancel)
                    {
                        messageIds.Add(header.MessageId);
                    }
                }

                if (messageIds.Count != 0)
                {
                    host.BeginInFlight(messageIds);
                }

                return new DecodedPacket(plainRequestPayload, requestPacket, messageIds, isSetup, isCancel);
            }
            catch (ProtocolEncodingException)
            {
                throw;
            }
            catch (ProtocolValidationException)
            {
                throw;
            }
            catch (ArgumentException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
            catch (OverflowException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
            catch (FormatException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
        }

        private static byte[]? DispatchCancelPacket(OpenCifsServerHost host, DecodedPacket packet, OpenCifsServerPacketScope packetScope)
        {
            Smb2CompoundPacketEntry requestEntry = packet.Smb2Packet!.Entries[0];
            Smb2Header requestHeader = requestEntry.Header;
            byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(requestHeader.Command, requestEntry.Payload);
            OpenCifsServerCancelResult cancelResult = DispatchCancel(host, requestHeader, trimmedPayload);

            if (!cancelResult.WasCancelled || cancelResult.TargetResponseHeader == null)
            {
                return null;
            }

            packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
            return CreateSingleResponsePacket(host, cancelResult.TargetResponseHeader, cancelResult.TargetResponsePayload);
        }

        private static async Task<byte[]?> DispatchDecodedAsync(OpenCifsServerHost host, DecodedPacket packet, OpenCifsServerPacketScope packetScope, CancellationToken cancellationToken)
        {
            try
            {
                if (packet.Smb2Packet == null)
                {
                    return await DispatchSmb1MultiProtocolNegotiateAsync(host, packet.Payload, packetScope, cancellationToken).ConfigureAwait(false);
                }

                Smb2CompoundPacket requestPacket = packet.Smb2Packet;

                if (requestPacket.Entries.Count == 1 && requestPacket.Entries[0].Header.Command == Smb2Command.ChangeNotify)
                {
                    Smb2CompoundPacketEntry requestEntry = requestPacket.Entries[0];
                    byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(Smb2Command.ChangeNotify, requestEntry.Payload);
                    OpenCifsServerAsyncResponse asyncResponse = DispatchChangeNotify(host, requestEntry.Header, trimmedPayload);
                    packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
                    return CreateSingleResponsePacket(host, asyncResponse.Header, asyncResponse.Payload);
                }

                Smb2CompoundPacket responsePacket = await host.HandleCompoundRequestPacketAsync(requestPacket, cancellationToken).ConfigureAwait(false);
                packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
                return host.FinalizeResponsePacket(responsePacket);
            }
            catch (ProtocolEncodingException)
            {
                throw;
            }
            catch (ProtocolValidationException)
            {
                throw;
            }
            catch (ArgumentException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
            catch (OverflowException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
            catch (FormatException exception)
            {
                throw new ProtocolEncodingException("The inbound SMB request payload is malformed.", exception);
            }
        }

        private static OpenCifsServerCancelResult DispatchCancel(OpenCifsServerHost host, Smb2Header requestHeader, byte[] trimmedPayload)
        {
            long startTimestamp = Stopwatch.GetTimestamp();
            Activity? activity = OpenCifsServerTelemetry.StartCommand(requestHeader);

            try
            {
                Smb2CancelRequest cancelRequest = Smb2CancelRequest.ReadFrom(trimmedPayload);
                OpenCifsServerCancelResult cancelResult = host.HandleCancel(requestHeader, cancelRequest);

                // CANCEL has no response of its own; report the status of the response it completed, if any.
                NtStatus status = cancelResult.WasCancelled && cancelResult.TargetResponseHeader != null
                    ? cancelResult.TargetResponseHeader.Status
                    : NtStatus.Success;
                OpenCifsServerTelemetry.CompleteCommand(Smb2Command.Cancel, status, startTimestamp, activity);
                return cancelResult;
            }
            catch (Exception exception)
            {
                OpenCifsServerTelemetry.FailCommand(Smb2Command.Cancel, exception, startTimestamp, activity);
                throw;
            }
            finally
            {
                activity?.Dispose();
            }
        }

        private static OpenCifsServerAsyncResponse DispatchChangeNotify(OpenCifsServerHost host, Smb2Header requestHeader, byte[] trimmedPayload)
        {
            long startTimestamp = Stopwatch.GetTimestamp();
            Activity? activity = OpenCifsServerTelemetry.StartCommand(requestHeader);

            try
            {
                Smb2ChangeNotifyRequest changeNotifyRequest = Smb2ChangeNotifyRequest.ReadFrom(trimmedPayload);
                OpenCifsServerAsyncResponse asyncResponse = host.HandleChangeNotify(requestHeader, changeNotifyRequest);
                OpenCifsServerTelemetry.CompleteCommand(Smb2Command.ChangeNotify, asyncResponse.Header.Status, startTimestamp, activity);
                return asyncResponse;
            }
            catch (Exception exception)
            {
                OpenCifsServerTelemetry.FailCommand(Smb2Command.ChangeNotify, exception, startTimestamp, activity);
                throw;
            }
            finally
            {
                activity?.Dispose();
            }
        }

        private static async Task<byte[]> DispatchSmb1MultiProtocolNegotiateAsync(OpenCifsServerHost host, ReadOnlyMemory<byte> requestPayload, OpenCifsServerPacketScope packetScope, CancellationToken cancellationToken)
        {
            Smb1NegotiateRequest smb1Request = Smb1NegotiateRequest.ReadFrom(requestPayload);
            packetScope.Describe(OpenCifsServerTelemetry.PacketKindSmb1Negotiate, null, 1, wasEncrypted: false);
            packetScope.BeginStage(OpenCifsServerTelemetry.StageDispatch);

            // [MS-SMB2] 3.3.5.3: an SMB_COM_NEGOTIATE is processed only while Connection.NegotiateDialect is 0xFFFF;
            // otherwise the connection is disconnected without a response.
            if (!host.AcceptsSmb1Negotiate)
            {
                throw new ProtocolValidationException("An SMB_COM_NEGOTIATE was received after negotiation started ([MS-SMB2] 3.3.5.3).", nameof(requestPayload));
            }

            SmbDialect[] advertisedDialects = host.GetAdvertisedDialects();
            bool implementsSmb21OrLater = advertisedDialects.Length != 0 && advertisedDialects[advertisedDialects.Length - 1] >= SmbDialect.Smb21;

            // [MS-SMB2] 3.3.5.3.1: a server that implements SMB 2.1 or 3.x answers "SMB 2.???" with an SMB2 NEGOTIATE
            // response whose DialectRevision is the 0x02FF wildcard; the client then sends an SMB2 NEGOTIATE. The
            // response is built by negotiating the advertised dialects internally and is then rewritten to the
            // wildcard form, without negotiate contexts.
            if (implementsSmb21OrLater && smb1Request.ContainsDialect(Smb1NegotiateRequest.Smb2WildcardDialectString))
            {
                byte[] wildcardResponse = await NegotiateThroughBridgeAsync(host, smb1Request, advertisedDialects, wildcard: true, cancellationToken).ConfigureAwait(false);
                packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
                return wildcardResponse;
            }

            // [MS-SMB2] 3.3.5.3.2: "SMB 2.002" negotiates the SMB 2.0.2 dialect on this connection. Without it the
            // server, which does not implement SMB1, disconnects without a response.
            if (!smb1Request.ContainsDialect(Smb1NegotiateRequest.Smb2002DialectString) || Array.IndexOf(advertisedDialects, SmbDialect.Smb2002) < 0)
            {
                throw new ProtocolValidationException("The SMB_COM_NEGOTIATE offers no SMB2 dialect string this server implements ([MS-SMB2] 3.3.5.3.2).", nameof(requestPayload));
            }

            byte[] smb2002Response = await NegotiateThroughBridgeAsync(host, smb1Request, new SmbDialect[] { SmbDialect.Smb2002 }, wildcard: false, cancellationToken).ConfigureAwait(false);
            packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
            return smb2002Response;
        }

        private static async Task<byte[]> NegotiateThroughBridgeAsync(OpenCifsServerHost host, Smb1NegotiateRequest smb1Request, SmbDialect[] dialects, bool wildcard, CancellationToken cancellationToken)
        {
            Smb2NegotiateRequest bridgedRequest = new Smb2NegotiateRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                ClientGuid = Guid.Empty,
                Dialects = dialects
            };

            if (Array.IndexOf(dialects, SmbDialect.Smb311) >= 0)
            {
                // SMB 3.1.1 requires a preauthentication integrity context ([MS-SMB2] 3.3.5.4): SHA-512 with a 32-byte
                // salt. The contexts are not part of the wildcard response.
                byte[] preauth = new byte[6 + 32];
                BinaryPrimitives.WriteUInt16LittleEndian(preauth.AsSpan(0, 2), 1);
                BinaryPrimitives.WriteUInt16LittleEndian(preauth.AsSpan(2, 2), 32);
                BinaryPrimitives.WriteUInt16LittleEndian(preauth.AsSpan(4, 2), 0x0001);
                System.Security.Cryptography.RandomNumberGenerator.Fill(preauth.AsSpan(6));
                bridgedRequest.SetNegotiateContextEntries(new Smb2NegotiateContextEntry[]
                {
                    new Smb2NegotiateContextEntry { ContextType = Smb2NegotiateContextType.PreauthIntegrityCapabilities, Payload = preauth }
                });
            }

            Smb2Header syntheticHeader = new Smb2Header
            {
                CreditCharge = 0,
                Status = NtStatus.Success,
                Command = Smb2Command.Negotiate,
                CreditRequest = 1,
                Flags = Smb2HeaderFlags.None,
                NextCommand = 0,
                MessageId = 0,
                ProcessId = CombineProcessId(smb1Request.Header),
                TreeId = 0,
                AsyncId = 0,
                SessionId = 0,
                Signature = new byte[16]
            };
            Smb2CompoundPacket responsePacket = await host.HandleCompoundRequestPacketAsync(
                new Smb2CompoundPacket(new Smb2CompoundPacketEntry[]
                {
                    new Smb2CompoundPacketEntry(syntheticHeader, bridgedRequest.ToByteArray())
                }),
                cancellationToken).ConfigureAwait(false);

            if (wildcard)
            {
                host.MarkSmb1WildcardNegotiated();
                responsePacket = RewriteAsWildcardNegotiateResponse(responsePacket);
            }

            return host.FinalizeResponsePacket(responsePacket);
        }

        /// <summary>
        /// [MS-SMB2] 3.3.5.3.1: DialectRevision 0x02FF, and Capabilities limited to SMB2_GLOBAL_CAP_DFS,
        /// SMB2_GLOBAL_CAP_LEASING and SMB2_GLOBAL_CAP_LARGE_MTU (direct TCP sets Connection.SupportsMultiCredit).
        /// </summary>
        private static Smb2CompoundPacket RewriteAsWildcardNegotiateResponse(Smb2CompoundPacket responsePacket)
        {
            Smb2CompoundPacketEntry entry = responsePacket.Entries[0];

            if (entry.Header.Status != NtStatus.Success || entry.Payload.Length < 64)
            {
                return responsePacket;
            }

            const uint WildcardCapabilities = 0x00000001U | 0x00000002U | 0x00000004U;
            int securityBufferOffset = BinaryPrimitives.ReadUInt16LittleEndian(entry.Payload.AsSpan(56, 2));
            int securityBufferLength = BinaryPrimitives.ReadUInt16LittleEndian(entry.Payload.AsSpan(58, 2));
            int bodyLength = Math.Max(64, securityBufferOffset - 64 + securityBufferLength);
            byte[] body = new byte[Math.Max(65, bodyLength)];
            Buffer.BlockCopy(entry.Payload, 0, body, 0, Math.Min(entry.Payload.Length, bodyLength));
            BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(4, 2), 0x02FF);
            BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(6, 2), 0);
            uint capabilities = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(24, 4));
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(24, 4), (capabilities & WildcardCapabilities) | 0x00000004U);
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(60, 4), 0);
            return new Smb2CompoundPacket(new Smb2CompoundPacketEntry[] { new Smb2CompoundPacketEntry(entry.Header, body) });
        }

        private static byte[] CreateSingleResponsePacket(OpenCifsServerHost host, Smb2Header responseHeader, byte[] responsePayload)
        {
            Smb2CompoundPacket responsePacket = new Smb2CompoundPacket(new Smb2CompoundPacketEntry[]
            {
                new Smb2CompoundPacketEntry(responseHeader, responsePayload ?? Array.Empty<byte>())
            });

            return host.FinalizeResponsePacket(responsePacket);
        }

        private static bool LooksLikeSmb1Packet(ReadOnlySpan<byte> buffer)
        {
            return buffer.Length >= 4 &&
                buffer[0] == 0xFF &&
                buffer[1] == 0x53 &&
                buffer[2] == 0x4D &&
                buffer[3] == 0x42;
        }

        private static uint CombineProcessId(Smb1Header header)
        {
            return ((uint)header.ProcessIdHigh << 16) | header.ProcessIdLow;
        }

        private static IPAddress ResolveBindAddress(string bindAddress)
        {
            if (IPAddress.TryParse(bindAddress, out IPAddress? parsedAddress) && parsedAddress != null)
            {
                return parsedAddress;
            }

            IPAddress[] addresses = Dns.GetHostAddresses(bindAddress);

            for (int index = 0; index < addresses.Length; index++)
            {
                if (addresses[index].AddressFamily == AddressFamily.InterNetwork)
                {
                    return addresses[index];
                }
            }

            for (int index = 0; index < addresses.Length; index++)
            {
                if (addresses[index].AddressFamily == AddressFamily.InterNetworkV6)
                {
                    return addresses[index];
                }
            }

            throw new OpenCifsServerConfigurationException("The configured bind address could not be resolved to an IP endpoint.");
        }

        // 68 KiB ([MS-SMB2] 3.3.5.2) and a TRANSFORM_HEADER, rounded up.
        private const int UnauthenticatedMaximumFrameLength = 70 * 1024;

        // The largest READ or WRITE (1 MiB) with room for its headers and a compounded request.
        private const int AuthenticatedMaximumFrameLength = (1024 * 1024) + (64 * 1024);

        private readonly object _ConnectionSync = new object();
        private readonly List<Task> _ConnectionTasks = new List<Task>();
        private readonly Action<Exception> _ExceptionHandler;
        private readonly Func<OpenCifsServerHost> _HostFactory;
        private readonly OpenCifsServerOptions _Options;
        private int _IsRunning;
        private int _ActiveConnections;

        /// <summary>
        /// A packet after decoding: its SMB2 form (null for an SMB1 negotiate) and the message identifiers it carries.
        /// </summary>
        private sealed class DecodedPacket
        {
            public DecodedPacket(byte[] payload, Smb2CompoundPacket? smb2Packet, IReadOnlyList<ulong> messageIds, bool isSetup, bool isCancel)
            {
                Payload = payload;
                Smb2Packet = smb2Packet;
                MessageIds = messageIds;
                IsSetup = isSetup;
                IsCancel = isCancel;
            }

            public byte[] Payload { get; }

            public Smb2CompoundPacket? Smb2Packet { get; }

            public IReadOnlyList<ulong> MessageIds { get; }

            public bool IsSetup { get; }

            public bool IsCancel { get; }
        }

        /// <summary>
        /// Per-connection state shared by the read loop, the packet tasks, and the async-response writer.
        /// </summary>
        private sealed class ConnectionContext
        {
            public ConnectionContext(OpenCifsServerHost host, FramedPipeConnection connection, CancellationTokenSource cancellation, IPEndPoint? peerEndPoint, int localPort, DirectTcpFrameProtocol frameProtocol)
            {
                Host = host;
                Connection = connection;
                _Cancellation = cancellation;
                PeerEndPoint = peerEndPoint;
                LocalPort = localPort;
                Token = cancellation.Token;
                FrameProtocol = frameProtocol;
            }

            public OpenCifsServerHost Host { get; }

            public DirectTcpFrameProtocol FrameProtocol { get; }

            public FramedPipeConnection Connection { get; }

            public IPEndPoint? PeerEndPoint { get; }

            public int LocalPort { get; }

            public CancellationToken Token { get; }

            public string CloseReason { get; private set; } = OpenCifsServerTelemetry.CloseReasonClientClosed;

            public Exception? FaultException { get; private set; }

            public void Track(Task task)
            {
                lock (_Sync)
                {
                    _Packets.Add(task);
                    _Packets.RemoveAll(candidate => candidate.IsCompleted);
                }
            }

            public async Task WaitForPacketsAsync()
            {
                Task[] packets;

                lock (_Sync)
                {
                    packets = _Packets.ToArray();
                    _Packets.Clear();
                }

                try
                {
                    await Task.WhenAll(packets).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                }
            }

            /// <summary>
            /// Record why the connection ends, keeping the first reason, and stop it.
            /// </summary>
            public void Fault(string closeReason, Exception? exception)
            {
                lock (_Sync)
                {
                    if (!_Faulted)
                    {
                        _Faulted = true;
                        CloseReason = closeReason;
                        FaultException = exception;
                    }
                }

                Cancel();
            }

            public void Cancel()
            {
                try
                {
                    _Cancellation.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            /// <summary>
            /// Write a packet's response after every queued async response, so an interim response queued for a
            /// request always precedes that request's final response ([MS-SMB2] 3.3.4.2). The responses held for
            /// the packet's message identifiers (see <see cref="HoldAsyncResponses" />) are released once it is written.
            /// </summary>
            public async Task SendFinalAsync(byte[] responsePayload, IReadOnlyList<ulong>? heldMessageIds)
            {
                await _SendGate.WaitAsync(Token).ConfigureAwait(false);

                try
                {
                    await FlushReadyAsyncResponsesAsync(this).ConfigureAwait(false);
                    await Connection.WriteAsync(responsePayload, Token).ConfigureAwait(false);

                    if (heldMessageIds != null)
                    {
                        ReleaseAsyncResponses(heldMessageIds);
                        await FlushReadyAsyncResponsesAsync(this).ConfigureAwait(false);
                    }
                }
                finally
                {
                    _SendGate.Release();
                }
            }

            public async Task FlushAsync()
            {
                await _SendGate.WaitAsync(Token).ConfigureAwait(false);

                try
                {
                    await FlushReadyAsyncResponsesAsync(this).ConfigureAwait(false);
                }
                finally
                {
                    _SendGate.Release();
                }
            }

            /// <summary>
            /// Hold queued async responses for these message identifiers until the packet that carries them has had its
            /// response written. A CHANGE_NOTIFY answers with its interim response inline, and its final response can be
            /// queued from another connection (a SET_INFO that makes the directory delete-pending) before that interim
            /// response is written; sent first, it would complete the request before its interim response arrives
            /// ([MS-SMB2] 3.3.4.2).
            /// </summary>
            public void HoldAsyncResponses(IReadOnlyList<ulong> messageIds)
            {
                lock (_Sync)
                {
                    for (int index = 0; index < messageIds.Count; index++)
                    {
                        _HeldMessageIds.Add(messageIds[index]);
                    }
                }
            }

            /// <summary>
            /// Release responses held by <see cref="HoldAsyncResponses" /> and wake the async-response writer. Releasing
            /// identifiers that are not held does nothing.
            /// </summary>
            public void ReleaseAsyncResponses(IReadOnlyList<ulong> messageIds)
            {
                bool released = false;

                lock (_Sync)
                {
                    for (int index = 0; index < messageIds.Count; index++)
                    {
                        released |= _HeldMessageIds.Remove(messageIds[index]);
                    }
                }

                if (released)
                {
                    Host.SignalAsyncResponses();
                }
            }

            public bool IsHeld(ulong messageId)
            {
                lock (_Sync)
                {
                    return _HeldMessageIds.Contains(messageId);
                }
            }

            private readonly object _Sync = new object();
            private readonly List<Task> _Packets = new List<Task>();
            private readonly HashSet<ulong> _HeldMessageIds = new HashSet<ulong>();
            private readonly SemaphoreSlim _SendGate = new SemaphoreSlim(1, 1);
            private readonly CancellationTokenSource _Cancellation;
            private bool _Faulted;
        }
    }
}

