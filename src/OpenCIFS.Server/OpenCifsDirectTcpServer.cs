namespace OpenCIFS.Server
{
    using System;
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
    /// Direct-TCP SMB server loop that exposes one connection-scoped <see cref="OpenCifsServerHost" /> per accepted socket while sharing server-wide state.
    /// </summary>
    public sealed class OpenCifsDirectTcpServer
    {
        /// <summary>
        /// Initialize the direct-TCP server.
        /// </summary>
        /// <param name="options">Listener and default host options.</param>
        /// <param name="hostFactory">Optional per-connection host factory.</param>
        /// <param name="exceptionHandler">Optional callback for per-connection exceptions.</param>
        public OpenCifsDirectTcpServer(OpenCifsServerOptions options, Func<OpenCifsServerHost>? hostFactory = null, Action<Exception>? exceptionHandler = null)
        {
            _Options = options ?? throw new ArgumentNullException(nameof(options), "Options cannot be null.");
            OpenCifsServerSharedState sharedState = new OpenCifsServerSharedState();
            _HostFactory = hostFactory ?? (() => new OpenCifsServerHost(_Options, sharedState));
            _ExceptionHandler = exceptionHandler ?? (_ => { });
        }

        /// <summary>
        /// Run the listener until cancellation is requested.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Completion task.</returns>
        public async Task RunAsync(CancellationToken cancellationToken = default)
        {
            if (_IsRunning)
            {
                throw new OpenCifsServerStateException("The direct-TCP server is already running.");
            }

            _IsRunning = true;
            object? listenerTelemetryToken = null;

            try
            {
                IPAddress bindAddress = ResolveBindAddress(_Options.BindAddress);
                TcpListener listener = new TcpListener(bindAddress, _Options.BindPort);
                listener.Start();
                listenerTelemetryToken = OpenCifsServerTelemetry.ListenerStarted(_Options);

                try
                {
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
                OpenCifsServerTelemetry.ListenerStopped(listenerTelemetryToken);
                _IsRunning = false;
            }
        }

        private void TrackConnectionTask(Task task)
        {
            lock (_ConnectionSync)
            {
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
            // Each connection's packets are independent root traces; never parent them on whatever span started the listener.
            Activity.Current = null;
            long connectionTelemetryStart = OpenCifsServerTelemetry.ConnectionOpened();
            string closeReason = OpenCifsServerTelemetry.CloseReasonClientClosed;
            IPEndPoint? peerEndPoint = TryGetEndPoint(client, remote: true);
            int localPort = TryGetEndPoint(client, remote: false)?.Port ?? _Options.BindPort;

            using (client)
            {
                client.NoDelay = true;
                using NetworkStream networkStream = client.GetStream();
                FramedPipeConnection connection = FramedPipeConnection.Create(networkStream, new DirectTcpFrameProtocol());
                OpenCifsServerHost host = _HostFactory();
                host.RemoteEndPoint = peerEndPoint;
                bool connectionFaultHandled = false;
                connection.Start();

                try
                {
                    Task<byte[]> readTask = connection.ReadAsync(cancellationToken).AsTask();
                    Task asyncResponseTask = host.WaitForAsyncResponseAsync(cancellationToken);

                    while (!cancellationToken.IsCancellationRequested)
                    {
                        Task completedTask;
                        Task pollTask = Task.Delay(50, cancellationToken);

                        try
                        {
                            completedTask = await Task.WhenAny(readTask, asyncResponseTask, pollTask).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            break;
                        }

                        if (completedTask != readTask)
                        {
                            await FlushReadyAsyncResponsesAsync(host, connection, cancellationToken).ConfigureAwait(false);

                            if (completedTask == asyncResponseTask)
                            {
                                asyncResponseTask = host.WaitForAsyncResponseAsync(cancellationToken);
                            }

                            continue;
                        }

                        byte[] requestPayload;

                        try
                        {
                            requestPayload = await readTask.ConfigureAwait(false);
                        }
                        catch (ChannelClosedException)
                        {
                            break;
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            break;
                        }

                        using (OpenCifsServerPacketScope packetScope = new OpenCifsServerPacketScope(peerEndPoint, localPort, requestPayload.Length))
                        {
                            try
                            {
                                byte[]? responsePayload;
                                IReadOnlyList<OpenCifsServerCredentialRequest>? credentialRequests;

                                // Host credential lookups (IOpenCifsCredentialResolver) may be slow or remote, so they
                                // run before the state lock is taken and their results are handed to the dispatch.
                                await host.DispatchGate.WaitAsync(cancellationToken).ConfigureAwait(false);

                                try
                                {
                                    credentialRequests = host.CollectSessionSetupCredentialRequests(requestPayload);
                                }
                                finally
                                {
                                    host.DispatchGate.Release();
                                }

                                if (credentialRequests != null)
                                {
                                    await host.PrefetchSessionSetupCredentialsAsync(credentialRequests, cancellationToken).ConfigureAwait(false);
                                }

                                // Every connection serializes on the server-wide state lock; the queued stage is the
                                // contention signal an operator needs when latency climbs with connection count.
                                packetScope.BeginStage(OpenCifsServerTelemetry.StageQueued);
                                OpenCifsServerTelemetry.LockWaiting.Add(1);

                                await host.DispatchGate.WaitAsync(cancellationToken).ConfigureAwait(false);

                                try
                                {
                                    OpenCifsServerTelemetry.LockWaiting.Add(-1);
                                    try
                                    {
                                        responsePayload = await DispatchRequestAsync(host, requestPayload, packetScope, cancellationToken).ConfigureAwait(false);
                                    }
                                    finally
                                    {
                                        host.ClearPrefetchedCredentials();
                                    }
                                }
                                finally
                                {
                                    host.DispatchGate.Release();
                                }

                                if (responsePayload != null)
                                {
                                    packetScope.BeginStage(OpenCifsServerTelemetry.StageSend);
                                    await connection.WriteAsync(responsePayload, cancellationToken).ConfigureAwait(false);
                                    packetScope.ResponseWritten(responsePayload.Length);
                                }

                                packetScope.Complete();
                            }
                            catch (Exception exception)
                            {
                                packetScope.Fail(exception);
                                throw;
                            }
                        }

                        await FlushReadyAsyncResponsesAsync(host, connection, cancellationToken).ConfigureAwait(false);
                        readTask = connection.ReadAsync(cancellationToken).AsTask();
                        asyncResponseTask = host.WaitForAsyncResponseAsync(cancellationToken);
                    }
                }
                catch (IOException)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonTransportError;
                }
                catch (ObjectDisposedException)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonTransportError;
                }
                catch (SocketException)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonTransportError;
                }
                catch (ProtocolEncodingException exception)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonProtocolError;
                    connectionFaultHandled = true;
                    _ExceptionHandler(exception);
                }
                catch (ProtocolValidationException exception)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonProtocolError;
                    connectionFaultHandled = true;
                    _ExceptionHandler(exception);
                }
                catch (Exception exception)
                {
                    closeReason = OpenCifsServerTelemetry.CloseReasonServerError;
                    connectionFaultHandled = true;
                    _ExceptionHandler(exception);
                }
                finally
                {
                    if (closeReason == OpenCifsServerTelemetry.CloseReasonClientClosed && cancellationToken.IsCancellationRequested)
                    {
                        closeReason = OpenCifsServerTelemetry.CloseReasonShutdown;
                    }

                    // Cleanup runs to completion even when the listener is stopping, so it does not observe the token.
                    await host.DispatchGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

                    try
                    {
                        await host.HandleTransportDisconnectAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                        _ExceptionHandler(exception);
                    }
                    finally
                    {
                        host.DispatchGate.Release();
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
                    catch (ProtocolEncodingException) when (connectionFaultHandled)
                    {
                    }
                    catch (ProtocolValidationException) when (connectionFaultHandled)
                    {
                    }
                    catch (Exception) when (connectionFaultHandled)
                    {
                    }
                    catch (ProtocolEncodingException exception)
                    {
                        _ExceptionHandler(exception);
                    }
                    catch (ProtocolValidationException exception)
                    {
                        _ExceptionHandler(exception);
                    }
                    catch (Exception exception)
                    {
                        _ExceptionHandler(exception);
                    }

                    OpenCifsServerTelemetry.ConnectionClosed(connectionTelemetryStart, closeReason);
                }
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

        private static async Task FlushReadyAsyncResponsesAsync(OpenCifsServerHost host, FramedPipeConnection connection, CancellationToken cancellationToken)
        {
            while (host.TryDequeueAsyncResponse(out OpenCifsServerAsyncResponse? asyncResponse) && asyncResponse != null)
            {
                using (Activity? activity = OpenCifsServerTelemetry.StartAsyncResponseSend(asyncResponse))
                {
                    try
                    {
                        byte[] packet = CreateSingleResponsePacket(host, asyncResponse.Header, asyncResponse.Payload);

                        await connection.WriteAsync(packet, cancellationToken).ConfigureAwait(false);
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

        private static async Task<byte[]?> DispatchRequestAsync(OpenCifsServerHost host, ReadOnlyMemory<byte> requestPayload, OpenCifsServerPacketScope packetScope, CancellationToken cancellationToken)
        {
            try
            {
                packetScope.BeginStage(OpenCifsServerTelemetry.StageDecode);

                if (LooksLikeSmb1Packet(requestPayload.Span))
                {
                    return await DispatchSmb1MultiProtocolNegotiateAsync(host, requestPayload, packetScope, cancellationToken).ConfigureAwait(false);
                }

                byte[] plainRequestPayload = host.UnwrapRequestPacket(requestPayload, out bool wasEncrypted);
                Smb2CompoundPacket requestPacket = Smb2CompoundPacket.ReadFrom(plainRequestPayload);
                host.ValidateRequestPacket(requestPacket, plainRequestPayload, wasEncrypted);
                packetScope.Describe(
                    requestPacket.Entries.Count > 1 ? OpenCifsServerTelemetry.PacketKindSmb2Compound : OpenCifsServerTelemetry.PacketKindSmb2,
                    requestPacket.Entries.Count > 0 ? requestPacket.Entries[0].Header : null,
                    requestPacket.Entries.Count,
                    wasEncrypted);
                packetScope.BeginStage(OpenCifsServerTelemetry.StageDispatch);

                if (requestPacket.Entries.Count == 1)
                {
                    Smb2CompoundPacketEntry requestEntry = requestPacket.Entries[0];
                    Smb2Header requestHeader = requestEntry.Header;
                    byte[] trimmedPayload = Smb2CompoundPayloadHelper.TrimRequestPayload(requestHeader.Command, requestEntry.Payload);

                    if (requestHeader.Command == Smb2Command.Cancel)
                    {
                        OpenCifsServerCancelResult cancelResult = DispatchCancel(host, requestHeader, trimmedPayload);

                        if (!cancelResult.WasCancelled || cancelResult.TargetResponseHeader == null)
                        {
                            return null;
                        }

                        packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
                        return CreateSingleResponsePacket(host, cancelResult.TargetResponseHeader, cancelResult.TargetResponsePayload);
                    }

                    if (requestHeader.Command == Smb2Command.ChangeNotify)
                    {
                        OpenCifsServerAsyncResponse asyncResponse = DispatchChangeNotify(host, requestHeader, trimmedPayload);
                        packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
                        return CreateSingleResponsePacket(host, asyncResponse.Header, asyncResponse.Payload);
                    }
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

            if (!smb1Request.ContainsDialect(Smb1NegotiateRequest.Smb2002DialectString))
            {
                throw new ProtocolValidationException("The bounded SMB1 multi-protocol negotiate bridge requires the SMB 2.002 dialect string.", nameof(requestPayload));
            }

            // An SMB1 NEGOTIATE carries no SMB2 negotiate contexts, so SMB 3.1.1 (which requires them) cannot be
            // selected through the bridge; the client negotiates 3.1.1 on its follow-up SMB2 NEGOTIATE.
            SmbDialect[] advertisedDialects = Array.FindAll(host.GetAdvertisedDialects(), dialect => dialect != SmbDialect.Smb311);

            if (advertisedDialects.Length == 0)
            {
                throw new ProtocolValidationException("The bounded SMB1 multi-protocol negotiate bridge requires at least one currently implemented SMB2/3 dialect.", nameof(requestPayload));
            }

            Smb2NegotiateRequest bridgedRequest = new Smb2NegotiateRequest
            {
                SecurityMode = Smb2SecurityMode.SigningEnabled,
                ClientGuid = new Guid("00000000-0000-0000-0000-000000000001"),
                Dialects = advertisedDialects
            };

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
            host.ResetNegotiateCompletedForSmb1Bridge();
            packetScope.BeginStage(OpenCifsServerTelemetry.StageEncode);
            return host.FinalizeResponsePacket(responsePacket);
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

        private readonly object _ConnectionSync = new object();
        private readonly List<Task> _ConnectionTasks = new List<Task>();
        private readonly Action<Exception> _ExceptionHandler;
        private readonly Func<OpenCifsServerHost> _HostFactory;
        private readonly OpenCifsServerOptions _Options;
        private bool _IsRunning;
    }
}

