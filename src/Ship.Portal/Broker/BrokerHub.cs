using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text.Json;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <param name="IsDirectLdap">The broker logic runs inside the portal against the directory over LDAP (direct LDAP mode), not on a DC.</param>
internal sealed record BrokerStatus(bool IsConnected, BrokerHello? Hello, DateTimeOffset? ConnectedAt, bool IsDirectLdap = false)
{
    public static BrokerStatus Disconnected { get; } = new(false, null, null);
}

public sealed class BrokerUnavailableException : Exception
{
    public BrokerUnavailableException()
        : base("The SHIP broker on the domain controller isn't connected.")
    {
    }

    public BrokerUnavailableException(string message)
        : base(message)
    {
    }

    public BrokerUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Portal side of the channel. Holds the connection of the (single) trusted broker and turns
/// <see cref="SendAsync"/> calls into requests, matching responses by id. In direct LDAP mode it hands requests to the
/// broker logic running in this process instead (<see cref="AttachLocal"/>), the same requests with the same checks.
/// </summary>
internal sealed partial class BrokerHub(TimeProvider timeProvider, ILogger<BrokerHub> logger, Metrics.PortalMetrics? metrics = null, ILoggerFactory? loggers = null)
{
    private readonly ILogger timing = (loggers ?? Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance).CreateLogger(Hosting.ShipTiming.Category);

    public static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(30);

    // As many requests at once as a broker on a DC serves (BrokerChannelClient); more are answered "busy".
    private const int MaxLocalRequests = 16;

    private readonly Lock _gate = new();
    private Session? _session;
    private LocalBroker? _local;
    private int _localInFlight;

    // Bumped by Disconnect (unpairing), so a connection whose handshake started before can't take over the channel after.
    private long _generation;

    public event Action? StatusChanged;

    public BrokerStatus Status
    {
        get
        {
            lock (_gate)
            {
                return _local is { } local ? new BrokerStatus(true, local.Hello, local.Since, IsDirectLdap: true)
                    : _session is { } session ? new BrokerStatus(true, session.Hello, session.ConnectedAt)
                    : BrokerStatus.Disconnected;
            }
        }
    }

    /// <summary>Serves an authenticated broker connection until it closes. A newer connection replaces an older one.</summary>
    /// <param name="isTrusted">
    /// Checked again, together with whether the broker was disconnected (unpaired) since the connection arrived, at the
    /// moment the connection would become the session; the certificate check before the hello isn't enough on its own.
    /// </param>
    public async Task RunConnectionAsync(WebSocket socket, CancellationToken cancellationToken, Func<bool>? isTrusted = null)
    {
        long generation;
        lock (_gate)
        {
            generation = _generation;
        }

        using var connection = new ChannelConnection(socket);
        BrokerHello hello;
        try
        {
            using var helloTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            helloTimeout.CancelAfter(HelloTimeout);
            if (await connection.ReceiveAsync(helloTimeout.Token) is not { Type: ChannelMessageType.Hello, Hello: { } received })
            {
                await connection.CloseAsync(WebSocketCloseStatus.PolicyViolation, "Expected hello", cancellationToken);
                return;
            }

            hello = received;
        }
        catch (Exception ex) when (ex is OperationCanceledException or ChannelProtocolException or WebSocketException)
        {
            LogHandshakeFailed(logger, ex.Message);
            return;
        }

        if (hello.ProtocolVersion != ChannelProtocol.Version)
        {
            LogProtocolMismatch(logger, hello.ProtocolVersion, ChannelProtocol.Version);
            await connection.CloseAsync(WebSocketCloseStatus.PolicyViolation, "Unsupported protocol version", cancellationToken);
            return;
        }

        var session = new Session(connection, hello, timeProvider.GetUtcNow());
        Session? replaced = null;
        bool direct;
        bool stale;
        lock (_gate)
        {
            direct = _local is not null;
            stale = generation != _generation || isTrusted?.Invoke() == false;
            if (!direct && !stale)
            {
                replaced = _session;
                _session = session;
            }
        }

        if (direct || stale)
        {
            if (direct)
            {
                // Direct LDAP mode: no broker is trusted, so this can only be a leftover; never let it take over.
                LogBrokerRefusedInDirectMode(logger, hello.MachineName);
            }
            else
            {
                LogStaleHandshake(logger, hello.MachineName);
            }

            try
            {
                await connection.CloseAsync(WebSocketCloseStatus.PolicyViolation, direct ? "This portal uses direct LDAP" : "Not paired", cancellationToken);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException)
            {
                // It's dropped either way.
            }

            return;
        }

        replaced?.Connection.Socket.Abort();
        LogBrokerConnected(logger, hello.MachineName, hello.DomainName, hello.BrokerVersion);
        StatusChanged?.Invoke();

        try
        {
            while (await connection.ReceiveAsync(cancellationToken) is { } message)
            {
                if (message is { Type: ChannelMessageType.Response, Response: { } response })
                {
                    session.Complete(response);
                }
                else
                {
                    LogUnexpectedMessage(logger, message.Type);
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ChannelProtocolException or WebSocketException)
        {
            LogConnectionEnded(logger, ex.Message);
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_session, session))
                {
                    _session = null;
                }
            }

            session.FailAll();
            LogBrokerDisconnected(logger, hello.MachineName);
            StatusChanged?.Invoke();
        }
    }

    /// <summary>
    /// Drops the current broker connection, for example after unpairing it. Connections still waiting for their hello are
    /// refused too when it arrives.
    /// </summary>
    public void Disconnect()
    {
        Session? session;
        lock (_gate)
        {
            _generation++;
            session = _session;
        }

        session?.Connection.Socket.Abort();
    }

    /// <summary>
    /// Direct LDAP mode: from now on requests go to <paramref name="handler"/>, the broker logic running in this process, and
    /// any broker connection is dropped.
    /// </summary>
    public void AttachLocal(IBrokerRequestHandler handler, BrokerHello hello)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(hello);
        Session? replaced;
        lock (_gate)
        {
            _local = new LocalBroker(handler, hello, timeProvider.GetUtcNow());
            replaced = _session;
            _session = null;
        }

        replaced?.Connection.Socket.Abort();
        StatusChanged?.Invoke();
    }

    /// <summary>Leaves direct LDAP mode: requests fail as "unavailable" until a broker is paired again.</summary>
    public void DetachLocal()
    {
        lock (_gate)
        {
            _local = null;
        }

        StatusChanged?.Invoke();
    }

    /// <summary>Sends a request to the broker and waits for its answer.</summary>
    /// <param name="clientAddress">The browser's IP address, for requests that can lead to a security notice (<see cref="BrokerRequest.ClientAddress"/>).</param>
    /// <exception cref="BrokerUnavailableException">No broker is connected, or it didn't answer in time.</exception>
    public async Task<BrokerResponse> SendAsync(string operation, object? payload, CancellationToken cancellationToken, TimeSpan? timeout = null, string? clientAddress = null)
    {
        var started = timeProvider.GetTimestamp();
        try
        {
            var response = await SendCoreAsync(operation, payload, timeout, clientAddress, cancellationToken);
            metrics?.BrokerCall(operation, payload, response, timeProvider.GetElapsedTime(started));
            Timed(operation, started, response.Success ? "ok" : "refused");
            return response;
        }
        catch (BrokerUnavailableException)
        {
            metrics?.BrokerCall(operation, payload, null, timeProvider.GetElapsedTime(started));
            Timed(operation, started, "unavailable");
            throw;
        }
    }

    // The operation is one of the broker's fixed names, never anything from a request.
    private void Timed(string operation, long started, string outcome)
    {
        if (timing.IsEnabled(LogLevel.Debug))
        {
            var milliseconds = (long)timeProvider.GetElapsedTime(started).TotalMilliseconds;
            Hosting.ShipTiming.BrokerCall(timing, operation, milliseconds, outcome);
        }
    }

    private async Task<BrokerResponse> SendCoreAsync(string operation, object? payload, TimeSpan? timeout, string? clientAddress, CancellationToken cancellationToken)
    {
        var lifetime = timeout ?? DefaultRequestTimeout;
        if (lifetime <= TimeSpan.Zero || lifetime > ReplayGuard.MaxRequestLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        Session? session;
        LocalBroker? local;
        lock (_gate)
        {
            local = _local;
            session = _session;
            if (local is null && session is null)
            {
                throw new BrokerUnavailableException();
            }
        }

        var now = timeProvider.GetUtcNow();
        var request = new BrokerRequest(
            Guid.NewGuid(),
            operation,
            now,
            now + lifetime,
            payload is null ? null : JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions),
            Address(clientAddress));

        if (local is not null)
        {
            return await SendLocalAsync(local, request, lifetime, cancellationToken);
        }

        var pending = session!.Register(request.Id);
        // One deadline covers both the send (which can stall if the broker stops reading) and the wait for the answer.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(lifetime);
        try
        {
            await session.Connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Request, Request = request }, deadline.Token);
            return await pending.WaitAsync(deadline.Token);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new BrokerUnavailableException("The broker didn't answer in time.", ex);
        }
        catch (Exception ex) when (ex is WebSocketException or ObjectDisposedException)
        {
            throw new BrokerUnavailableException("The connection to the broker was lost.", ex);
        }
        finally
        {
            session.Unregister(request.Id);
        }
    }

    /// <summary>An address as the broker takes it (IPv4 written as IPv4), or null when it isn't one.</summary>
    internal static string? Address(string? address) =>
        address is { Length: > 0 and <= BrokerRequest.MaxClientAddressLength } && System.Net.IPAddress.TryParse(address, out var parsed)
            ? (parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed).ToString()
            : null;

    /// <summary>
    /// Runs a request on the in-process broker logic the way <see cref="BrokerChannelClient"/> runs one on a DC: a limit on
    /// requests at once, the same deadline, and an exception becomes a generic error (logged here) rather than a crash.
    /// </summary>
    private async Task<BrokerResponse> SendLocalAsync(LocalBroker local, BrokerRequest request, TimeSpan lifetime, CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _localInFlight) > MaxLocalRequests)
        {
            Interlocked.Decrement(ref _localInFlight);
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is busy. Try again in a moment.");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(lifetime);
        try
        {
            return (await local.Handler.HandleAsync(request, deadline.Token).WaitAsync(deadline.Token)) with { Id = request.Id };
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new BrokerUnavailableException("The directory didn't answer in time.", ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!BrokerRequestFailure.IsLogged(ex))
            {
                LogLocalRequestFailed(logger, ex, request.Operation, request.Id);
            }

            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, "SHIP couldn't complete the request. Details are in its log.");
        }
        finally
        {
            Interlocked.Decrement(ref _localInFlight);
        }
    }

    private sealed record LocalBroker(IBrokerRequestHandler Handler, BrokerHello Hello, DateTimeOffset Since);

    private sealed class Session(ChannelConnection connection, BrokerHello hello, DateTimeOffset connectedAt)
    {
        private readonly ConcurrentDictionary<Guid, TaskCompletionSource<BrokerResponse>> _pending = new();

        public ChannelConnection Connection { get; } = connection;

        public BrokerHello Hello { get; } = hello;

        public DateTimeOffset ConnectedAt { get; } = connectedAt;

        public Task<BrokerResponse> Register(Guid id)
        {
            var completion = new TaskCompletionSource<BrokerResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pending[id] = completion;
            return completion.Task;
        }

        public void Unregister(Guid id) => _pending.TryRemove(id, out _);

        public void Complete(BrokerResponse response)
        {
            if (_pending.TryRemove(response.Id, out var completion))
            {
                completion.TrySetResult(response);
            }
        }

        public void FailAll()
        {
            foreach (var id in _pending.Keys)
            {
                if (_pending.TryRemove(id, out var completion))
                {
                    completion.TrySetException(new BrokerUnavailableException("The connection to the broker was lost."));
                }
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Broker connected: {MachineName} ({DomainName}), version {BrokerVersion}.")]
    private static partial void LogBrokerConnected(ILogger logger, string machineName, string? domainName, string brokerVersion);

    [LoggerMessage(Level = LogLevel.Information, Message = "Broker {MachineName} disconnected.")]
    private static partial void LogBrokerDisconnected(ILogger logger, string machineName);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Broker handshake failed: {Reason}")]
    private static partial void LogHandshakeFailed(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused broker {MachineName}: it was unpaired while its connection was being set up.")]
    private static partial void LogStaleHandshake(ILogger logger, string machineName);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Broker speaks protocol version {BrokerVersion}; this portal needs {PortalVersion}. Update the broker.")]
    private static partial void LogProtocolMismatch(ILogger logger, int brokerVersion, int portalVersion);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ignoring an unexpected {Type} message from the broker.")]
    private static partial void LogUnexpectedMessage(ILogger logger, ChannelMessageType type);

    [LoggerMessage(EventId = 2006, Level = LogLevel.Error, Message = "{Operation} request {RequestId} failed.")]
    private static partial void LogLocalRequestFailed(ILogger logger, Exception exception, string operation, Guid requestId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused a broker connection from {MachineName}: this portal uses direct LDAP.")]
    private static partial void LogBrokerRefusedInDirectMode(ILogger logger, string machineName);

    [LoggerMessage(Level = LogLevel.Information, Message = "Broker connection ended: {Reason}")]
    private static partial void LogConnectionEnded(ILogger logger, string reason);
}
