using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace Ship.Channel;

/// <summary>Handles one request on the broker. Thrown exceptions become a generic <see cref="BrokerErrorCodes.BrokerError"/>.</summary>
public interface IBrokerRequestHandler
{
    Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken);
}

/// <summary>
/// Lets a handler log a request's exception itself (where it knows more, such as who acted) and still throw it, without the
/// channel logging it a second time.
/// </summary>
public static class BrokerRequestFailure
{
    private const string LoggedKey = "Ship.Channel.Logged";

    public static void MarkLogged(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        exception.Data[LoggedKey] = true;
    }

    public static bool IsLogged(Exception exception) => exception?.Data[LoggedKey] is true;
}

/// <summary>Broker side of the channel: connects out to the portal and answers its requests.</summary>
public sealed partial class BrokerChannelClient(IBrokerRequestHandler handler, ReplayGuard replayGuard, ILogger<BrokerChannelClient> logger)
{
    private const int MaxConcurrentRequests = 16;

    /// <summary>Handlers plus unsent replies allowed before the broker gives up on the connection and reconnects.</summary>
    internal const int MaxPendingReplies = MaxConcurrentRequests * 2;

    /// <summary>
    /// Opens the WebSocket to the portal over TLS, presenting <paramref name="clientCertificate"/> and accepting only a
    /// server certificate whose fingerprint is <paramref name="portalFingerprint"/>.
    /// </summary>
    public static async Task<WebSocket> ConnectAsync(
        Uri channelUrl,
        string portalFingerprint,
        X509Certificate2 clientCertificate,
        string? enrollmentCode,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(channelUrl);
        var socket = new ClientWebSocket();
        try
        {
            socket.Options.ClientCertificates.Add(clientCertificate);
            // The portal uses a self-signed certificate; trust comes from the pinned fingerprint, not a CA or the name.
            socket.Options.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                CertificateFingerprint.Matches(certificate, portalFingerprint);
            // Ping every 30 s and give up if no pong arrives within 30 s, so a stalled portal triggers a reconnect.
            socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
            socket.Options.KeepAliveTimeout = TimeSpan.FromSeconds(30);
            if (enrollmentCode is not null)
            {
                socket.Options.SetRequestHeader(ChannelProtocol.EnrollmentHeader, enrollmentCode);
            }

            await socket.ConnectAsync(channelUrl, cancellationToken);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Introduces the broker and serves requests until the portal closes the connection.</summary>
    /// <param name="connected">
    /// Called once the portal has accepted the hello: at its first request, or when the connection is still open
    /// <see cref="AcceptedAfter"/> after the hello (a portal that refuses a broker closes the connection at once). The broker
    /// writes <c>connected.json</c> there, which tells the updater that a new version came up. An exception from it is logged
    /// and otherwise ignored.
    /// </param>
    public async Task RunSessionAsync(WebSocket socket, BrokerHello hello, CancellationToken cancellationToken, Action? connected = null)
    {
        using var connection = new ChannelConnection(socket);
        using var concurrency = new SemaphoreSlim(MaxConcurrentRequests);
        // Work for this connection stops when the connection ends, not only when the service stops.
        using var session = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var inFlight = new List<Task>();

        await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Hello, Hello = hello }, session.Token);
        LogConnected(logger);
        var accepted = 0;
        void Accepted()
        {
            if (connected is null || Interlocked.Exchange(ref accepted, 1) != 0)
            {
                return;
            }

            try
            {
                connected();
            }
#pragma warning disable CA1031 // Recording the connection must never cost it.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogConnectedCallbackFailed(logger, ex);
            }
        }

        var acceptedTimer = connected is null ? Task.CompletedTask : MarkAcceptedLaterAsync(Accepted, session.Token);

        try
        {
            while (await connection.ReceiveAsync(session.Token) is { } message)
            {
                if (message is not { Type: ChannelMessageType.Request, Request: { } request })
                {
                    LogUnexpectedMessage(logger, message.Type);
                    continue;
                }

                Accepted();

                inFlight.RemoveAll(task => task.IsCompleted);
                // A portal that keeps sending without reading the answers would otherwise make replies pile up in memory.
                if (inFlight.Count >= MaxPendingReplies)
                {
                    LogTooManyPendingReplies(logger, inFlight.Count);
                    break;
                }

                // Never wait for a free slot here: this loop is what notices a disconnect and cancels stuck work.
                if (!concurrency.Wait(0, CancellationToken.None))
                {
                    LogBusy(logger, request.Operation, request.Id);
                    inFlight.Add(ReplyAsync(connection, BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "The broker is busy. Try again in a moment."), session.Token));
                    continue;
                }

                inFlight.Add(HandleAndReplyAsync(connection, request, concurrency, session.Token));
            }
        }
        finally
        {
            await session.CancelAsync();
            await Task.WhenAll(inFlight);
            await acceptedTimer;
        }
    }

    /// <summary>How long a connection must stay open after the hello to count as accepted without a request.</summary>
    internal static readonly TimeSpan AcceptedAfter = TimeSpan.FromSeconds(15);

    private static async Task MarkAcceptedLaterAsync(Action accepted, CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(AcceptedAfter, cancellationToken);
            accepted();
        }
        catch (OperationCanceledException)
        {
            // The connection ended first: the portal didn't keep it.
        }
    }

    private static async Task ReplyAsync(ChannelConnection connection, BrokerResponse response, CancellationToken cancellationToken)
    {
        try
        {
            await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Response, Response = response }, cancellationToken);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or ObjectDisposedException)
        {
            // The connection went away; the portal times the request out on its side.
        }
    }

    private async Task HandleAndReplyAsync(ChannelConnection connection, BrokerRequest request, SemaphoreSlim concurrency, CancellationToken cancellationToken)
    {
        try
        {
            BrokerResponse response;
            if (!replayGuard.TryAccept(request, out var reason))
            {
                LogRejected(logger, request.Operation, request.Id, reason);
                response = BrokerResponse.Fail(request.Id, BrokerErrorCodes.Rejected, reason ?? "Rejected.");
            }
            else
            {
                try
                {
                    response = await handler.HandleAsync(request, cancellationToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    if (!BrokerRequestFailure.IsLogged(ex))
                    {
                        LogHandlerFailed(logger, ex, request.Operation, request.Id);
                    }

                    response = BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, "The broker couldn't complete the request. Details are in its event log.");
                }
            }

            await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Response, Response = response with { Id = request.Id } }, cancellationToken);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or ObjectDisposedException)
        {
            // The connection went away; the portal times the request out on its side.
        }
        finally
        {
            concurrency.Release();
        }
    }

    [LoggerMessage(EventId = 2002, Level = LogLevel.Warning, Message = "{Pending} requests and replies are waiting; the portal isn't reading answers. Dropping the connection.")]
    private static partial void LogTooManyPendingReplies(ILogger logger, int pending);

    [LoggerMessage(EventId = 2003, Level = LogLevel.Warning, Message = "Too many requests in progress; refused {Operation} request {RequestId}.")]
    private static partial void LogBusy(ILogger logger, string operation, Guid requestId);

    [LoggerMessage(EventId = 2001, Level = LogLevel.Information, Message = "Connected to the SHIP portal.")]
    private static partial void LogConnected(ILogger logger);

    [LoggerMessage(EventId = 2007, Level = LogLevel.Warning, Message = "Couldn't record that the broker connected (connected.json); an update waiting for it will roll back.")]
    private static partial void LogConnectedCallbackFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 2004, Level = LogLevel.Warning, Message = "Ignoring an unexpected {Type} message from the portal.")]
    private static partial void LogUnexpectedMessage(ILogger logger, ChannelMessageType type);

    [LoggerMessage(EventId = 2005, Level = LogLevel.Warning, Message = "Rejected {Operation} request {RequestId}: {Reason}")]
    private static partial void LogRejected(ILogger logger, string operation, Guid requestId, string? reason);

    [LoggerMessage(EventId = 2006, Level = LogLevel.Error, Message = "{Operation} request {RequestId} failed.")]
    private static partial void LogHandlerFailed(ILogger logger, Exception exception, string operation, Guid requestId);
}
