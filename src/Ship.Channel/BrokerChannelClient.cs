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

/// <summary>Broker side of the channel: connects out to the portal and answers its requests.</summary>
public sealed partial class BrokerChannelClient(IBrokerRequestHandler handler, ReplayGuard replayGuard, ILogger<BrokerChannelClient> logger)
{
    private const int MaxConcurrentRequests = 16;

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
            socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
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
    public async Task RunSessionAsync(WebSocket socket, BrokerHello hello, CancellationToken cancellationToken)
    {
        using var connection = new ChannelConnection(socket);
        using var concurrency = new SemaphoreSlim(MaxConcurrentRequests);
        var inFlight = new List<Task>();

        await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Hello, Hello = hello }, cancellationToken);
        LogConnected(logger);

        try
        {
            while (await connection.ReceiveAsync(cancellationToken) is { } message)
            {
                if (message is not { Type: ChannelMessageType.Request, Request: { } request })
                {
                    LogUnexpectedMessage(logger, message.Type);
                    continue;
                }

                await concurrency.WaitAsync(cancellationToken);
                inFlight.RemoveAll(task => task.IsCompleted);
                inFlight.Add(HandleAndReplyAsync(connection, request, concurrency, cancellationToken));
            }
        }
        finally
        {
            await Task.WhenAll(inFlight);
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
                    LogHandlerFailed(logger, ex, request.Operation, request.Id);
                    response = BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, "The broker couldn't complete the request. Details are in its event log.");
                }
            }

            await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Response, Response = response with { Id = request.Id } }, cancellationToken);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException)
        {
            // The connection went away; the portal times the request out on its side.
        }
        finally
        {
            concurrency.Release();
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Connected to the SHIP portal.")]
    private static partial void LogConnected(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ignoring an unexpected {Type} message from the portal.")]
    private static partial void LogUnexpectedMessage(ILogger logger, ChannelMessageType type);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected {Operation} request {RequestId}: {Reason}")]
    private static partial void LogRejected(ILogger logger, string operation, Guid requestId, string? reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "{Operation} request {RequestId} failed.")]
    private static partial void LogHandlerFailed(ILogger logger, Exception exception, string operation, Guid requestId);
}
