using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Observability;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// The broker's only outbound HTTP for push channels. Each connection resolves the server's name itself and connects only
/// to addresses <see cref="PushServerAddress.IsAllowed"/> lets through, so no name (or later DNS answer) can point it inside;
/// no proxy, no redirects, short timeouts, and the answer's body is never read.
/// </summary>
public sealed class PushHttp : IDisposable
{
    /// <summary>Whether this request may connect to a private network (<see cref="PushChannelsPolicy.AllowPrivateNetwork"/>).</summary>
    public static readonly HttpRequestOptionsKey<bool> AllowPrivateNetwork = new("Ship.Push.AllowPrivateNetwork");

    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    private readonly HttpMessageInvoker _invoker;

    /// <param name="handler">For tests: answers instead of the network. Otherwise the guarded handler below.</param>
    public PushHttp(HttpMessageHandler? handler = null)
    {
        _invoker = new HttpMessageInvoker(handler ?? CreateHandler(), disposeHandler: true);
    }

    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => _invoker.SendAsync(request, cancellationToken);

    public void Dispose() => _invoker.Dispose();

    internal static SocketsHttpHandler CreateHandler() => new()
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = ConnectTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        MaxResponseHeadersLength = 16,
        ConnectCallback = ConnectAsync,
    };

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var request = context.InitialRequestMessage;
        var allowPrivate = request.Options.TryGetValue(AllowPrivateNetwork, out var allowed) && allowed;
        var https = request.RequestUri?.Scheme == Uri.UriSchemeHttps;
        var host = context.DnsEndPoint.Host;
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, cancellationToken);
        var usable = addresses.Where(address => PushServerAddress.IsAllowed(address, allowPrivate, https)).ToArray();
        if (usable.Length == 0)
        {
            throw new PushSendException("the server's address isn't one SHIP sends to (loopback, link-local, reserved, a private network that isn't allowed, or plain http to a public address)")
            {
                Permanent = true,
            };
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, context.DnsEndPoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}

/// <summary>
/// Sends one push message: builds the channel's request, sends it with a time limit, and tries once more after a short
/// pause when the failure may pass (no answer, a 5xx or 429). Failures come back as <see cref="PushSendException"/> with a
/// reason that's safe to log (never the token, the destination or the text).
/// </summary>
public sealed partial class PushSender(
    PushHttp http, PushSecrets secrets, IOptionsMonitor<PushChannelsPolicy> policy, TimeProvider timeProvider, DeliveryCounters counters, ILogger<PushSender> logger)
{
    public static readonly TimeSpan AttemptTimeout = TimeSpan.FromSeconds(10);

    public static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);

    public const int Attempts = 2;

    /// <summary>The section as it applies now, or null when it can't be used (then nothing is sent).</summary>
    public PushChannelsPolicy? Policy => policy.CurrentOrNull();

    /// <summary>Whether <paramref name="kind"/> is on and has what it needs to send (a token where one is required).</summary>
    public bool CanSend(PushChannelsPolicy current, PushChannelKind kind)
    {
        ArgumentNullException.ThrowIfNull(current);
        return current.IsOn(kind) && kind switch
        {
            PushChannelKind.Pushover or PushChannelKind.Telegram => secrets.IsSet(kind),
            PushChannelKind.Signal => current.Server(kind) is not null && !string.IsNullOrWhiteSpace(current.SignalNumber),
            _ => current.Server(kind) is not null,
        };
    }

    /// <exception cref="PushSendException">It didn't go out; the message says why without any secret.</exception>
    public async Task SendAsync(PushDestination destination, PushMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(message);
        // Every send that didn't go out counts once, including those refused before the first attempt; a cancelled one doesn't.
        try
        {
            await DeliverAsync(destination, message, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            counters.Push(sent: false);
            throw;
        }

        counters.Push(sent: true);
    }

    private async Task DeliverAsync(PushDestination destination, PushMessage message, CancellationToken cancellationToken)
    {
        var current = Policy ?? throw new PushSendException("the Push channels section of the policy can't be used") { Permanent = true };
        if (!current.IsOn(destination.Kind))
        {
            throw new PushSendException($"{destination.Kind} is turned off") { Permanent = true };
        }

        // Checked against the same settings the request is built from: a server changed since the destination was checked
        // never gets it (a Gotify token travels in the request).
        if (!PushDestinations.IsCurrent(destination, current))
        {
            throw new PushSendException($"the {destination.Kind} destination was confirmed for a different server") { Permanent = true };
        }

        var token = PushSecrets.Settings.ContainsKey(destination.Kind) ? secrets.TokenFor(destination.Kind, current) : null;
        PushSendException? last = null;
        for (var attempt = 1; attempt <= Attempts; attempt++)
        {
            if (attempt > 1)
            {
                await Task.Delay(RetryDelay, timeProvider, cancellationToken);
            }

            using var request = PushRequests.Build(current, destination, message, token);
            request.Options.Set(PushHttp.AllowPrivateNetwork, current.AllowPrivateNetwork);
            // Each request gets its own connection, so one opened while private networks were allowed is never reused after.
            request.Headers.ConnectionClose = true;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(AttemptTimeout);
            try
            {
                using var response = await http.SendAsync(request, timeout.Token);
                if (response.IsSuccessStatusCode)
                {
                    return;
                }

                var status = (int)response.StatusCode;
                last = new PushSendException($"{destination.Kind} answered {status}") { Permanent = status is >= 400 and < 500 and not 408 and not 429 };
            }
            catch (PushSendException ex)
            {
                last = ex;
            }
            catch (HttpRequestException ex) when (ex.InnerException is PushSendException refused)
            {
                last = refused;
            }
            catch (HttpRequestException ex)
            {
                last = new PushSendException($"couldn't reach the {destination.Kind} server ({ex.HttpRequestError})");
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                last = new PushSendException($"the {destination.Kind} server didn't answer within {AttemptTimeout.TotalSeconds:0} seconds");
            }

            if (last.Permanent)
            {
                break;
            }
        }

        LogNotDelivered(logger, destination.Kind, last!.Message);
        throw last;
    }

    [LoggerMessage(EventId = 6423, Level = LogLevel.Warning, Message = "A push message through {Kind} didn't go out: {Reason}.")]
    private static partial void LogNotDelivered(ILogger logger, PushChannelKind kind, string reason);
}
