using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// The provider's public keys and issuer as the broker last gave them (<see cref="OidcOperations.GetKeys"/>), for the
/// anonymous discovery and JWKS endpoints. Asked again at most once every <see cref="Fresh"/>, one request at a time, so
/// anonymous traffic never turns into broker traffic. When the broker can't answer, the last key set is served for at most
/// <see cref="MaxStale"/>, never an empty one; when the broker says the provider is off, it's off.
/// </summary>
internal sealed partial class OidcKeyCache(BrokerClient broker, TimeProvider time, ILogger<OidcKeyCache> logger)
{
    public static readonly TimeSpan Fresh = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan MaxStale = TimeSpan.FromHours(1);

    /// <summary>How long a request waits for the broker before answering with what's known.</summary>
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    private readonly Lock _gate = new();
    private OidcKeySet? _keys;
    private DateTimeOffset _fetched = DateTimeOffset.MinValue;
    private DateTimeOffset _tried = DateTimeOffset.MinValue;
    private string? _off;
    private Task? _refresh;
    private bool _failing;

    /// <summary>What the endpoints can say now.</summary>
    /// <param name="Keys">The key set, or null when there's none to serve.</param>
    /// <param name="Off">Why there's no provider, when the broker said so (direct LDAP mode, no issuer).</param>
    public sealed record Answer(OidcKeySet? Keys, string? Off);

    /// <summary>The keys, asking the broker first (waiting a few seconds at most) when the last answer is older than <see cref="Fresh"/>.</summary>
    public async Task<Answer> GetAsync(CancellationToken cancellationToken)
    {
        Task refresh;
        lock (_gate)
        {
            if (time.GetUtcNow() - _tried < Fresh)
            {
                // With nothing to serve yet, a request that comes while the first answer is on its way waits for it too.
                if (_refresh is not { } running || _off is not null || (_keys is not null && time.GetUtcNow() - _fetched <= MaxStale))
                {
                    return CurrentLocked();
                }

                refresh = running;
            }
            else
            {
                _tried = time.GetUtcNow();
                refresh = _refresh ??= Task.Run(RefreshAsync, CancellationToken.None);
            }
        }

        try
        {
            await refresh.WaitAsync(Wait, cancellationToken);
        }
        catch (TimeoutException)
        {
            // Answered with what's known; the refresh carries on.
        }

        lock (_gate)
        {
            return CurrentLocked();
        }
    }

    /// <summary>Makes the next request ask the broker, after a key change in Settings.</summary>
    public void Invalidate()
    {
        lock (_gate)
        {
            _tried = DateTimeOffset.MinValue;
        }
    }

    private Answer CurrentLocked() =>
        _off is not null ? new Answer(null, _off)
        : _keys is not null && time.GetUtcNow() - _fetched <= MaxStale ? new Answer(_keys, null)
        : new Answer(null, null);

    private async Task RefreshAsync()
    {
        try
        {
            var result = await broker.CallAsync<OidcKeySet>(OidcOperations.GetKeys, null, CancellationToken.None);
            lock (_gate)
            {
                if (result.Value is { Keys.Count: > 0 } keys)
                {
                    _keys = keys;
                    _fetched = time.GetUtcNow();
                    _off = null;
                    _failing = false;
                    return;
                }

                // A definite "no provider here" ends it at once; anything else is an outage, where the last keys stay.
                if (result.ErrorCode is OidcErrorCodes.Unavailable or OidcErrorCodes.NotConfigured)
                {
                    _keys = null;
                    _off = result.ErrorMessage ?? result.ErrorCode;
                    _failing = false;
                    return;
                }

                if (_failing)
                {
                    return;
                }

                _failing = true;
            }

            LogUnavailable(logger, result.ErrorCode ?? BrokerErrorCodes.BrokerError);
        }
        finally
        {
            lock (_gate)
            {
                _refresh = null;
            }
        }
    }

    [LoggerMessage(EventId = 8440, Level = LogLevel.Warning, Message = "SHIP's OpenID Connect keys couldn't be read from the broker ({Reason}); the last key set read is served for at most an hour.")]
    private static partial void LogUnavailable(ILogger logger, string reason);
}
