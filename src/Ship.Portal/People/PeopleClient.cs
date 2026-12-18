using System.Collections.Concurrent;
using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.People;

/// <summary>
/// Broker calls for people search. The broker checks the session and its policy on every call; the cached options here
/// only decide what the portal shows (the Home tile, the app bar link).
/// </summary>
internal sealed class PeopleClient(BrokerClient broker, TimeProvider timeProvider) : IDisposable
{
    private static readonly TimeSpan OptionsCacheTime = TimeSpan.FromMinutes(1);
    private const int MaxCachedSessions = 1000;

    /// <summary>
    /// Photo requests to the broker at once, across the portal. A page of results asks for a photo per person, and the
    /// broker turns away requests beyond its own limit, so they wait their turn here instead.
    /// </summary>
    private const int MaxConcurrentPhotos = 4;

    private readonly ConcurrentDictionary<string, (DateTimeOffset Fetched, PeopleOptions Value)> _options = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _photoSlots = new(MaxConcurrentPhotos);

    /// <summary>Whether people search is on and how to offer it, cached briefly per portal session.</summary>
    public async Task<BrokerResult<PeopleOptions>> GetOptionsAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return new BrokerResult<PeopleOptions>(null, BrokerErrorCodes.InvalidSession, null);
        }

        var now = timeProvider.GetUtcNow();
        if (_options.TryGetValue(key, out var cached) && now - cached.Fetched < OptionsCacheTime)
        {
            return new BrokerResult<PeopleOptions>(cached.Value, null, null);
        }

        var result = await broker.CallAsync<PeopleOptions>(PeopleOperations.Options, ShipClaims.ToSessionRequest(user), cancellationToken);
        if (result.Value is { } value)
        {
            Prune(now);
            _options[key] = (now, value);
        }

        return result;
    }

    /// <summary>Drops the cached options, for example after the broker said people search was turned off.</summary>
    public void Forget(ClaimsPrincipal user)
    {
        if (user.FindFirstValue(ShipClaims.PortalSession) is { } key)
        {
            _options.TryRemove(key, out _);
        }
    }

    public Task<BrokerResult<PeopleSearchResult>> SearchAsync(ClaimsPrincipal user, string? query, int page, CancellationToken cancellationToken) =>
        broker.CallAsync<PeopleSearchResult>(PeopleOperations.Search, new PeopleSearchRequest(ShipClaims.ToSessionRequest(user), query, page), cancellationToken);

    public Task<BrokerResult<PersonDetails>> GetAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<PersonDetails>(PeopleOperations.Get, new PersonRequest(ShipClaims.ToSessionRequest(user), id), cancellationToken);

    public async Task<BrokerResult<PersonPhoto>> GetPhotoAsync(ClaimsPrincipal user, Guid id, bool large, CancellationToken cancellationToken)
    {
        await _photoSlots.WaitAsync(cancellationToken);
        try
        {
            return await broker.CallAsync<PersonPhoto>(PeopleOperations.Photo, new PersonPhotoRequest(ShipClaims.ToSessionRequest(user), id, large), cancellationToken);
        }
        finally
        {
            _photoSlots.Release();
        }
    }

    /// <summary>What to tell the user when a people call failed (the session case is handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            BrokerErrorCodes.UnknownOperation => "The SHIP broker on your domain controller needs an update before people can be searched.",
            PeopleErrorCodes.Misconfigured or PeopleErrorCodes.QueryTooShort when result.ErrorMessage is { Length: > 0 } message => message,
            _ => Components.Common.ShipText.Describe(result.ErrorCode, "The directory couldn't be searched just now. Try again in a moment."),
        };
    }

    public void Dispose() => _photoSlots.Dispose();

    private void Prune(DateTimeOffset now)
    {
        if (_options.Count < MaxCachedSessions)
        {
            return;
        }

        foreach (var (key, entry) in _options)
        {
            if (now - entry.Fetched >= OptionsCacheTime)
            {
                _options.TryRemove(key, out _);
            }
        }
    }
}
