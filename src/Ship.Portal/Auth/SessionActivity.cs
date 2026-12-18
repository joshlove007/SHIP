using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Ship.Portal.Auth;

/// <summary>
/// Server-side record of when each signed-in session was last used, so the idle timeout holds whether the user is
/// clicking through pages (HTTP) or working inside an open Blazor connection (circuit), which sends no HTTP requests.
/// Also remembers sessions that were ended (sign-out, or the broker rejecting the ticket).
/// </summary>
internal sealed class SessionActivity(TimeProvider timeProvider)
{
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ForgetAfter = TimeSpan.FromHours(9);

    private readonly ConcurrentDictionary<string, Entry> _sessions = new(StringComparer.Ordinal);
    private long _nextPrune;

    /// <summary>True while the session was used within <see cref="IdleTimeout"/> and hasn't been ended.</summary>
    /// <remarks>
    /// A session the portal doesn't know (for example after a container restart) is not active: restarting the portal
    /// signs everyone out rather than reviving sessions that were signed out or idle.
    /// </remarks>
    public bool IsActive(string? portalSessionId)
    {
        if (string.IsNullOrEmpty(portalSessionId) || !_sessions.TryGetValue(portalSessionId, out var entry))
        {
            return false;
        }

        return !entry.Ended && timeProvider.GetUtcNow() - entry.LastSeen < IdleTimeout;
    }

    /// <summary>Starts tracking a session that just signed in.</summary>
    public void Start(string portalSessionId)
    {
        _sessions[portalSessionId] = new Entry(timeProvider.GetUtcNow(), false);
        Prune(timeProvider.GetUtcNow());
    }

    /// <summary>Records activity on a known, live session. Unknown or ended sessions are left alone.</summary>
    public void Touch(string? portalSessionId)
    {
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return;
        }

        var now = timeProvider.GetUtcNow();
        _sessions.AddOrUpdate(portalSessionId, _ => new Entry(now, true), (_, entry) => entry.Ended ? entry : entry with { LastSeen = now });
        Prune(now);
    }

    public void End(string? portalSessionId)
    {
        if (!string.IsNullOrEmpty(portalSessionId))
        {
            _sessions[portalSessionId] = new Entry(timeProvider.GetUtcNow(), true);
        }
    }

    private void Prune(DateTimeOffset now)
    {
        var next = Interlocked.Read(ref _nextPrune);
        if (now.UtcTicks < next || Interlocked.CompareExchange(ref _nextPrune, now.AddMinutes(10).UtcTicks, next) != next)
        {
            return;
        }

        foreach (var (key, entry) in _sessions)
        {
            if (now - entry.LastSeen > ForgetAfter)
            {
                _sessions.TryRemove(key, out _);
            }
        }
    }

    private sealed record Entry(DateTimeOffset LastSeen, bool Ended);
}

internal static class ShipSession
{
    /// <summary>The broker ticket hasn't expired and the session is neither idle nor ended.</summary>
    public static bool IsActive(ClaimsPrincipal user, SessionActivity activity, TimeProvider timeProvider)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var expires = user.FindFirstValue(ShipClaims.TicketExpires);
        return long.TryParse(expires, CultureInfo.InvariantCulture, out var seconds) &&
               DateTimeOffset.FromUnixTimeSeconds(seconds) > timeProvider.GetUtcNow() &&
               activity.IsActive(user.FindFirstValue(ShipClaims.PortalSession));
    }
}

/// <summary>Re-checks an open circuit's user every minute and signs it out once the session is idle, ended or expired.</summary>
internal sealed class ShipAuthenticationStateProvider(ILoggerFactory loggerFactory, SessionActivity activity, TimeProvider timeProvider)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken) =>
        Task.FromResult(ShipSession.IsActive(authenticationState.User, activity, timeProvider));
}

/// <summary>Counts clicks, typing and navigation inside an open circuit as activity for the idle timeout.</summary>
internal sealed class SessionActivityCircuitHandler(AuthenticationStateProvider authentication, SessionActivity activity, TimeProvider timeProvider) : CircuitHandler, IDisposable
{
    private static readonly TimeSpan TouchInterval = TimeSpan.FromSeconds(30);
    private DateTimeOffset _lastTouch = DateTimeOffset.MinValue;
    private Task<AuthenticationState>? _state;

    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        authentication.AuthenticationStateChanged += OnAuthenticationStateChanged;
        _state = authentication.GetAuthenticationStateAsync();
        return Task.CompletedTask;
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            var now = timeProvider.GetUtcNow();
            if (_state is { } state && now - _lastTouch >= TouchInterval)
            {
                _lastTouch = now;
                var user = (await state).User;
                if (ShipSession.IsActive(user, activity, timeProvider))
                {
                    activity.Touch(user.FindFirstValue(ShipClaims.PortalSession));
                }
            }

            await next(context);
        };

    public void Dispose() => authentication.AuthenticationStateChanged -= OnAuthenticationStateChanged;

    private void OnAuthenticationStateChanged(Task<AuthenticationState> state) => _state = state;
}
