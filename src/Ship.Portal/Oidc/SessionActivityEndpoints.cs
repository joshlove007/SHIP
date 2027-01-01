using System.Globalization;
using System.Text.Json;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// Session activity (suite contract C30, docs/session-activity.md): <c>POST /api/session/v1/activity</c>, from an app's server
/// with the access token of its client credentials grant (scope <c>ship.session.activity</c>), naming the sessions SHIP gave it
/// that a person used. Moves only their idle timer (<see cref="SessionActivity.MoveIdle"/>), and only for a <c>sid</c> SHIP gave
/// that same app; never a "Confirm it's you", never past a session's end. Never says which <c>sid</c> was live. No cookie, no
/// CORS header, never a redirect.
/// </summary>
internal static partial class SessionActivityEndpoints
{
    public const string Path = "/api/session/v1/activity";

    /// <summary>The most sessions one call may name.</summary>
    public const int MaxSessions = 100;

    /// <summary>The biggest body taken.</summary>
    public const int MaxBodyBytes = 32 * 1024;

    /// <summary>How far back an <c>at</c> still counts.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(5);

    public static IEndpointRouteBuilder MapSessionActivity(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost(Path, PostAsync);
        return endpoints;
    }

    private static async Task<IResult> PostAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcKeyCache keys, BrokerHub hub, BrokerClient broker, SessionActivity sessions,
        SessionChains chains, SessionActivityLimiter limiter, TimeProvider time, ILogger<SessionActivityLimiter> logger)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        if (hub.Status.IsDirectLdap)
        {
            return Results.NotFound();
        }

        var (agreed, status) = await OidcEndpoints.AgreedKeysAsync(issuer, keys, logger, context.RequestAborted);
        if (agreed is null)
        {
            return status == StatusCodes.Status503ServiceUnavailable ? Unavailable(context) : Results.NotFound();
        }

        // A token for the feed or userinfo is a real token without this scope: 403, as the directory feed answers (C24).
        var token = Bearer(context);
        if (token is null || grants.FindAccessToken(token, OidcAccessGrant.SessionActivityAudience) is not { UserInfoProof: { } proof } grant)
        {
            if (token is not null && (grants.FindAccessToken(token, OidcAccessGrant.FeedAudience) ?? grants.FindAccessToken(token)) is not null)
            {
                limiter.Refused(StatusCodes.Status403Forbidden, logger);
                context.Response.Headers.WWWAuthenticate = "Bearer realm=\"SHIP\", error=\"insufficient_scope\", scope=\"" + OidcGrantScopes.SessionActivity + "\"";
                return Error("insufficient_scope", StatusCodes.Status403Forbidden);
            }

            limiter.Refused(StatusCodes.Status401Unauthorized, logger);
            context.Response.Headers.WWWAuthenticate = "Bearer realm=\"SHIP\", error=\"invalid_token\"";
            return Error("invalid_token", StatusCodes.Status401Unauthorized);
        }

        if (!limiter.TryTake(grant.ClientId))
        {
            limiter.Refused(StatusCodes.Status429TooManyRequests, logger);
            context.Response.Headers.RetryAfter = SessionActivityLimiter.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
            return Error("rate_limited", StatusCodes.Status429TooManyRequests);
        }

        var (read, error) = await ReadAsync(context);
        if (read is null)
        {
            limiter.Refused(StatusCodes.Status400BadRequest, logger);
            return Error(error!, StatusCodes.Status400BadRequest);
        }

        // Asked every call, so an admin turning it off stops the very next one.
        var check = await broker.CallAsync<OidcSessionActivityCheckResult>(OidcOperations.CheckSessionActivity,
            new OidcSessionActivityCheckRequest(grant.ClientId, proof), context.RequestAborted);
        if (check.Value is null)
        {
            switch (check.ErrorCode)
            {
                case OidcErrorCodes.SessionActivityNotAllowed or OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable:
                    return Results.NotFound();
                case OidcErrorCodes.InvalidProof:
                    limiter.Refused(StatusCodes.Status401Unauthorized, logger);
                    context.Response.Headers.WWWAuthenticate = "Bearer realm=\"SHIP\", error=\"invalid_token\"";
                    return Error("invalid_token", StatusCodes.Status401Unauthorized);
                default:
                    return Unavailable(context);
            }
        }

        Apply(read, grant.ClientId, sessions, chains, time.GetUtcNow());
        return Results.NoContent();
    }

    /// <summary>
    /// Moves what the call may move: for each <c>sid</c> (its latest <c>at</c>), the session it stands for when SHIP gave it to
    /// <paramref name="clientId"/> (the newest of its chain, <see cref="SessionChains"/>), to <c>at</c> kept within the last
    /// <see cref="MaxAge"/> and never after now. Anything else moves nothing, silently.
    /// </summary>
    internal static void Apply(IReadOnlyDictionary<string, DateTimeOffset> latest, string clientId, SessionActivity sessions, SessionChains chains, DateTimeOffset now)
    {
        foreach (var (sid, given) in latest)
        {
            var at = given > now ? now : given;
            if (now - at > MaxAge || !OidcSessionIds.IsValid(sid))
            {
                continue;
            }

            var record = chains.Knows(sid) ? chains.NewestFor(sid, clientId) : sessions.LiveRecordFor(sid, clientId);
            if (record is not null)
            {
                sessions.MoveIdle(record, at);
            }
        }
    }

    // The body as the contract writes it: each sid once, with its latest at. Null with the error to answer otherwise.
    private static async Task<(Dictionary<string, DateTimeOffset>? Sessions, string? Error)> ReadAsync(HttpContext context)
    {
        const string invalid = "invalid_request";
        if (context.Request.ContentType is not { } type || !type.Split(';')[0].Trim().Equals("application/json", StringComparison.OrdinalIgnoreCase) ||
            context.Request.ContentLength > MaxBodyBytes)
        {
            return (null, invalid);
        }

        var body = new MemoryStream();
        var buffer = new byte[4096];
        int count;
        while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) > 0)
        {
            if (body.Length + count > MaxBodyBytes)
            {
                return (null, invalid);
            }

            body.Write(buffer, 0, count);
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(body.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
        }
        catch (JsonException)
        {
            return (null, invalid);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number)
            {
                return (null, invalid);
            }

            if (!version.TryGetInt32(out var number) || number != 1)
            {
                return (null, "unsupported_version");
            }

            if (!root.TryGetProperty("sessions", out var list) || list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > MaxSessions)
            {
                return (null, invalid);
            }

            var latest = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            foreach (var item in list.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object ||
                    !item.TryGetProperty("sid", out var sid) || sid.ValueKind != JsonValueKind.String || sid.GetString() is not { Length: > 0 and <= 64 } id ||
                    !item.TryGetProperty("at", out var at) || at.ValueKind != JsonValueKind.String || !TryReadUtc(at.GetString(), out var when))
                {
                    return (null, invalid);
                }

                latest[id] = latest.TryGetValue(id, out var seen) && seen > when ? seen : when;
            }

            return (latest, null);
        }
    }

    // An RFC 3339 time in UTC, which says so ("Z" or +00:00): one without an offset is refused, not taken as UTC.
    private static bool TryReadUtc(string? text, out DateTimeOffset when)
    {
        when = default;
        return text is { Length: >= 20 and <= 40 } && text.Contains('T', StringComparison.Ordinal) &&
            (text.EndsWith('Z') || text.EndsWith('z') || text.EndsWith("+00:00", StringComparison.Ordinal) || text.EndsWith("-00:00", StringComparison.Ordinal)) &&
            DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out when) && when.Offset == TimeSpan.Zero;
    }

    private static string? Bearer(HttpContext context) =>
        context.Request.Headers.Authorization.ToString() is { Length: > 7 } header && header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
        header[7..].Trim() is { Length: > 0 and <= 128 } token
            ? token
            : null;

    private static IResult Unavailable(HttpContext context)
    {
        context.Response.Headers.RetryAfter = "30";
        return Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable);
    }

    private static IResult Error(string error, int status) => Results.Json(new { error }, statusCode: status);
}

/// <summary>
/// At most <see cref="PerClient"/> session activity calls a minute from each app (C30 §3), and the refused calls, counted together
/// and logged at most once a minute (§6).
/// </summary>
internal sealed partial class SessionActivityLimiter(TimeProvider time)
{
    public const int PerClient = 20;
    public const int RetryAfterSeconds = 60;
    private const int MaxTracked = 1000;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _calls = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> _refused = [];
    private readonly Lock _gate = new();
    private DateTimeOffset _lastLogged = DateTimeOffset.MinValue;

    // The one flush waiting for the end of the minute, while counts are pending.
    private ITimer? _flush;

    public bool TryTake(string clientId)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_calls.Count >= MaxTracked)
            {
                foreach (var old in _calls.Where(pair => now - pair.Value.Start >= Window).Select(pair => pair.Key).ToList())
                {
                    _calls.Remove(old);
                }
            }

            var (start, count) = _calls.TryGetValue(clientId, out var known) && now - known.Start < Window && now >= known.Start ? known : (now, 0);
            if (count >= PerClient)
            {
                return false;
            }

            _calls[clientId] = (start, count + 1);
            return true;
        }
    }

    /// <summary>
    /// Counts a refused call; logs the counts so far when none were logged in the last minute, then starts again. Counts left
    /// pending are logged at the end of that minute, by one timer, even when no other call is refused.
    /// </summary>
    public void Refused(int status, ILogger logger)
    {
        var now = time.GetUtcNow();
        string? summary = null;
        lock (_gate)
        {
            _refused[status] = _refused.GetValueOrDefault(status) + 1;
            if (now - _lastLogged >= Window || now < _lastLogged)
            {
                summary = TakeSummary(now);
            }
            else
            {
                _flush ??= time.CreateTimer(_ => Flush(logger), null, _lastLogged + Window - now, Timeout.InfiniteTimeSpan);
            }
        }

        if (summary is not null)
        {
            LogRefused(logger, summary);
        }
    }

    // The timer's. It can come due just as a refusal logged at the minute's end (that one won the lock): then it waits out
    // the rest of the new minute instead of logging again at once.
    internal void Flush(ILogger logger)
    {
        string? summary = null;
        lock (_gate)
        {
            var now = time.GetUtcNow();
            _flush?.Dispose();
            _flush = null;
            if (_refused.Count > 0 && now - _lastLogged < Window && now >= _lastLogged)
            {
                _flush = time.CreateTimer(_ => Flush(logger), null, _lastLogged + Window - now, Timeout.InfiniteTimeSpan);
            }
            else if (_refused.Count > 0)
            {
                summary = TakeSummary(now);
            }
        }

        if (summary is not null)
        {
            LogRefused(logger, summary);
        }
    }

    // Under the lock.
    private string TakeSummary(DateTimeOffset now)
    {
        var summary = string.Join(", ", _refused.OrderBy(pair => pair.Key).Select(pair => $"{pair.Value} x {pair.Key}"));
        _refused.Clear();
        _lastLogged = now;
        return summary;
    }

    [LoggerMessage(EventId = 8464, Level = LogLevel.Warning, Message = "Session activity calls refused lately: {Counts}.")]
    private static partial void LogRefused(ILogger logger, string counts);
}
