using System.Globalization;
using System.Security.Claims;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Diagnostics;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// Dock status reads (protocol §8.4): a paired host's page, in the person's own browser, asks for a few facts about directory
/// accounts with the person's SHIP session. CORS answers only exact paired origins granted <c>status</c>; the read itself needs
/// the <c>Dock-Request</c> header, a same-site request and a session, and is rate-limited per session. The broker decides whose
/// status the person may see; everyone else is simply left out.
/// </summary>
internal static partial class DockStatusEndpoints
{
    public const string Path = "/api/dock/v1/status";

    public const string IdsParameter = "ids";

    private static readonly TimeSpan HostsWait = TimeSpan.FromSeconds(2);

    [GeneratedRegex("\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex GuidPattern();

    public static void MapDockStatus(this WebApplication app)
    {
        app.MapMethods(Path, [HttpMethods.Options], PreflightAsync);
        app.MapGet(Path, ReadAsync);
    }

    // Decided only from Origin and the two Access-Control-Request headers: a preflight carries no cookies.
    private static async Task<IResult> PreflightAsync(HttpContext context, DockHosts hosts)
    {
        var request = context.Request;
        var origin = await GrantedOriginAsync(context, hosts);
        if (origin is not null &&
            string.Equals(request.Headers.AccessControlRequestMethod.ToString(), HttpMethods.Get, StringComparison.Ordinal) &&
            NamesOnlyDockRequest(request.Headers.AccessControlRequestHeaders.ToString()))
        {
            AddCors(context.Response, origin.Origin);
            context.Response.Headers.AccessControlAllowMethods = HttpMethods.Get;
            context.Response.Headers.AccessControlAllowHeaders = DockProtocol.RequestHeader;
        }

        context.Response.Headers.CacheControl = "no-store";
        return Plain(context, StatusCodes.Status204NoContent);
    }

    private static async Task<IResult> ReadAsync(
        HttpContext context, DockHosts hosts, FrameAncestors ancestors, DockStatusLimiter limiter, BrokerClient broker, ClientAddress address)
    {
        var request = context.Request;
        var response = context.Response;
        response.Headers.CacheControl = "no-store";
        var host = await GrantedOriginAsync(context, hosts);
        if (host is not null)
        {
            AddCors(response, host.Origin);
            // So the host's script can read when to try again after a 429.
            response.Headers.AccessControlExposeHeaders = "Retry-After";
        }
        else
        {
            response.Headers.Vary = "Origin";
        }

        // Only a host's own page on the same site, with the header that forced the preflight.
        if (host is null ||
            !string.Equals(request.Headers[DockProtocol.RequestHeader].ToString(), DockProtocol.RequestHeaderValue, StringComparison.Ordinal) ||
            !string.Equals(request.Headers["Sec-Fetch-Site"].ToString(), "same-site", StringComparison.Ordinal))
        {
            return Plain(context, StatusCodes.Status400BadRequest);
        }

        var user = context.User;
        if (user.Identity?.IsAuthenticated != true || user.FindFirstValue(ShipClaims.PortalSession) is not { Length: > 0 } session)
        {
            return Plain(context, StatusCodes.Status401Unauthorized);
        }

        if (!limiter.TryAcquire(session, out var retryAfter))
        {
            response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
            return Plain(context, StatusCodes.Status429TooManyRequests);
        }

        if (ParseIds(request.Query) is not { } ids)
        {
            return Plain(context, StatusCodes.Status400BadRequest);
        }

        // Others only where SHIP lets this host show the admin console (its pairing, within Ship__Hosting__FrameScope).
        var manage = host.AllowConsole && ancestors.ConsoleOrigins.Contains(host.Origin, StringComparer.OrdinalIgnoreCase);
        var result = await broker.CallAsync<DockStatusResult>(
            DockOperations.Status, new DockStatusRequest(ShipClaims.ToSessionRequest(user, address), ids.Self, ids.Ids, manage), context.RequestAborted);
        if (result.ErrorCode == BrokerErrorCodes.InvalidSession)
        {
            return Plain(context, StatusCodes.Status401Unauthorized);
        }

        if (result.Value is not { } value)
        {
            return Plain(context, StatusCodes.Status503ServiceUnavailable);
        }

        return Results.Text(ToJson(value).ToJsonString(), "application/json; charset=utf-8");
    }

    /// <summary><c>self</c>, or 1 to 100 lower-case objectGUIDs separated by commas; null for anything else, or any other parameter.</summary>
    internal static (bool Self, IReadOnlyList<Guid> Ids)? ParseIds(IQueryCollection query)
    {
        if (query.Count != 1 || !query.TryGetValue(IdsParameter, out var values) || values.Count != 1 || values[0] is not { Length: > 0 } text)
        {
            return null;
        }

        if (string.Equals(text, DockProtocol.StatusSelf, StringComparison.Ordinal))
        {
            return (true, []);
        }

        var parts = text.Split(',');
        if (parts.Length > DockProtocol.Limits.MaxStatusIds || !parts.All(part => GuidPattern().IsMatch(part)))
        {
            return null;
        }

        var ids = parts.Select(part => Guid.ParseExact(part, "D")).Distinct().ToList();
        return ids.Contains(Guid.Empty) ? null : (false, ids);
    }

    /// <summary>The answer (§8.4): only these fields, and only those known, with <c>mfaAvailable</c> beside the users.</summary>
    internal static JsonObject ToJson(DockStatusResult result)
    {
        static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

        var users = new JsonArray();
        foreach (var status in result.Users)
        {
            var user = new JsonObject { ["id"] = status.Id.ToString("D"), ["locked"] = status.Locked };
            if (status.Locked && status.LockedUntil is { } until)
            {
                user["lockedUntil"] = Time(until);
            }

            user["disabled"] = status.Disabled;
            if (status.PasswordNeverExpires)
            {
                user["passwordExpiresAt"] = "never";
            }
            else if (status.PasswordExpiresAt is { } expires)
            {
                user["passwordExpiresAt"] = Time(expires);
            }

            user["mustChangePassword"] = status.MustChangePassword;
            if (status.RecoveryReady is { } ready)
            {
                user["recoveryReady"] = ready;
            }

            if (status.MfaEnrolled is { } enrolled)
            {
                user["mfaEnrolled"] = enrolled;
            }

            if (status.LastSignIn is { } last)
            {
                user["lastSignIn"] = last.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            }

            user["protected"] = status.Protected;
            users.Add(user);
        }

        var answer = new JsonObject { ["users"] = users };
        // C12 (additive): whether SHIP offers a second factor at sign-in at all; left out when unknown.
        if (result.MfaAvailable is { } available)
        {
            answer["mfaAvailable"] = available;
        }

        return answer;
    }

    // The paired host sending this request, when it's exactly a paired origin granted status.
    private static async Task<DockHostGrant?> GrantedOriginAsync(HttpContext context, DockHosts hosts)
    {
        if (context.Request.Headers.Origin is not [{ Length: > 0 } origin])
        {
            return null;
        }

        await hosts.EnsureFreshAsync(HostsWait, context.RequestAborted);
        return hosts.Find(origin) is { } host && host.Capabilities.Contains(DockProtocol.Capabilities.Status) ? host : null;
    }

    private static bool NamesOnlyDockRequest(string requested) =>
        requested.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries) is [var only] &&
        string.Equals(only, DockProtocol.RequestHeader, StringComparison.OrdinalIgnoreCase);

    private static void AddCors(HttpResponse response, string origin)
    {
        response.Headers.AccessControlAllowOrigin = origin;
        response.Headers.AccessControlAllowCredentials = "true";
        response.Headers.Vary = "Origin";
    }

    // A bare status code: never replaced by the "not found" page (status code pages), so the host can tell them apart.
    private static IResult Plain(HttpContext context, int status)
    {
        if (context.Features.Get<IStatusCodePagesFeature>() is { } pages)
        {
            pages.Enabled = false;
        }

        return Results.StatusCode(status);
    }
}

/// <summary>One budget of Dock status reads per SHIP session.</summary>
internal sealed class DockStatusLimiter : IDisposable
{
    public const int PermitsPerMinute = 30;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly PartitionedRateLimiter<string> _limiter = PartitionedRateLimiter.Create<string, string>(session =>
        RateLimitPartition.GetFixedWindowLimiter(session, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = PermitsPerMinute,
            Window = Window,
            QueueLimit = 0,
        }));

    /// <summary>Takes one read for <paramref name="session"/>; false (with when to try again) once it has used up its budget for now.</summary>
    public bool TryAcquire(string session, out TimeSpan retryAfter)
    {
        using var lease = _limiter.AttemptAcquire(session);
        retryAfter = lease.TryGetMetadata(MetadataName.RetryAfter, out var after) && after > TimeSpan.Zero ? after : Window;
        return lease.IsAcquired;
    }

    public void Dispose() => _limiter.Dispose();
}
