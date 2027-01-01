using System.Globalization;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// The directory feed (suite contract C24, docs/directory-feed.md): <c>/api/directory/v1/snapshot</c> and <c>/changes</c>, for an
/// app's server with the access token of its client credentials grant. The portal checks the token (feed audience only) and the
/// request's shape, spends the app's reads, and asks the broker, which checks its own proof for that app and that an admin still has
/// the feed on, and decides what the app sees. Read-only: only <c>GET</c>. No CORS headers, so a browser page can't read it.
/// </summary>
internal static class DirectoryFeedEndpoints
{
    public const string SnapshotPath = "/api/directory/v1/snapshot";
    public const string ChangesPath = "/api/directory/v1/changes";

    private const int DefaultPage = 200;
    private const int MaxPage = 500;
    private const int MaxTokenLength = 128;
    private const int MaxTokenValue = 200;

    public static IEndpointRouteBuilder MapDirectoryFeed(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(SnapshotPath, SnapshotAsync);
        endpoints.MapGet(ChangesPath, ChangesAsync);
        return endpoints;
    }

    private static Task<IResult> SnapshotAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, DirectoryFeedReadLimiter limiter, BrokerClient broker, OidcKeyCache keys, ILogger<OidcKeyCache> logger) =>
        ReadAsync(context, issuer, grants, limiter, broker, keys, logger, snapshot: true);

    private static Task<IResult> ChangesAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, DirectoryFeedReadLimiter limiter, BrokerClient broker, OidcKeyCache keys, ILogger<OidcKeyCache> logger) =>
        ReadAsync(context, issuer, grants, limiter, broker, keys, logger, snapshot: false);

    private static async Task<IResult> ReadAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, DirectoryFeedReadLimiter limiter, BrokerClient broker,
        OidcKeyCache keys, ILogger<OidcKeyCache> logger, bool snapshot)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        var (agreed, status) = await OidcEndpoints.AgreedKeysAsync(issuer, keys, logger, context.RequestAborted);
        if (agreed is null)
        {
            return status == StatusCodes.Status503ServiceUnavailable ? Results.Json(new { error = "temporarily_unavailable" }, statusCode: status) : Results.NotFound();
        }

        if (Bearer(context) is not { } token || grants.FindAccessToken(token, OidcAccessGrant.FeedAudience) is not { UserInfoProof: { } proof } grant)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer realm=\"SHIP\", error=\"invalid_token\"";
            return Results.Json(new { error = "invalid_token" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        // Only the parameters of this call, once each: anything else is a mistake worth hearing about.
        var allowed = snapshot ? new[] { "page", "limit" } : ["cursor", "limit"];
        var query = context.Request.Query;
        if (query.Keys.Any(key => !allowed.Contains(key, StringComparer.Ordinal)) || query.Any(pair => pair.Value.Count != 1))
        {
            return Error("invalid_request", StatusCodes.Status400BadRequest);
        }

        var limit = DefaultPage;
        if (query.TryGetValue("limit", out var limitText) &&
            (!int.TryParse(limitText[0], NumberStyles.None, CultureInfo.InvariantCulture, out limit) || limit is < 1 or > MaxPage))
        {
            return Error("invalid_request", StatusCodes.Status400BadRequest);
        }

        var page = query.TryGetValue("page", out var pageText) ? pageText[0] : null;
        var cursor = query.TryGetValue("cursor", out var cursorText) ? cursorText[0] : null;
        if (page is { Length: 0 or > MaxTokenValue } || cursor is { Length: 0 or > MaxTokenValue } || (!snapshot && cursor is null))
        {
            return Error("invalid_request", StatusCodes.Status400BadRequest);
        }

        if (!limiter.TryTake(grant.ClientId))
        {
            context.Response.Headers.RetryAfter = "60";
            return Error("rate_limited", StatusCodes.Status429TooManyRequests);
        }

        var answer = await broker.CallAsync<DirectoryFeedPage>(
            snapshot ? DirectoryFeedOperations.Snapshot : DirectoryFeedOperations.Changes,
            new DirectoryFeedRequest(grant.ClientId, proof, page, cursor, limit), context.RequestAborted);
        if (answer.Value is not { } result)
        {
            return answer.ErrorCode switch
            {
                DirectoryFeedErrorCodes.NotAllowed => Error("forbidden", StatusCodes.Status403Forbidden),
                DirectoryFeedErrorCodes.ResyncRequired => Resync("cursor_expired"),
                DirectoryFeedErrorCodes.FilterChanged => Resync("filter_changed"),
                DirectoryFeedErrorCodes.GroupUnresolved => GroupUnresolved(context),
                OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                BrokerErrorCodes.InvalidRequest => Error("invalid_request", StatusCodes.Status400BadRequest),
                _ => Error("temporarily_unavailable", StatusCodes.Status503ServiceUnavailable),
            };
        }

        var items = new JsonArray([.. result.Items.Select(Item)]);
        var body = new JsonObject { ["items"] = items };
        if (snapshot)
        {
            body["next"] = result.Next;
            if (result.Totals is { } totals)
            {
                body["totals"] = new JsonObject { ["people"] = totals.People, ["groups"] = totals.Groups };
            }
        }

        body["cursor"] = result.Cursor;
        if (!snapshot)
        {
            body["more"] = result.More;
        }

        return Results.Json(body);
    }

    /// <summary>One entry as the contract writes it: only the fields it lists, and a hidden group's name as null.</summary>
    internal static JsonObject Item(DirectoryFeedItem item)
    {
        var json = new JsonObject { ["type"] = item.Type, ["id"] = item.Id.ToString("D") };
        if (item.Deleted)
        {
            json["deleted"] = true;
            if (item.Reason is not null)
            {
                json["reason"] = item.Reason;
            }

            return json;
        }

        if (item.Type == DirectoryFeedTypes.User)
        {
            json["username"] = item.Username;
            json["displayName"] = item.DisplayName;
            json["email"] = item.Email;
            json["enabled"] = item.Enabled;
            json["locked"] = item.Locked;
            if (item.LockedUntil is { } until)
            {
                json["lockedUntil"] = Time(until);
            }

            // C24 1.1: left out for a person, so an app that predates it reads everyone as a person, as before.
            if (item.Kind is { } kind)
            {
                json["kind"] = kind;
            }
        }
        else
        {
            json["name"] = item.Name;
            json["members"] = new JsonArray([.. (item.Members ?? []).Select(id => (JsonNode)JsonValue.Create(id.ToString("D")))]);
            json["memberGroups"] = new JsonArray([.. (item.MemberGroups ?? []).Select(id => (JsonNode)JsonValue.Create(id.ToString("D")))]);
            if (item.Hidden == true)
            {
                json["hidden"] = true;
            }
        }

        if (item.ChangedAt is { } changed)
        {
            json["changedAt"] = Time(changed);
        }

        return json;
    }

    private static string Time(DateTimeOffset value) => value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string? Bearer(HttpContext context)
    {
        var headers = context.Request.Headers.Authorization;
        if (headers.Count != 1 || headers[0] is not { } header || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var token = header[7..];
        return token.Length is > 0 and <= MaxTokenLength && token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ? token : null;
    }

    // Only an admin can put it right, so the app is asked to wait; the group's name stays with SHIP.
    private static IResult GroupUnresolved(HttpContext context)
    {
        context.Response.Headers.RetryAfter = "60";
        return Error("group_unresolved", StatusCodes.Status503ServiceUnavailable);
    }

    private static IResult Resync(string reason) =>
        Results.Json(new JsonObject { ["error"] = "resync_required", ["reason"] = reason }, statusCode: StatusCodes.Status410Gone);

    private static IResult Error(string error, int status) => Results.Json(new JsonObject { ["error"] = error }, statusCode: status);
}
