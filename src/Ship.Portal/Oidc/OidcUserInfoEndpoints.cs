using System.Buffers;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// <c>/oidc/userinfo</c>, the profile picture it links to, and <c>/oidc/logout</c> (RP-initiated sign-out). The broker
/// decides what an app may be told and whether a sign-out request is genuine.
/// </summary>
internal static class OidcUserInfoEndpoints
{
    public const string PicturePath = "/oidc/picture";

    private const int MaxTokenLength = 128;
    private const int MaxStateLength = 1024;
    private const int MaxFormBytes = 32 * 1024;

    public static IServiceCollection AddShipOidcUserInfo(this IServiceCollection services) =>
        services.AddSingleton<OidcUserInfoCache>();

    public static IEndpointRouteBuilder MapShipOidcUserInfo(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapMethods(OidcEndpoints.UserInfoPath, [HttpMethods.Get, HttpMethods.Post], UserInfoAsync);
        endpoints.MapGet(PicturePath, Picture);
        endpoints.MapMethods(OidcEndpoints.EndSessionPath, [HttpMethods.Get, HttpMethods.Post], LogoutAsync);
        return endpoints;
    }

    public static async Task<IResult> UserInfoAsync(HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache, BrokerClient broker)
    {
        NoStore(context);
        if (issuer.Problem is not null)
        {
            return Results.NotFound();
        }

        if (Bearer(context) is not { } token || grants.FindAccessToken(token) is not { } grant)
        {
            return BearerError(context, "invalid_token");
        }

        var found = cache.Get(token);
        if (found is null)
        {
            var response = await broker.CallAsync<OidcUserInfoResult>(OidcUserInfoOperations.UserInfo,
                new OidcUserInfoRequest(grant.ClientId, grant.Subject, grant.Scopes, grant.UserInfoProof), context.RequestAborted);
            if (response.Value is not { } value)
            {
                return response.ErrorCode switch
                {
                    OidcErrorCodes.AccessDenied or OidcErrorCodes.UnknownClient or OidcErrorCodes.InvalidScope or OidcErrorCodes.InvalidUserInfoProof =>
                        BearerError(context, "invalid_token"),
                    OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                    _ => Results.Json(new { error = "temporarily_unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable),
                };
            }

            if (value.Claims["sub"]?.GetValue<string>() != grant.Subject)
            {
                return BearerError(context, "invalid_token");
            }

            found = cache.Put(token, grant.ExpiresAt, value);
        }

        var claims = (JsonObject)found.Claims.DeepClone();
        if (found.Photo is not null)
        {
            claims["picture"] = issuer.Value + PicturePath + "?token=" + Uri.EscapeDataString(cache.PictureToken(token));
        }

        return Results.Json(claims);
    }

    /// <summary>
    /// The photo from a <c>picture</c> claim: its own unguessable value in the address (an image tag sends no headers), or the
    /// access token as a bearer. Either works only while the userinfo it came with is cached.
    /// </summary>
    public static IResult Picture(HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache)
    {
        NoStore(context);
        if (issuer.Problem is not null)
        {
            return Results.NotFound();
        }

        var query = context.Request.Query["token"];
        var bearer = Bearer(context);
        OidcUserInfoCache.Cached? cached = null;
        if (query is [{ Length: > 0 and <= MaxTokenLength } picture] && bearer is null)
        {
            cached = cache.PictureAccess(picture);
        }
        else if (query.Count == 0 && bearer is not null && grants.FindAccessToken(bearer) is not null)
        {
            cached = cache.Get(bearer);
        }

        return cached?.Photo is { } photo && ShipAuthentication.TryParseDataUrl(photo, out var type, out var bytes) &&
            type is "image/jpeg" or "image/png" or "image/gif"
            ? Results.File(bytes, type)
            : Results.NotFound();
    }

    /// <summary>
    /// SHIP's session cookie is <c>SameSite=Lax</c>, so an app's cross-site form post arrives without it. A post is only
    /// checked, then goes on to the same request as a top-level <c>GET</c> from SHIP's own page, which brings the cookie; only
    /// there is a session looked at, ended, or said to be absent.
    /// </summary>
    public static async Task<IResult> LogoutAsync(HttpContext context, OidcIssuer issuer, BrokerClient broker, SessionActivity sessions)
    {
        NoStore(context);
        if (issuer.Problem is not null)
        {
            return Results.NotFound();
        }

        var posted = HttpMethods.IsPost(context.Request.Method);
        // An image, a frame or a script's fetch may come without the cookie, so nothing could be said about the session.
        if (!posted && context.Request.Headers["Sec-Fetch-Dest"] is [var destination] && destination != "document")
        {
            return Message("Open SHIP's sign-out page in its own window.", StatusCodes.Status400BadRequest);
        }

        var parameters = posted
            ? await ReadFormAsync(context)
            : context.Request.Query.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        if (parameters is null || parameters.Values.Any(values => values.Count != 1 || string.IsNullOrEmpty(values[0])))
        {
            return Results.BadRequest();
        }

        string? One(string key) => parameters.TryGetValue(key, out var values) ? values[0] : null;
        var hint = One("id_token_hint");
        var client = One("client_id");
        var redirect = One("post_logout_redirect_uri");
        var state = One("state");
        if (state is { Length: > MaxStateLength } || (hint is null && client is null && redirect is not null))
        {
            return Results.BadRequest();
        }

        const string fromAccountPage = "Sign out of SHIP from your account page.";
        if (hint is null && client is null)
        {
            return Message(fromAccountPage);
        }

        var result = await broker.CallAsync<OidcLogoutResult>(OidcUserInfoOperations.Logout, new OidcLogoutRequest(client, hint, redirect), context.RequestAborted);
        if (result.Value is not { } checkedLogout)
        {
            return result.ErrorCode switch
            {
                OidcErrorCodes.InvalidHint or OidcErrorCodes.InvalidRedirectUri or OidcErrorCodes.UnknownClient or BrokerErrorCodes.InvalidRequest => Results.BadRequest(),
                OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                _ => Results.StatusCode(StatusCodes.Status503ServiceUnavailable),
            };
        }

        if (posted)
        {
            var again = QueryString.Create(parameters
                .Where(pair => pair.Key is "id_token_hint" or "client_id" or "post_logout_redirect_uri" or "state")
                .Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value[0])));
            return OidcSignInEndpoints.OnwardPage(context.Request.PathBase + OidcEndpoints.EndSessionPath + again.Value, "Signing out", "Signing you out of SHIP.");
        }

        var signedIn = context.User.Identity?.IsAuthenticated == true;
        if (signedIn)
        {
            // Without a hint, any site could send someone here to sign them out.
            if (hint is null)
            {
                return Message("You're still signed in to SHIP. " + fromAccountPage);
            }

            if (ShipClaims.DockPersonOf(context.User) is not { } person || !string.Equals(person, checkedLogout.Subject, StringComparison.OrdinalIgnoreCase))
            {
                return Message("SHIP didn't sign you out: it can't tell that the app means the person signed in here. " + fromAccountPage, StatusCodes.Status400BadRequest);
            }

            sessions.End(context.User.FindFirstValue(ShipClaims.PortalSession));
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }

        if (checkedLogout.RedirectUri is { } uri)
        {
            return Results.Redirect(state is null ? uri : QueryHelpers.AddQueryString(uri, "state", state));
        }

        return Message(signedIn ? "You're signed out of SHIP." : "You aren't signed in to SHIP in this browser.");
    }

    // Chunked and HTTP/2 bodies carry no Content-Length, so the limit is on what's actually read.
    private static async Task<Dictionary<string, StringValues>?> ReadFormAsync(HttpContext context)
    {
        if (!MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var type) ||
            !type.MediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var reader = context.Request.BodyReader;
        var read = await reader.ReadAtLeastAsync(MaxFormBytes + 1, context.RequestAborted);
        var form = read.Buffer.Length > MaxFormBytes ? null : Encoding.UTF8.GetString(read.Buffer);
        reader.AdvanceTo(read.Buffer.End);
        return form is null ? null : QueryHelpers.ParseQuery(form);
    }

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

    private static IResult BearerError(HttpContext context, string error)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer realm=\"SHIP\", error=\"{error}\"";
        return Results.Json(new { error }, statusCode: StatusCodes.Status401Unauthorized);
    }

    private static IResult Message(string text, int status = StatusCodes.Status200OK) =>
        Results.Text(text, "text/plain; charset=utf-8", statusCode: status);

    private static void NoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }
    }
}

/// <summary>Five-minute portal cache, keyed by the access token's hash; the picture addresses are separate unguessable values.</summary>
internal sealed class OidcUserInfoCache(TimeProvider time)
{
    internal sealed record Cached(JsonObject Claims, string? Photo, DateTimeOffset ExpiresAt, string? PictureKey = null);

    private const int MaxEntries = 20_000;

    private readonly ConcurrentDictionary<string, Cached> _entries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _pictures = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public Cached? Get(string token) => Live(Key(token));

    public Cached Put(string token, DateTimeOffset expires, OidcUserInfoResult result)
    {
        var key = Key(token);
        lock (_gate)
        {
            if (Live(key) is { } current)
            {
                return current;
            }

            Prune();
            if (_entries.Count >= MaxEntries && _entries.MinBy(pair => pair.Value.ExpiresAt) is { Key: { } oldest, Value: { } stale })
            {
                Remove(oldest, stale);
            }

            var entry = new Cached((JsonObject)result.Claims.DeepClone(), result.PhotoDataUrl, expires);
            _entries[key] = entry;
            return entry;
        }
    }

    /// <summary>The value in this token's picture address: derived from the token, which can't be worked out from it.</summary>
    public string PictureToken(string token)
    {
        var picture = Base64Url.EncodeToString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(token), "ship-oidc-picture"u8));
        var key = Key(token);
        lock (_gate)
        {
            if (Live(key) is { PictureKey: null } entry)
            {
                var pictureKey = Key(picture);
                _pictures[pictureKey] = key;
                _entries[key] = entry with { PictureKey = pictureKey };
            }
        }

        return picture;
    }

    public Cached? PictureAccess(string picture) =>
        _pictures.TryGetValue(Key(picture), out var key) ? Live(key) : null;

    private Cached? Live(string key)
    {
        if (!_entries.TryGetValue(key, out var entry))
        {
            return null;
        }

        if (entry.ExpiresAt > time.GetUtcNow())
        {
            return entry;
        }

        Remove(key, entry);
        return null;
    }

    private void Prune()
    {
        var now = time.GetUtcNow();
        foreach (var (key, entry) in _entries)
        {
            if (entry.ExpiresAt <= now)
            {
                Remove(key, entry);
            }
        }
    }

    private void Remove(string key, Cached entry)
    {
        _entries.TryRemove(key, out _);
        if (entry.PictureKey is { } picture)
        {
            _pictures.TryRemove(picture, out _);
        }
    }

    private static string Key(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
