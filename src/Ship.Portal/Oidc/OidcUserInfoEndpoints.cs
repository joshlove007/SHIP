using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.WebUtilities;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>S7 wiring, kept separate from the S6 endpoint file.</summary>
internal static class OidcUserInfoEndpoints
{
    public const string PicturePath = "/oidc/picture";
    private const int MaxTokenLength = 128;
    private const int MaxStateLength = 1024;
    public static IServiceCollection AddShipOidcUserInfo(this IServiceCollection services) =>
        services.AddSingleton<OidcUserInfoCache>();
    public static IEndpointRouteBuilder MapShipOidcUserInfo(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapMethods(OidcEndpoints.UserInfoPath, [HttpMethods.Get, HttpMethods.Post], UserInfoAsync).WithOrder(-1);
        endpoints.MapGet(PicturePath, PictureAsync);
        endpoints.MapMethods(OidcEndpoints.EndSessionPath, [HttpMethods.Get, HttpMethods.Post], LogoutAsync).WithOrder(-1);
        return endpoints;
    }
    public static async Task<IResult> UserInfoAsync(HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache, BrokerClient broker)
    {
        NoStore(context);
        if (issuer.Problem is not null) return Results.NotFound();
        if (Bearer(context) is not { } token || grants.FindAccessToken(token) is not { } grant) return BearerError(context, "invalid_token");
        var found = cache.Get(token);
        if (found is null)
        {
            var response = await broker.CallAsync<OidcUserInfoResult>(OidcUserInfoOperations.UserInfo,
                new OidcUserInfoRequest(grant.ClientId, grant.Subject, grant.Scopes), context.RequestAborted);
            if (response.Value is not { } value)
            {
                return response.ErrorCode switch
                {
                    OidcErrorCodes.AccessDenied or OidcErrorCodes.UnknownClient or OidcErrorCodes.InvalidScope => BearerError(context, "invalid_token"),
                    OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                    _ => Results.Json(new { error = "temporarily_unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable),
                };
            }
            if (value.Claims["sub"]?.GetValue<string>() != grant.Subject) return BearerError(context, "invalid_token");
            found = cache.Put(token, grant.ExpiresAt, value);
        }
        var claims = (JsonObject)found.Claims.DeepClone();
        if (found.Photo is not null) claims["picture"] = issuer.Value + PicturePath + "?token=" + Uri.EscapeDataString(cache.PictureToken(token));
        return Results.Json(claims);
    }
    public static Task<IResult> PictureAsync(HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache)
    {
        NoStore(context);
        if (issuer.Problem is not null) return Task.FromResult<IResult>(Results.NotFound());
        var token = context.Request.Query["token"];
        var bearer = Bearer(context);
        if (token.Count > 1 || (token.Count == 1 && bearer is not null) || token.Count == 1 && token[0] is not { Length: > 0 and <= MaxTokenLength }) return Task.FromResult<IResult>(Results.NotFound());
        var cached = token.Count == 1 ? cache.PictureAccess(token[0]!) : bearer is { } value && grants.FindAccessToken(value) is not null ? cache.Get(value) : null;
        if (cached is not { Photo: { } photo }) return Task.FromResult<IResult>(Results.NotFound());
        if (!ShipAuthentication.TryParseDataUrl(photo, out var type, out var bytes) || type is not ("image/jpeg" or "image/png" or "image/gif")) return Task.FromResult<IResult>(Results.NotFound());
        context.Response.Headers.CacheControl = "no-store";
        return Task.FromResult<IResult>(Results.File(bytes, type));
    }
    public static async Task<IResult> LogoutAsync(HttpContext context, OidcIssuer issuer, BrokerClient broker, SessionActivity sessions)
    {
        NoStore(context);
        if (issuer.Problem is not null) return Results.NotFound();
        var parameters = context.Request.Query.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        if (HttpMethods.IsPost(context.Request.Method))
        {
            if (!context.Request.HasFormContentType || context.Request.ContentLength is not (> 0 and <= 32768)) return Results.BadRequest();
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            foreach (var (key, values) in form)
            {
                if (parameters.ContainsKey(key)) return Results.BadRequest();
                parameters[key] = values;
            }
        }
        string? One(string key) => parameters.TryGetValue(key, out var values) && values.Count == 1 && values[0] is { Length: > 0 } value ? value : null;
        if (parameters.Keys.Any(key => parameters[key].Count != 1 || string.IsNullOrEmpty(parameters[key][0]))) return Results.BadRequest();
        var hint = One("id_token_hint");
        var client = One("client_id");
        var redirect = One("post_logout_redirect_uri");
        var state = One("state");
        if (state is { Length: > MaxStateLength } || (hint is null && redirect is not null && client is null)) return Results.BadRequest();
        if (hint is null && client is null) return Results.Text("Sign out of SHIP from your account page.", "text/plain; charset=utf-8");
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
        if (hint is null)
        {
            if (context.User.Identity?.IsAuthenticated == true) return Results.Text("Sign out of SHIP from your account page.", "text/plain; charset=utf-8");
        }
        else if (context.User.Identity?.IsAuthenticated == true)
        {
            var subject = ShipClaims.DockPersonOf(context.User);
            if (subject is null || !string.Equals(subject, checkedLogout.Subject, StringComparison.OrdinalIgnoreCase)) return Results.BadRequest();
            sessions.End(context.User.FindFirstValue(ShipClaims.PortalSession));
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }
        if (checkedLogout.RedirectUri is { } uri)
        {
            if (state is not null) uri = QueryHelpers.AddQueryString(uri, "state", state);
            return Results.Redirect(uri);
        }
        return Results.Text("You are signed out of SHIP.", "text/plain; charset=utf-8");
    }
    private static string? Bearer(HttpContext context)
    {
        var headers = context.Request.Headers.Authorization;
        if (headers.Count != 1 || headers[0] is not { } header || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
        var token = header[7..];
        return token.Length is > 0 and <= MaxTokenLength && token.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_') ? token : null;
    }
    private static IResult BearerError(HttpContext context, string error)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer realm=\"SHIP\", error=\"{error}\"";
        return Results.Json(new { error }, statusCode: StatusCodes.Status401Unauthorized);
    }
    private static void NoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }
    }
}

/// <summary>Five-minute portal cache, keyed by the same opaque token as S6; picture capabilities are separate opaque values.</summary>
internal sealed class OidcUserInfoCache(TimeProvider time)
{
    internal sealed record Cached(string Key, JsonObject Claims, string? Photo, DateTimeOffset ExpiresAt, string? PictureKey = null);
    private const int MaxEntries = 20_000;
    private readonly ConcurrentDictionary<string, Cached> _entries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _pictures = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    public Cached? Get(string token)
    {
        var key = Key(token);
        if (_entries.TryGetValue(key, out var entry) && entry.ExpiresAt > time.GetUtcNow())
        {
            return entry;
        }
        if (entry is not null) Remove(key, entry);
        return null;
    }
    public Cached Put(string token, DateTimeOffset expires, OidcUserInfoResult result)
    {
        var key = Key(token);
        lock (_gate)
        {
            if (Get(token) is { } current) return current;
            Prune();
            if (_entries.Count >= MaxEntries)
            {
                if (_entries.OrderBy(pair => pair.Value.ExpiresAt).FirstOrDefault() is { Key: { } oldest })
                {
                    Remove(oldest, _entries[oldest]);
                }
            }
            var entry = new Cached(key, (JsonObject)result.Claims.DeepClone(), result.PhotoDataUrl, expires);
            _entries[key] = entry;
            return entry;
        }
    }
    public string PictureToken(string token)
    {
        var key = Key(token);
        var picture = Base64Url.EncodeToString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(token), "ship-oidc-picture"u8));
        var pictureKey = Key(picture);
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var entry) && entry.ExpiresAt > time.GetUtcNow())
            {
                if (entry.PictureKey is null)
                {
                    _pictures[pictureKey] = key;
                    _entries[key] = entry with { PictureKey = pictureKey };
                }
                return picture;
            }
        }
        return string.Empty;
    }
    public Cached? PictureAccess(string picture)
    {
        if (!_pictures.TryGetValue(Key(picture), out var key) || !_entries.TryGetValue(key, out var entry))
        {
            return null;
        }
        if (entry.ExpiresAt <= time.GetUtcNow())
        {
            Remove(key, entry);
            return null;
        }
        return entry;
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
        if (entry.PictureKey is { } picture) _pictures.TryRemove(picture, out _);
    }
    internal static string Key(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
