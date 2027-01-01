using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// <c>/oidc/userinfo</c>, the profile picture it links to, and <c>/oidc/logout</c> (RP-initiated sign-out). The broker
/// decides what an app may be told and whether a sign-out request is genuine.
/// </summary>
internal static partial class OidcUserInfoEndpoints
{
    public const string PicturePath = "/oidc/picture";

    /// <summary>Where "Sign out of SHIP?" posts its Yes.</summary>
    public const string ConfirmLogoutPath = "/oidc/logout/confirm";

    private const int MaxTokenLength = 128;
    private const int MaxStateLength = 1024;

    public static IServiceCollection AddShipOidcUserInfo(this IServiceCollection services) =>
        services.AddSingleton<OidcUserInfoCache>();

    public static IEndpointRouteBuilder MapShipOidcUserInfo(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapMethods(OidcEndpoints.UserInfoPath, [HttpMethods.Get, HttpMethods.Post], UserInfoAsync);
        endpoints.MapGet(PicturePath, PictureAsync);
        endpoints.MapMethods(OidcEndpoints.EndSessionPath, [HttpMethods.Get, HttpMethods.Post], LogoutAsync);
        // Its form fields are read by hand after the antiforgery check, as for /auth/signout.
        endpoints.MapPost(ConfirmLogoutPath, ConfirmLogoutAsync).DisableAntiforgery();
        return endpoints;
    }

    public static async Task<IResult> UserInfoAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache, BrokerClient broker,
        OidcKeyCache keys, ILogger<OidcKeyCache> logger)
    {
        NoStore(context);
        if (await OffAsync(context, issuer, keys, logger) is { } off)
        {
            return off;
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
        if (cache.PhotoFor(found) is not null)
        {
            claims["picture"] = issuer.Value + PicturePath + "?token=" + Uri.EscapeDataString(cache.PictureToken(token));
        }

        return Results.Json(claims);
    }

    /// <summary>
    /// The photo from a <c>picture</c> claim: its own unguessable value in the address (an image tag sends no headers), or the
    /// access token as a bearer. Either works only while the userinfo it came with is cached.
    /// </summary>
    public static async Task<IResult> PictureAsync(
        HttpContext context, OidcIssuer issuer, OidcGrants grants, OidcUserInfoCache cache, OidcKeyCache keys, ILogger<OidcKeyCache> logger)
    {
        NoStore(context);
        if (await OffAsync(context, issuer, keys, logger) is { } off)
        {
            return off;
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

        return cached is not null && cache.PhotoFor(cached) is { } photo ? Results.File(photo.Bytes, photo.Type) : Results.NotFound();
    }

    /// <summary>
    /// SHIP's session cookie is <c>SameSite=Lax</c>, so an app's cross-site form post arrives without it. A post is only
    /// checked, then goes on to the same request as a top-level <c>GET</c> from SHIP's own page, which brings the cookie; only
    /// there is a session looked at, ended, or said to be absent.
    /// </summary>
    public static async Task<IResult> LogoutAsync(
        HttpContext context, OidcIssuer issuer, BrokerClient broker, SessionActivity sessions, OidcKeyCache keys, ILogger<OidcKeyCache> logger,
        IAntiforgery antiforgery)
    {
        NoStore(context);
        if (await OffAsync(context, issuer, keys, logger) is { } off)
        {
            return off;
        }

        var posted = HttpMethods.IsPost(context.Request.Method);
        // An image, a frame or a script's fetch may come without the cookie, so nothing could be said about the session.
        if (!posted && context.Request.Headers["Sec-Fetch-Dest"] is [var destination] && destination != "document")
        {
            return Message("Open SHIP's sign-out page in its own window.", StatusCodes.Status400BadRequest);
        }

        // An app's sign-out, whatever comes of it: they pressed it, so SHIP doesn't sign them back in without a click. A post
        // says so on the GET it goes on to.
        if (!posted)
        {
            SilentSignInMark.SignOut(context);
        }

        Dictionary<string, StringValues>? parameters;
        if (posted)
        {
            var form = await OidcSignInEndpoints.ReadFormAsync(context);
            parameters = form?.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        }
        else
        {
            parameters = context.Request.Query.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        }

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
            var again = OidcEndpoints.EndSessionPath + QueryString.Create(parameters
                .Where(pair => pair.Key is "id_token_hint" or "client_id" or "post_logout_redirect_uri" or "state")
                .Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value[0]))).Value;
            return again.Length <= OidcSignInEndpoints.MaxOnwardUrlLength
                ? OidcSignInEndpoints.OnwardPage(context.Request.PathBase + again, "Signing out", "Signing you out of SHIP.")
                : Message("This sign-out request is too long. " + fromAccountPage, StatusCodes.Status400BadRequest);
        }

        var signedIn = context.User.Identity?.IsAuthenticated == true;
        if (signedIn)
        {
            // Without a hint, any site could send someone here to sign them out: so they're asked, and only their own click on
            // this page (a post with its antiforgery token) signs them out. An older HomePort keeps no ID token to send.
            if (hint is null)
            {
                return ConfirmPage(context, antiforgery, checkedLogout.ClientId ?? client!, checkedLogout.RedirectUri, state);
            }

            // Someone other than the hint names is signed in here: asked too, by name, never signed out on a GET.
            if (ShipClaims.DockPersonOf(context.User) is not { } person || !string.Equals(person, checkedLogout.Subject, StringComparison.OrdinalIgnoreCase))
            {
                return ConfirmPage(context, antiforgery, checkedLogout.ClientId ?? client!, checkedLogout.RedirectUri, state, someoneElse: true);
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

    /// <summary>
    /// The Yes on "Sign out of SHIP?": checked like the request it came from (the app, and its sign-out address against the app's
    /// registered ones), and only with this session's antiforgery token, so another site can't press it.
    /// </summary>
    public static async Task<IResult> ConfirmLogoutAsync(
        HttpContext context, OidcIssuer issuer, BrokerClient broker, SessionActivity sessions, OidcKeyCache keys, ILogger<OidcKeyCache> logger,
        IAntiforgery antiforgery)
    {
        NoStore(context);
        if (await OffAsync(context, issuer, keys, logger) is { } off)
        {
            return off;
        }

        if (!context.Request.HasFormContentType || !await antiforgery.IsRequestValidAsync(context))
        {
            return Message("This sign-out page has expired. Sign out of SHIP from your account page.", StatusCodes.Status400BadRequest);
        }

        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        string? One(string key) => form.TryGetValue(key, out var values) && values.Count == 1 && values[0] is { Length: > 0 } value ? value : null;
        var client = One("client_id");
        var redirect = One("post_logout_redirect_uri");
        var state = One("state");
        if (client is null || state is { Length: > MaxStateLength })
        {
            return Results.BadRequest();
        }

        var result = await broker.CallAsync<OidcLogoutResult>(OidcUserInfoOperations.Logout, new OidcLogoutRequest(client, null, redirect), context.RequestAborted);
        if (result.Value is not { } checkedLogout)
        {
            return result.ErrorCode switch
            {
                OidcErrorCodes.InvalidRedirectUri or OidcErrorCodes.UnknownClient or BrokerErrorCodes.InvalidRequest => Results.BadRequest(),
                OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable => Results.NotFound(),
                _ => Results.StatusCode(StatusCodes.Status503ServiceUnavailable),
            };
        }

        SilentSignInMark.SignOut(context);
        if (context.User.Identity?.IsAuthenticated == true)
        {
            LogConfirmedLogout(logger, context.User.Identity.Name ?? "someone", checkedLogout.ClientId ?? client);
            sessions.End(context.User.FindFirstValue(ShipClaims.PortalSession));
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }

        // A page that goes on by itself, not a redirect: this answers a form post, and browsers hold the redirect after one to
        // the page's CSP form-action, which is SHIP alone (OidcSignInEndpoints.OnwardPage).
        return checkedLogout.RedirectUri is { } uri
            ? OidcSignInEndpoints.OnwardPage(state is null ? uri : QueryHelpers.AddQueryString(uri, "state", state), "Signed out", "You're signed out of SHIP. Taking you back to the app.")
            : Message("You're signed out of SHIP.");
    }

    // "Sign out of SHIP?", for an app's sign-out without an id_token_hint, or with one for someone other than the person signed
    // in here. "No, go back" goes back to the app, still signed in.
    private static IResult ConfirmPage(HttpContext context, IAntiforgery antiforgery, string clientId, string? redirect, string? state, bool someoneElse = false)
    {
        var tokens = antiforgery.GetAndStoreTokens(context);
        var encoder = System.Text.Encodings.Web.HtmlEncoder.Default;
        string Hidden(string name, string? value) =>
            value is null ? string.Empty : $"""<input type="hidden" name="{encoder.Encode(name)}" value="{encoder.Encode(value)}" />""";
        var back = redirect is null ? null : state is null ? redirect : QueryHelpers.AddQueryString(redirect, "state", state);
        var stay = back is null ? string.Empty : $"""<p><a href="{encoder.Encode(back)}">No, go back</a></p>""";
        var name = encoder.Encode(context.User.FindFirstValue(ShipClaims.DisplayName) is { Length: > 0 } display ? display : context.User.Identity?.Name ?? "someone");
        var why = someoneElse
            ? $"You signed out of an app, but someone else is signed in to SHIP in this browser: {name}."
            : $"You signed out of an app. You're still signed in to SHIP in this browser as {name}.";
        return Results.Content($$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta name="color-scheme" content="light dark" />
                <meta name="referrer" content="no-referrer" />
                <title>Sign out of SHIP?</title>
            </head>
            <body>
                <h1>Sign out of SHIP?</h1>
                <p>{{why}}</p>
                <form method="post" action="{{encoder.Encode(context.Request.PathBase + ConfirmLogoutPath)}}">
                    {{Hidden(tokens.FormFieldName, tokens.RequestToken)}}
                    {{Hidden("client_id", clientId)}}
                    {{Hidden("post_logout_redirect_uri", redirect)}}
                    {{Hidden("state", state)}}
                    <button type="submit">Yes, sign out of SHIP</button>
                </form>
                {{stay}}
            </body>
            </html>
            """, "text/html; charset=utf-8");
    }

    [LoggerMessage(EventId = 8449, Level = LogLevel.Information, Message = "{Account} signed out of SHIP after signing out of the app {Client}.")]
    private static partial void LogConfirmedLogout(ILogger logger, string account, string client);

    // The same issuer-agreement rule as discovery and sign-in: null while the provider is on, else 404, or 503 when that
    // can't be told.
    private static async Task<IResult?> OffAsync(HttpContext context, OidcIssuer issuer, OidcKeyCache cache, ILogger logger)
    {
        var (keys, status) = await OidcEndpoints.AgreedKeysAsync(issuer, cache, logger, context.RequestAborted);
        if (keys is not null)
        {
            return null;
        }

        return status == StatusCodes.Status503ServiceUnavailable
            ? Results.Json(new { error = "temporarily_unavailable" }, statusCode: status)
            : Results.NotFound();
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

/// <summary>
/// Five-minute portal cache, keyed by the access token's hash; the picture addresses are separate unguessable values. Photos
/// are large, so there's one copy a person, however many tokens they have, and a bound on all of them together.
/// </summary>
internal sealed class OidcUserInfoCache(TimeProvider time)
{
    internal sealed record Cached(JsonObject Claims, string? PhotoOf, DateTimeOffset ExpiresAt, string? PictureKey = null);

    internal sealed record Photo(string Type, byte[] Bytes, DateTimeOffset ExpiresAt);

    public const int MaxPhotoBytes = 64 * 1024 * 1024;

    private const int MaxEntries = 20_000;

    private readonly ConcurrentDictionary<string, Cached> _entries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _pictures = new(StringComparer.Ordinal);
    // By sub; only touched under _gate.
    private readonly Dictionary<string, Photo> _photos = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private int _photoBytes;

    public int PhotoBytes
    {
        get
        {
            lock (_gate)
            {
                return _photoBytes;
            }
        }
    }

    public Cached? Get(string token) => Live(Key(token));

    public Cached Put(string token, DateTimeOffset expires, OidcUserInfoResult result)
    {
        var key = Key(token);
        var person = result.Claims["sub"]!.GetValue<string>();
        lock (_gate)
        {
            if (Live(key) is { } current)
            {
                return current;
            }

            Prune();
            if (_entries.Count >= MaxEntries && _entries.MinBy(pair => pair.Value.ExpiresAt) is { Key: { } oldest })
            {
                Remove(oldest);
            }

            var entry = new Cached((JsonObject)result.Claims.DeepClone(), Keep(person, result.PhotoDataUrl, expires) ? person : null, expires);
            _entries[key] = entry;
            return entry;
        }
    }

    /// <summary>The photo an entry came with, while it's still kept.</summary>
    public Photo? PhotoFor(Cached entry)
    {
        lock (_gate)
        {
            return entry.PhotoOf is { } person && _photos.TryGetValue(person, out var photo) && photo.ExpiresAt > time.GetUtcNow() ? photo : null;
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

        Remove(key);
        return null;
    }

    private void Prune()
    {
        var now = time.GetUtcNow();
        foreach (var (key, entry) in _entries)
        {
            if (entry.ExpiresAt <= now)
            {
                Remove(key);
            }
        }

        foreach (var (person, photo) in _photos)
        {
            if (photo.ExpiresAt <= now)
            {
                Drop(person);
            }
        }
    }

    // Under _gate. The newest read replaces the person's photo; over the bound, the soonest to expire go.
    private bool Keep(string person, string? dataUrl, DateTimeOffset expires)
    {
        if (dataUrl is null || !ShipAuthentication.TryParseDataUrl(dataUrl, out var type, out var bytes) ||
            type is not ("image/jpeg" or "image/png" or "image/gif") || bytes.Length > MaxPhotoBytes)
        {
            return false;
        }

        if (_photos.TryGetValue(person, out var older))
        {
            expires = older.ExpiresAt > expires ? older.ExpiresAt : expires;
            Drop(person);
        }

        while (_photoBytes + bytes.Length > MaxPhotoBytes)
        {
            Drop(_photos.MinBy(pair => pair.Value.ExpiresAt).Key);
        }

        _photos.Add(person, new Photo(type, bytes, expires));
        _photoBytes += bytes.Length;
        return true;
    }

    private void Drop(string person)
    {
        if (_photos.Remove(person, out var photo))
        {
            _photoBytes -= photo.Bytes.Length;
        }
    }

    // Under the lock, and from the entry actually removed: a picture address may have been added since it was read.
    private void Remove(string key)
    {
        lock (_gate)
        {
            if (_entries.TryRemove(key, out var removed) && removed.PictureKey is { } picture)
            {
                _pictures.TryRemove(picture, out _);
            }
        }
    }

    private static string Key(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
