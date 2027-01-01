using System.Text.Json.Nodes;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Hosting;
using Ship.Portal.Settings;

namespace Ship.Portal.Oidc;

/// <summary>
/// SHIP's OpenID Connect provider on the portal: the public discovery document and key set (JWKS), the code flow
/// (<see cref="OidcSignInEndpoints"/>), and userinfo and sign-out (<see cref="OidcUserInfoEndpoints"/>). The keys come from the broker (<see cref="OidcKeyCache"/>); the portal never holds a private key.
/// The provider is on only when the broker has an issuer and it's exactly <c>Ship__Hosting__PublicUrl</c>.
/// </summary>
internal static partial class OidcEndpoints
{
    public const string DiscoveryPath = "/.well-known/openid-configuration";
    public const string JwksPath = "/oidc/jwks";
    public const string AuthorizePath = "/oidc/authorize";
    public const string TokenPath = "/oidc/token";
    public const string UserInfoPath = "/oidc/userinfo";
    public const string EndSessionPath = "/oidc/logout";

    /// <summary>The claims SHIP's ID tokens and userinfo carry (<c>picture</c> in userinfo alone), as discovery lists them.</summary>
    public static readonly IReadOnlyList<string> Claims =
    [
        "iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid",
        "name", "given_name", "family_name", "preferred_username", "upn", "picture",
        "email", "email_verified", "groups", "_ship_groups_truncated",
        "ship_roles", "ship_pwd_expires_at", "ship_recovery_ready", "ship_mfa_enrolled",
    ];

    public static void AddShipOidc(this WebApplicationBuilder builder, PortalHostingOptions hosting)
    {
        builder.Services.AddSingleton(new OidcIssuer(hosting.PublicUrl));
        builder.Services.AddSingleton<OidcKeyCache>();
        builder.Services.AddSingleton<OidcGrants>();
        builder.Services.AddSingleton<OidcFeedTokenLimiter>();
        builder.Services.AddSingleton<SessionActivityLimiter>();
        builder.Services.AddSingleton<DirectoryFeedReadLimiter>();
        builder.Services.AddSingleton<OidcReauthentication>();
        builder.Services.AddSingleton<OidcContinue>();
        OidcBackchannelLogout.AddTo(builder.Services);
        builder.Services.AddShipOidcUserInfo();
        builder.Services.AddScoped<ISettingsPanel, OidcSettingsPanel>();
        builder.Services.AddScoped<ISettingsPanel, OidcClientsPanel>();
    }

    public static void MapShipOidc(this WebApplication app)
    {
        app.MapGet(DiscoveryPath, DiscoveryAsync);
        app.MapGet(JwksPath, JwksAsync);
        app.MapMethods(AuthorizePath, [HttpMethods.Get, HttpMethods.Post], OidcSignInEndpoints.AuthorizeAsync);
        app.MapPost(TokenPath, OidcSignInEndpoints.TokenAsync);
        app.MapShipOidcUserInfo();
        app.MapDirectoryFeed();
        app.MapSessionActivity();
    }

    /// <summary>The discovery document for <paramref name="issuer"/> (OpenID Connect Discovery 1.0 §3), as built so far.</summary>
    public static JsonObject BuildDiscovery(string issuer)
    {
        static JsonArray Strings(params IEnumerable<string> values) => new([.. values.Select(value => (JsonNode)JsonValue.Create(value))]);

        return new JsonObject
        {
            ["issuer"] = issuer,
            ["authorization_endpoint"] = issuer + AuthorizePath,
            ["token_endpoint"] = issuer + TokenPath,
            ["userinfo_endpoint"] = issuer + UserInfoPath,
            ["end_session_endpoint"] = issuer + EndSessionPath,
            ["jwks_uri"] = issuer + JwksPath,
            ["response_types_supported"] = Strings("code"),
            ["response_modes_supported"] = Strings("query"),
            ["authorization_response_iss_parameter_supported"] = true,
            ["grant_types_supported"] = Strings("authorization_code", "client_credentials"),
            ["subject_types_supported"] = Strings("public"),
            ["id_token_signing_alg_values_supported"] = Strings("RS256"),
            ["code_challenge_methods_supported"] = Strings("S256"),
            ["token_endpoint_auth_methods_supported"] = Strings("client_secret_basic", "client_secret_post"),
            // C30 §8: listed while SHIP serves it, which is whenever this document is served.
            ["scopes_supported"] = Strings("openid", "profile", "email", "groups", Ship.Channel.OidcGrantScopes.SessionActivity),
            ["ship_session_activity_endpoint"] = issuer + SessionActivityEndpoints.Path,
            ["claims_supported"] = Strings(Claims),
            ["acr_values_supported"] = Strings("mfa", "pwd"),
            // Both default to true when left out.
            ["request_parameter_supported"] = false,
            ["request_uri_parameter_supported"] = false,
            ["backchannel_logout_supported"] = true,
            ["backchannel_logout_session_supported"] = true,
        };
    }

    /// <summary>The key set (RFC 7517 §5): every published key, the current one first.</summary>
    public static JsonObject BuildJwks(OidcKeySet keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        return new JsonObject
        {
            ["keys"] = new JsonArray([.. keys.Keys.Select(key => (JsonNode)new JsonObject
            {
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["alg"] = "RS256",
                ["kid"] = key.Kid,
                ["n"] = key.N,
                ["e"] = key.E,
            })]),
        };
    }

    private static async Task<IResult> DiscoveryAsync(HttpContext context, OidcIssuer issuer, OidcKeyCache cache, ILogger<OidcKeyCache> logger) =>
        await ServeAsync(context, issuer, cache, logger, keys => BuildDiscovery(keys.Issuer), "public, max-age=300");

    private static async Task<IResult> JwksAsync(HttpContext context, OidcIssuer issuer, OidcKeyCache cache, ILogger<OidcKeyCache> logger) =>
        await ServeAsync(context, issuer, cache, logger, BuildJwks, "public, max-age=60");

    private static async Task<IResult> ServeAsync(
        HttpContext context, OidcIssuer issuer, OidcKeyCache cache, ILogger logger, Func<OidcKeySet, JsonObject> build, string cacheControl)
    {
        var headers = context.Response.Headers;
        // An answer for programs, never SHIP's HTML "not found" page.
        if (context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>() is { } statusPages)
        {
            statusPages.Enabled = false;
        }

        // Public metadata, read by apps' servers and by browsers on other sites alike (OpenID Connect Discovery §4).
        headers.AccessControlAllowOrigin = "*";
        var (keys, status) = await AgreedKeysAsync(issuer, cache, logger, context.RequestAborted);
        if (keys is null)
        {
            if (status != StatusCodes.Status503ServiceUnavailable)
            {
                return NotHere(headers);
            }

            // Never an empty key set: apps would drop the keys they have.
            headers.CacheControl = "no-store";
            headers.RetryAfter = "60";
            return Results.StatusCode(status);
        }

        headers.CacheControl = cacheControl;
        return Results.Text(build(keys).ToJsonString(), "application/json; charset=utf-8");
    }

    /// <summary>
    /// The broker's keys while the provider is on: it has an issuer and it's exactly the portal's. Otherwise no keys and the
    /// status to answer with: 404 while it's off, 503 while that can't be told. Every endpoint of the provider goes by this.
    /// </summary>
    internal static async Task<(OidcKeySet? Keys, int Status)> AgreedKeysAsync(
        OidcIssuer issuer, OidcKeyCache cache, ILogger logger, CancellationToken cancellationToken)
    {
        if (issuer.Problem is { } problem)
        {
            Report(issuer, logger, problem);
            return (null, StatusCodes.Status404NotFound);
        }

        var answer = await cache.GetAsync(cancellationToken);
        if (answer.Keys is not { } keys)
        {
            return (null, answer.Off is null ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status404NotFound);
        }

        if (!string.Equals(keys.Issuer, issuer.Value, StringComparison.Ordinal))
        {
            Report(issuer, logger, $"the broker's issuer {keys.Issuer} isn't Ship__Hosting__PublicUrl ({issuer.Value})");
            return (null, StatusCodes.Status404NotFound);
        }

        return (keys, StatusCodes.Status200OK);
    }

    // Once per reason, not once per anonymous request.
    private static void Report(OidcIssuer issuer, ILogger logger, string reason)
    {
        if (issuer.IsNewProblem(reason))
        {
            LogOff(logger, reason);
        }
    }

    private static IResult NotHere(IHeaderDictionary headers)
    {
        headers.CacheControl = "no-store";
        return Results.NotFound();
    }

    [LoggerMessage(EventId = 8441, Level = LogLevel.Warning, Message = "SHIP's OpenID Connect provider answers 404: {Reason}.")]
    private static partial void LogOff(ILogger logger, string reason);
}

/// <summary>
/// The issuer the portal publishes: <c>Ship__Hosting__PublicUrl</c>, exactly as written, when it's a valid issuer. The
/// broker's <c>OidcClients:Issuer</c> has to be the same text, or the provider stays off.
/// </summary>
internal sealed class OidcIssuer(string? publicUrl)
{
    private string? _reported;

    public string? Value { get; } = publicUrl;

    /// <summary>Why <see cref="Value"/> can't be the issuer, or null.</summary>
    public string? Problem { get; } = publicUrl is null
        ? "Ship__Hosting__PublicUrl isn't set"
        : OidcUris.IssuerProblem(publicUrl) is { } problem ? $"Ship__Hosting__PublicUrl can't be the issuer: {problem}" : null;

    /// <summary>Whether <paramref name="problem"/> is different from the last one reported.</summary>
    public bool IsNewProblem(string problem) => !string.Equals(Interlocked.Exchange(ref _reported, problem), problem, StringComparison.Ordinal);
}
