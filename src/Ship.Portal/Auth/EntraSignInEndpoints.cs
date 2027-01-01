using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;
using Ship.Portal.Hosting;
using Ship.Portal.Settings;

namespace Ship.Portal.Auth;

/// <summary>Errors the portal itself finds during "Sign in with Microsoft", shown on the sign-in page.</summary>
internal static class EntraPortalErrors
{
    /// <summary>The sign-in took too long, was started in another tab, or came back without the browser's cookie.</summary>
    public const string Expired = "entra_expired";

    /// <summary>The person cancelled at Microsoft or didn't consent.</summary>
    public const string Cancelled = "entra_cancelled";

    /// <summary>Microsoft reported an error, or the code couldn't be redeemed.</summary>
    public const string Failed = "entra_failed";
}

/// <summary>
/// The browser side of "Sign in with Microsoft": an OpenID Connect authorization code flow with PKCE. A form post to
/// <c>/auth/entra/start</c> sends the browser to Microsoft with a state, a nonce derived from the portal session it will
/// become, and a code challenge, all remembered in a short-lived encrypted cookie; <c>/auth/entra/callback</c> checks the state, redeems the
/// code and hands the ID token to the broker, which decides whether and as whom the person is signed in.
/// </summary>
internal static partial class EntraSignInEndpoints
{
    public const string StartPath = "/auth/entra/start";
    public const string CallbackPath = "/auth/entra/callback";

    /// <summary>The public certificate to upload to the app registration. Admins only.</summary>
    public const string CertificatePath = "/admin/settings/entra/certificate";

    public const string CertificateFileName = "ship-entra-sign-in.cer";

    internal const string FlowCookie = "ship.entra";
    private const string FlowCookiePath = "/auth/entra";
    private const string ProtectorPurpose = "Ship.Portal.EntraSignIn.v1";
    private const int MaxCodeLength = 8192;
    private static readonly TimeSpan FlowLifetime = TimeSpan.FromMinutes(10);

    public static void AddShipEntraSignIn(this WebApplicationBuilder builder, PortalHostingOptions hosting)
    {
        var keys = Path.Combine(hosting.GetDataPath(builder.Environment.ContentRootPath), "keys");
        builder.Services.Configure<EntraSignInOptions>(builder.Configuration.GetSection(EntraSignInOptions.SectionName));
        builder.Services.AddSingleton<EntraSignInClient>();
        builder.Services.AddSingleton<EntraTokenClient>();
        builder.Services.AddSingleton(services => new EntraClientCertificate(PrivateDirectory.Ensure(keys), services.GetRequiredService<TimeProvider>()));
        builder.Services.AddHttpClient(EntraTokenClient.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(15));
        // Scoped: its Create certificate asks the broker as the signed-in admin (AdminClient), within their connection.
        builder.Services.AddScoped<ISettingsPanel, EntraSettingsPanel>();
    }

    public static void MapShipEntraSignIn(this WebApplication app)
    {
        // A form post with antiforgery (Dock §12.3: a GET never changes anything, and starting writes the flow cookie, which
        // would end a sign-in under way in another window). The address alone just shows the sign-in page.
        app.MapPost(StartPath, StartAsync);
        app.MapGet(StartPath, (string? returnUrl) => Results.LocalRedirect(SignInPageFor(ShipAuthentication.SafeReturnUrl(returnUrl))));
        app.MapGet(SilentStartPath, StartSilentAsync);
        app.MapGet(CallbackPath, CallbackAsync);
        app.MapGet(CertificatePath, DownloadCertificateAsync).RequireAuthorization();
    }

    /// <summary>The redirect URI to register in Entra: the configured public address, else this site as the request reached it.</summary>
    public static string RedirectUri(HttpRequest request, EntraSignInOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);
        return (options.GetPublicBaseUrl() ?? $"{request.Scheme}://{request.Host}{request.PathBase}") + CallbackPath;
    }

    private static string SignInPageFor(string returnUrl) =>
        returnUrl == "/" ? ShipAuthentication.SignInPath : $"{ShipAuthentication.SignInPath}?returnUrl={Uri.EscapeDataString(returnUrl)}";


    private static async Task<IResult> StartAsync(
        HttpContext context,
        [FromForm] string? returnUrl,
        [FromForm] string? reauth,
        EntraSignInClient entra,
        IDataProtectionProvider protection,
        IOptions<EntraSignInOptions> options)
    {
        var target = ShipAuthentication.SafeReturnUrl(returnUrl);
        var settings = await entra.GetSettingsAsync(context.RequestAborted);
        if (settings.Value is not { Enabled: true, TenantId: { } tenantId, ClientId: { } clientId })
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(settings.ErrorCode ?? EntraErrorCodes.Disabled, target));
        }

        var flow = new Flow(Random(), Random(), ShipAuthentication.NewPortalSessionId(), target, reauth == "1");
        if (settings.Value.Silent)
        {
            // Whatever comes of this attempt, don't follow it with one of SHIP's own.
            SilentSignInMark.Try(context);
        }

        // Actions that need a recent sign-in: make Microsoft ask again, so the token's auth_time is now.
        var ask = flow.Reauthenticate ? new Dictionary<string, string?> { ["prompt"] = "login", ["max_age"] = "0" } : null;
        context.Response.Headers.CacheControl = "no-store";
        return Results.Content(
            OnToMicrosoft(AuthorizeUrl(context, protection, options.Value, tenantId, clientId, flow, FlowCookie, ask)), "text/html; charset=utf-8");
    }

    // Remembers the flow in its cookie and returns where to send the browser.
    private static string AuthorizeUrl(
        HttpContext context, IDataProtectionProvider protection, EntraSignInOptions options, string tenantId, string clientId, Flow flow,
        string cookieName, Dictionary<string, string?>? extra)
    {
        var cookie = FlowCookieOptions(context);
        cookie.MaxAge = FlowLifetime;
        context.Response.Cookies.Append(cookieName, Protector(protection).Protect(JsonSerializer.Serialize(flow), FlowLifetime), cookie);

        var query = new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["response_type"] = "code",
            ["redirect_uri"] = RedirectUri(context.Request, options),
            ["response_mode"] = "query",
            ["scope"] = EntraTokenClient.Scope,
            ["state"] = flow.State,
            ["nonce"] = EntraSignIn.NonceFor(flow.PortalSessionId),
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(flow.CodeVerifier))),
            ["code_challenge_method"] = "S256",
        };
        foreach (var (name, value) in extra ?? [])
        {
            query[name] = value;
        }

        return EntraTokenClient.AuthorizeEndpoint(tenantId) + QueryString.Create(query);
    }

    /// <summary>
    /// The answer to the form post: a page that goes on to Microsoft by itself, not a redirect. Browsers hold a redirect after
    /// a form post to the posting page's CSP form-action, which stays SHIP alone (Dock §13.3), and a page reached through
    /// Blazor's enhanced navigation even keeps an earlier page's policy. No script: a refresh, and a link in case it doesn't go.
    /// </summary>
    private static string OnToMicrosoft(string authorizeUrl)
    {
        var url = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(authorizeUrl);
        return $"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta name="color-scheme" content="light dark" />
                <meta http-equiv="refresh" content="0;url={url}" />
                <title>Sign in with Microsoft</title>
            </head>
            <body>
                <p>Taking you to Microsoft to sign in. If nothing happens, <a href="{url}">continue to Microsoft</a>.</p>
            </body>
            </html>
            """;
    }

    private static async Task<IResult> CallbackAsync(
        HttpContext context,
        EntraSignInClient entra,
        EntraTokenClient tokens,
        PasswordAttemptLimiter limiter,
        IDataProtectionProvider protection,
        IOptions<EntraSignInOptions> options,
        ILogger<EntraTokenClient> logger)
    {
        var state = context.Request.Query["state"].ToString();
        var silent = state.StartsWith(SilentStatePrefix, StringComparison.Ordinal);
        var directSurface = DirectSurfaceOf(state);
        var direct = directSurface is not null;
        var cookieName = direct ? DirectFlowCookie(directSurface!) : silent ? SilentCookieFor(context) : FlowCookie;
        var flow = ReadFlow(context, protection, cookieName);
        if (flow is null || !FixedTimeEquals(state, flow.State))
        {
            // Changes nothing: another page pointing a frame or an image here mustn't end a sign-in under way (Dock §12.3).
            if (direct && !await SilentIsOnAsync(context))
            {
                return DirectBack(context, NotByItself(DockRoutes.SurfacePath(directSurface!)));
            }

            return silent && await SilentIsOnAsync(context)
                ? await SilentWithoutFlowAsync(context, directSurface)
                : Results.LocalRedirect(ShipAuthentication.SignInPage(EntraPortalErrors.Expired, flow?.ReturnUrl ?? "/"));
        }

        // Only Microsoft's answer to this flow uses it up, whatever comes of it.
        context.Response.Cookies.Delete(cookieName, FlowCookieOptions(context));
        // The card's trip came back (only its own flow says so: an answer without it could come from any site).
        if (direct)
        {
            DirectCameBack(context);
        }
        if (flow.Fallback is { } stored)
        {
            var fallback = stored.Length > 0 ? stored : flow.ReturnUrl;
            // Signed in by a click (in another tab) since this attempt started: that account stays, and this only goes on.
            if (context.User.Identity?.IsAuthenticated == true)
            {
                return await QuietlyAsync(context, Results.LocalRedirect(flow.ReturnUrl), fallback, direct);
            }

            // A clicked sign-in waiting for its code keeps its cookie, so the code form stays good.
            if (SecondFactorSignIn.ReadPending(context) is { Silent: false })
            {
                return await QuietlyAsync(context, Results.Empty, fallback, direct);
            }

            context.Items[SilentSignInMark.SilentItem] = true;
            if (flow.Onward)
            {
                context.Items[SilentSignInMark.OnwardItem] = true;
            }

            // Signed out in another tab since this attempt started: it goes no further.
            var result = SilentSignInMark.IsSignedOut(context)
                ? Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.InvalidSession, flow.ReturnUrl))
                : await FinishFlowAsync(context, flow, entra, tokens, limiter, options.Value, logger);
            return await QuietlyAsync(context, result, fallback, direct);
        }

        return await FinishFlowAsync(context, flow, entra, tokens, limiter, options.Value, logger);
    }

    private static async Task<IResult> FinishFlowAsync(
        HttpContext context, Flow flow, EntraSignInClient entra, EntraTokenClient tokens, PasswordAttemptLimiter limiter,
        EntraSignInOptions options, ILogger logger)
    {
        var query = context.Request.Query;
        if (query["error"].ToString() is { Length: > 0 } error)
        {
            // OAuth error codes are short lowercase words; anything else isn't worth echoing into the log.
            error = error.Length <= 64 && error.All(c => char.IsAsciiLetterLower(c) || c == '_') ? error : "unrecognized error";
            // A silent attempt is often told no (login_required, interaction_required), which is nothing to warn about, but
            // the reason helps an admin who expected it to work.
            if (flow.Fallback is null)
            {
                LogMicrosoftError(logger, error);
            }
            else
            {
                var reason = MicrosoftReason().Match(query["error_description"].ToString());
                LogSilentRefused(logger, error, reason.Success ? reason.Value : "no code", FramePaths.IsNested(context.Request) ? "a frame" : "a tab");
            }

            return Results.LocalRedirect(ShipAuthentication.SignInPage(error == "access_denied" ? EntraPortalErrors.Cancelled : EntraPortalErrors.Failed, flow.ReturnUrl));
        }

        var code = query["code"].ToString();
        if (code.Length is 0 or > MaxCodeLength)
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(EntraPortalErrors.Failed, flow.ReturnUrl));
        }

        if (!limiter.TryAcquire(context.Connection.RemoteIpAddress?.ToString()))
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.Throttled, flow.ReturnUrl));
        }

        var settings = await entra.GetSettingsAsync(context.RequestAborted);
        var silent = flow.Fallback is not null;
        // A silent attempt also needs the setting still on.
        if (settings.Value is not { Enabled: true, TenantId: { } tenantId, ClientId: { } clientId } || (silent && !settings.Value.Silent))
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(settings.ErrorCode ?? EntraErrorCodes.Disabled, flow.ReturnUrl));
        }

        var idToken = await tokens.RedeemCodeAsync(tenantId, clientId, code, flow.CodeVerifier, RedirectUri(context.Request, options), context.RequestAborted);
        if (idToken is null)
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(EntraPortalErrors.Failed, flow.ReturnUrl));
        }

        var provedAt = context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        var result = await entra.SignInAsync(idToken, flow.PortalSessionId, silent, context.RequestAborted);
        if (result.Value is not { } signIn)
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(result.ErrorCode, flow.ReturnUrl));
        }

        // Someone ended the account's sessions: only a click signs it in again, so not even the second step is offered.
        if (silent && context.RequestServices.GetRequiredService<SessionActivity>().NeedsClick(signIn.Account.Sid, signIn.Account.SamAccountName))
        {
            return Results.LocalRedirect(ShipAuthentication.SignInPage(BrokerErrorCodes.InvalidSession, flow.ReturnUrl));
        }

        return await SecondFactorSignIn.FinishAsync(context, signIn, flow.PortalSessionId, flow.ReturnUrl, SignInMethods.Microsoft, provedAt);
    }

    private static async Task<IResult> DownloadCertificateAsync(HttpContext context, AdminClient admin, EntraClientCertificate certificate)
    {
        // Only admins: the certificate isn't secret, but there's no reason to hand it to anyone else.
        if ((await admin.GetCapabilitiesAsync(context.User, context.RequestAborted)).Value?.IsAdmin != true)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        // Never made here: a GET changes nothing. An admin creates it in Settings › Sign in with Microsoft.
        context.Response.Headers.CacheControl = "no-store";
        return certificate.ExportPublicCertificate() is { } bytes
            ? Results.File(bytes, "application/pkix-cert", CertificateFileName)
            : Results.NotFound();
    }

    private static Flow? ReadFlow(HttpContext context, IDataProtectionProvider protection, string cookieName)
    {
        if (context.Request.Cookies[cookieName] is not { Length: > 0 } value)
        {
            return null;
        }

        try
        {
            var flow = JsonSerializer.Deserialize<Flow>(Protector(protection).Unprotect(value));
            return flow is { State.Length: > 0, CodeVerifier.Length: > 0, PortalSessionId.Length: > 0 }
                ? flow with { ReturnUrl = ShipAuthentication.SafeReturnUrl(flow.ReturnUrl) }
                : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    private static ITimeLimitedDataProtector Protector(IDataProtectionProvider protection) =>
        protection.CreateProtector(ProtectorPurpose).ToTimeLimitedDataProtector();

    // Lax: Microsoft sends the browser back with a top-level GET, which Lax cookies come along with. Over https the cookie is
    // __Host-ship.entra, and the prefix needs Path=/ (HostCookies sets that).
    private static CookieOptions FlowCookieOptions(HttpContext context) => new()
    {
        Path = FlowCookiePath,
        HttpOnly = true,
        Secure = context.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
    };

    private static string Random() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static bool FixedTimeEquals(string actual, string expected) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(actual), Encoding.UTF8.GetBytes(expected));

    [LoggerMessage(Level = LogLevel.Warning, Message = "Microsoft returned an error instead of a sign-in: {Error}.")]
    private static partial void LogMicrosoftError(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Information, Message = "Automatic sign-in in {Where}: Microsoft didn't sign anyone in ({Error}, {Reason}).")]
    private static partial void LogSilentRefused(ILogger logger, string error, string reason, string where);

    [GeneratedRegex("AADSTS[0-9]{4,8}")]
    private static partial Regex MicrosoftReason();

    /// <summary>What the portal remembers between sending the browser to Microsoft and its return.</summary>
    /// <param name="Fallback">For a silent attempt, the page to show when it doesn't sign the person in.</param>
    /// <param name="Onward">A silent attempt on a visit that's on its way into a portal ("Always open SHIP inside").</param>
    private sealed record Flow(string State, string CodeVerifier, string PortalSessionId, string ReturnUrl, bool Reauthenticate, string? Fallback = null, bool Onward = false);
}
