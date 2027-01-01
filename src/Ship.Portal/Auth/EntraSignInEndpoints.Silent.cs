using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;
using Ship.Portal.Hosting;
using Ship.Portal.Oidc;

namespace Ship.Portal.Auth;

/// <summary>
/// "Sign people in automatically": the same code flow with <c>prompt=none</c>, before a sign-in page or prompt is shown. A
/// browser tab goes to Microsoft and back by itself. A frame stays as it is while a hidden frame inside it does that
/// (frame.js), so it never breaks or needs a click. Only a sign-in moves anyone on: whatever else happens, they get the
/// usual page, without an error. <see cref="SilentSignInMark"/> keeps it to one attempt and off after a sign-out.
/// </summary>
internal static partial class EntraSignInEndpoints
{
    /// <summary>Where the hidden frame starts.</summary>
    public const string SilentStartPath = "/auth/entra/silent";

    internal const string SilentFlowCookie = "ship.entra-silent";

    // The hidden frame's own, so it and a tab of SHIP's own never overwrite each other's flow.
    internal const string SilentFrameFlowCookie = "ship.entra-silent-frame";

    /// <summary>The <c>data-ship-silent</c> address a framed page offers frame.js.</summary>
    internal const string SilentOfferItem = "ship.silent.offer";

    // Tells the callback which of the two flows an answer is for, even without the flow's cookie.
    private const string SilentStatePrefix = "silent.";

    // On a sign-in address: it was tried, show the page.
    private const string NotAgainParameter = "auto";

    // On a card SHIP just signed in on its way there.
    private const string DirectDone = "done";

    // On the callback: it already asked for itself again.
    private const string AskedAgainParameter = "again";

    private const string FramePolicy = "frame-src 'self' https://login.microsoftonline.com; ";

    // A framed card that goes to Microsoft and back itself: "silent.direct.<surface>.<random>", so the callback knows the
    // card even when the flow's cookie didn't come back.
    private const string DirectStatePrefix = SilentStatePrefix + "direct.";

    /// <summary>
    /// Set, with when, just before a card goes to Microsoft itself; its callback clears it. Still there on a later card load, it
    /// means the card never came back (a frame the portal's CSP or Microsoft's error page stopped), so that counts as a failure.
    /// </summary>
    internal const string DirectTriedCookie = "ship.entra-direct-tried";

    /// <summary>Each card's own flow cookie, so cards loading at once don't overwrite each other's.</summary>
    internal static readonly IReadOnlyList<string> DirectFlowCookies = [.. Ship.Core.Dock.DockProtocol.SurfaceNames.All.Select(DirectFlowCookie)];

    /// <summary>
    /// Set when a card's own trip to Microsoft came back signed in, in this browser. Only that proves the card's frame can get
    /// there and back: the hidden frame is held to SHIP's own CSP, not the portal's <c>frame-src</c>, so it never sets this.
    /// </summary>
    internal const string DirectWorksCookie = "ship.entra-direct-ok";

    /// <summary>
    /// Set for 30 days when a card's trip failed (it signed nobody in, or never came back): the cards use the hidden frame. Only
    /// a later card's own sign-in clears it, never the hidden frame's. With neither this nor <see cref="DirectWorksCookie"/>, a
    /// browser may try once, so at most one card load in 30 days is lost to a frame that can't reach Microsoft.
    /// </summary>
    internal const string DirectOffCookie = "ship.entra-direct-off";

    // Until the callback clears it: the next card load, however much later, finds out that a trip never came back. (A short
    // one ran out before the next card when nobody opened one for a while, so the failure went unseen.)
    private static readonly TimeSpan DirectStartedLifetime = TimeSpan.FromDays(30);

    // A trip this recent may still be on its way (another card loading at the same time): that card asks the old way, but
    // it isn't counted as a failure yet.
    private static readonly TimeSpan DirectStillUnderWay = TimeSpan.FromSeconds(20);

    // As long as the frame's way to Microsoft is likely to stay the same (the portal's CSP, the app registration).
    private static readonly TimeSpan DirectWorksLifetime = TimeSpan.FromDays(30);

    private static readonly TimeSpan DirectOffLifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// The same address, marked so loading it doesn't sign anyone in by itself (before any #fragment, which the browser
    /// keeps to itself).
    /// </summary>
    internal static string NotByItself(string url) => QueryHelpers.AddQueryString(url, NotAgainParameter, "off");

    public static IApplicationBuilder UseShipSilentSignIn(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            var request = context.Request;
            if (HttpMethods.IsGet(request.Method) && context.User.Identity?.IsAuthenticated != true && !SilentSignInMark.Blocks(context) &&
                !request.Headers.ContainsKey("Sec-Purpose"))
            {
                if (OpenInPortal.IsTopLevelLoad(request))
                {
                    var page = request.Path.ToUriComponent() + request.QueryString.Value;
                    if (request.Path.Equals(ShipAuthentication.SignInPath, StringComparison.OrdinalIgnoreCase) && SilentTarget(page) is { } target &&
                        await BeginSilentAsync(context, target, NotByItself(page)) is { } authorize)
                    {
                        // A page that goes on, not a redirect: this load can be the end of a form post's redirects (see OnToMicrosoft).
                        await OidcSignInEndpoints.OnwardPage(authorize, "Signing in", "Checking whether you're signed in to Microsoft.").ExecuteAsync(context);
                        return;
                    }
                }
                else if (await OfferInFrameAsync(context))
                {
                    return;
                }
            }

            await next(context);
        });

    // In a frame the page shows as usual; this only says a hidden frame may try, and lets that frame reach Microsoft. A card
    // (a surface) goes to Microsoft and back itself instead, so it shows once, signed in (true: the answer is written).
    private static async Task<bool> OfferInFrameAsync(HttpContext context)
    {
        var request = context.Request;
        // A portal on another site keeps SHIP's cookies out of the frame, so it couldn't work there.
        if (!DockEndpoints.IsFramed(request, context.RequestServices.GetRequiredService<FrameAncestors>()) ||
            request.Headers["Sec-Fetch-Site"] == "cross-site")
        {
            return false;
        }

        var path = request.Path.Value ?? "/";
        var page = path.Equals(DockRoutes.LauncherPath, StringComparison.OrdinalIgnoreCase)
            ? request.Query[DockRoutes.LauncherPageParameter].ToString()
            : request.Path.ToUriComponent() + request.QueryString.Value;
        var target = DockRoutes.SurfaceOf(path) is { } surface
            ? request.Query.ContainsKey(NotAgainParameter) ? null : DockRoutes.SurfacePath(surface)
            : SilentTarget(page);
        if (target is null || !await SilentIsOnAsync(context))
        {
            return false;
        }

        if (DockRoutes.SurfaceOf(path) is { } card && await BeginDirectAsync(context, card, target) is { } authorize)
        {
            context.Response.Redirect(authorize);
            return true;
        }

        context.Items[SilentOfferItem] = $"{SilentStartPath}?returnUrl={Uri.EscapeDataString(target)}";
        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = headers.ContentSecurityPolicy.ToString()
            .Replace("default-src 'self'; ", "default-src 'self'; " + FramePolicy, StringComparison.Ordinal);
        return false;
    }

    // Where a silent sign-in from this sign-in address leads, or null when the address mustn't sign anyone in by itself: it
    // says why they're asked (an error, a session that ended, signing in again for an app), or it was tried.
    private static string? SilentTarget(string page)
    {
        var mark = page.IndexOf('?', StringComparison.Ordinal);
        if (!(mark < 0 ? page : page[..mark]).Equals(ShipAuthentication.SignInPath, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var query = QueryHelpers.ParseQuery(mark < 0 ? string.Empty : page[mark..]);
        var target = ShipAuthentication.SafeReturnUrl(query.TryGetValue("returnUrl", out var value) ? value.ToString() : null);
        return query.ContainsKey("error") || query.ContainsKey(NotAgainParameter) || OidcReauthentication.DemandIn(target) is not null
            ? null
            : target;
    }

    /// <summary>
    /// For a direct visit about to move into a portal: signed out, ask Microsoft here first, where its cookie is this tab's
    /// own. A browser may keep that cookie from a frame. True when the response was written.
    /// </summary>
    internal static async Task<bool> TrySilentFirstAsync(HttpContext context, string page)
    {
        // A prefetch mustn't touch the session. Then authenticate first, since it's what notices a session someone ended and
        // marks the browser signed out. A very long address wouldn't fit in the flow's cookie.
        if (context.Request.Headers.ContainsKey("Sec-Purpose") || page.Length > 1024 ||
            (await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme)).Succeeded ||
            SilentSignInMark.Blocks(context))
        {
            return false;
        }

        // Optional, so a slow broker mustn't hold up the move into the portal.
        using var quick = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        quick.CancelAfter(TimeSpan.FromSeconds(2));
        string? authorize;
        try
        {
            authorize = await BeginSilentAsync(context, page, page, onward: true, cancellationToken: quick.Token);
        }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        {
            return false;
        }

        if (authorize is null)
        {
            return false;
        }

        await OidcSignInEndpoints.OnwardPage(authorize, "Signing in", "Checking whether you're signed in to Microsoft.").ExecuteAsync(context);
        return true;
    }

    private static async Task<IResult> StartSilentAsync(HttpContext context, string? returnUrl)
    {
        var request = context.Request;
        var target = ShipAuthentication.SafeReturnUrl(returnUrl);
        // Only SHIP's own hidden frame: nobody else's page can start one. It leaves no "tried" mark (frame.js keeps to one a
        // minute): a browser that keeps Microsoft's cookie from frames mustn't stop a tab of SHIP's own from signing in.
        return FramePaths.IsNested(request) && request.Headers["Sec-Fetch-Site"] == "same-origin" &&
               context.User.Identity?.IsAuthenticated != true && !SilentSignInMark.Blocks(context) && OidcReauthentication.DemandIn(target) is null &&
               await BeginSilentAsync(context, target, ShipAuthentication.SignInPath, mark: false) is { } authorize
            ? Results.Redirect(authorize)
            : Results.NoContent();
    }

    // A card's own trip to Microsoft: only as the frame's load by its portal (never a script's fetch, nor the end of one of
    // SHIP's own form posts, whose redirects CSP form-action keeps to SHIP), once a minute, and not after one that signed
    // nobody in. Null when it mustn't go.
    private static async Task<string?> BeginDirectAsync(HttpContext context, string surface, string target)
    {
        var request = context.Request;
        if (request.Headers["Sec-Fetch-Mode"] != "navigate" || request.Headers["Sec-Fetch-Site"] != "same-site" || !FramePaths.IsNested(request))
        {
            return null;
        }

        var time = context.RequestServices.GetRequiredService<TimeProvider>();
        if (request.Cookies[DirectTriedCookie] is { } tried)
        {
            // An earlier trip never came back: the frame can't get there and back. The hidden frame, for 30 days.
            var started = long.TryParse(tried, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
                ? DateTimeOffset.FromUnixTimeSeconds(Math.Min(seconds, DateTimeOffset.MaxValue.ToUnixTimeSeconds() - 1))
                : DateTimeOffset.MinValue;
            if (time.GetUtcNow() - started >= DirectStillUnderWay)
            {
                DirectOff(context);
            }

            return null;
        }

        // Tried and failed (no mark and no "off" means it may try once).
        if (request.Cookies.ContainsKey(DirectOffCookie))
        {
            return null;
        }

        var services = context.RequestServices;
        var settings = await services.GetRequiredService<EntraSignInClient>().GetSettingsAsync(context.RequestAborted);
        if (settings.Value is not { Enabled: true, Silent: true, TenantId: { } tenantId, ClientId: { } clientId })
        {
            return null;
        }

        var flow = new Flow(DirectStatePrefix + surface.Replace('.', '-') + "." + Random(), Random(), ShipAuthentication.NewPortalSessionId(), target, false,
            NotByItself(target));
        DirectTried(context, DirectStartedLifetime);
        // Proved again only by this trip's own callback: a trip that never comes back leaves no mark that it works.
        context.Response.Cookies.Delete(DirectWorksCookie, DirectCookieOptions(context, null));
        context.Response.Headers.CacheControl = "no-store";
        return AuthorizeUrl(context, services.GetRequiredService<IDataProtectionProvider>(), services.GetRequiredService<IOptions<EntraSignInOptions>>().Value,
            tenantId, clientId, flow, DirectFlowCookie(surface), new() { ["prompt"] = "none" });
    }

    private static string DirectFlowCookie(string surface) => "ship.entra-direct." + surface.Replace('.', '-');

    // The card a direct attempt's state names, or null (also for any other state).
    private static string? DirectSurfaceOf(string state)
    {
        if (!state.StartsWith(DirectStatePrefix, StringComparison.Ordinal))
        {
            return null;
        }

        var rest = state.AsSpan(DirectStatePrefix.Length);
        var dot = rest.IndexOf('.');
        return dot > 0 ? DockRoutes.SurfaceOf(DockRoutes.SurfacePrefix + rest[..dot].ToString()) : null;
    }

    private static void DirectTried(HttpContext context, TimeSpan lifetime) =>
        context.Response.Cookies.Append(DirectTriedCookie,
            context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
            DirectCookieOptions(context, lifetime));

    /// <summary>A card's trip came back, whatever it brought: the attempt is over.</summary>
    private static void DirectCameBack(HttpContext context) =>
        context.Response.Cookies.Delete(DirectTriedCookie, DirectCookieOptions(context, null));

    private static CookieOptions DirectCookieOptions(HttpContext context, TimeSpan? lifetime) => new()
    {
        Path = "/",
        HttpOnly = true,
        Secure = context.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
        MaxAge = lifetime,
    };

    // A card's trip failed: the cards use the hidden frame for 30 days, or until a card's own trip comes back signed in.
    private static void DirectOff(HttpContext context)
    {
        context.Response.Cookies.Append(DirectOffCookie, "1", DirectCookieOptions(context, DirectOffLifetime));
        context.Response.Cookies.Delete(DirectWorksCookie, DirectCookieOptions(context, null));
        context.Response.Cookies.Delete(DirectTriedCookie, DirectCookieOptions(context, null));
    }

    // A card's trip that signed nobody in: back to the card as it is, which then asks with the hidden frame.
    private static IResult DirectFailed(HttpContext context, string fallback)
    {
        DirectOff(context);
        context.Response.Headers.CacheControl = "no-store";
        return Results.LocalRedirect(fallback);
    }

    // The Microsoft address for an attempt, with its flow remembered; null when the setting is off.
    private static async Task<string?> BeginSilentAsync(
        HttpContext context, string returnUrl, string fallback, bool mark = true, bool onward = false, CancellationToken? cancellationToken = null)
    {
        var services = context.RequestServices;
        var settings = await services.GetRequiredService<EntraSignInClient>().GetSettingsAsync(cancellationToken ?? context.RequestAborted);
        if (settings.Value is not { Enabled: true, Silent: true, TenantId: { } tenantId, ClientId: { } clientId })
        {
            return null;
        }

        // Kept once when the same, so a long address still fits in the flow's cookie.
        var flow = new Flow(SilentStatePrefix + Random(), Random(), ShipAuthentication.NewPortalSessionId(), returnUrl, false,
            fallback == returnUrl ? string.Empty : fallback, onward);
        if (mark)
        {
            SilentSignInMark.Try(context);
        }

        context.Response.Headers.CacheControl = "no-store";
        return AuthorizeUrl(context, services.GetRequiredService<IDataProtectionProvider>(), services.GetRequiredService<IOptions<EntraSignInOptions>>().Value,
            tenantId, clientId, flow, SilentCookieFor(context), new() { ["prompt"] = "none" });
    }

    private static string SilentCookieFor(HttpContext context) => FramePaths.IsNested(context.Request) ? SilentFrameFlowCookie : SilentFlowCookie;

    private static async Task<bool> SilentIsOnAsync(HttpContext context) =>
        (await context.RequestServices.GetRequiredService<EntraSignInClient>().GetSettingsAsync(context.RequestAborted))
            .Value is { Enabled: true, Silent: true };

    // A silent answer without its flow (cookie expired, blocked or overwritten). In a frame, some browsers hold Lax cookies
    // back right after Microsoft's cross-site redirect, so ask once more from SHIP itself before giving up.
    private static async Task<IResult> SilentWithoutFlowAsync(HttpContext context, string? directSurface)
    {
        var request = context.Request;
        if (directSurface is not null && request.Query.ContainsKey(AskedAgainParameter))
        {
            return DirectFailed(context, NotByItself(DockRoutes.SurfacePath(directSurface)));
        }

        if (!FramePaths.IsNested(request))
        {
            return Results.LocalRedirect($"{ShipAuthentication.SignInPath}?{NotAgainParameter}=off");
        }

        if (request.Query.ContainsKey(AskedAgainParameter))
        {
            return await InFrameAsync(context, null);
        }

        await AllowFramingAsync(context);
        var again = request.PathBase + CallbackPath + request.QueryString.Value + $"&{AskedAgainParameter}=1";
        // A card keeps its #fragment (its section) on the way back, which a refresh would drop.
        return directSurface is not null
            ? OidcSignInEndpoints.OnwardKeepingFragment(again, "Signing in", "Continuing your sign-in.")
            : OidcSignInEndpoints.OnwardPage(again, "Signing in", "Continuing your sign-in.");
    }

    // Turns what a clicked sign-in would answer into what a silent one does: on success or a second step the same place,
    // anything else the usual page.
    private static async Task<IResult> QuietlyAsync(HttpContext context, IResult result, string fallback, bool direct = false)
    {
        var next = (result as RedirectHttpResult)?.Url is { } url && !url.StartsWith(ShipAuthentication.SignInPath + "?error=", StringComparison.Ordinal)
            ? url
            : null;
        var page = next?.Split('?', '#')[0];
        if (direct)
        {
            // A card goes back to itself signed in, saying so for SHIP's other frames (frame.js), or as it was. A second step
            // isn't for a card's own frame: that's the card's Sign in button.
            if (page is null || DockRoutes.SurfaceOf(page) is null)
            {
                return DirectFailed(context, fallback);
            }

            // The card's own frame got to Microsoft and back: cards may keep doing so.
            context.Response.Cookies.Append(DirectWorksCookie, "1", DirectCookieOptions(context, DirectWorksLifetime));
            context.Response.Cookies.Delete(DirectOffCookie, DirectCookieOptions(context, null));
            return Results.LocalRedirect(QueryHelpers.AddQueryString(next!, NotAgainParameter, DirectDone));
        }

        return FramePaths.IsNested(context.Request) ? await InFrameAsync(context, next) : Results.LocalRedirect(next ?? fallback);
    }

    // The hidden frame's last page. frame.js reads where to go from it (empty: nowhere); it has nothing to click and no script.
    private static async Task<IResult> InFrameAsync(HttpContext context, string? next)
    {
        await AllowFramingAsync(context);
        return Results.Content(
            $"<!DOCTYPE html><html lang=\"en\" data-ship-silent-result=\"{System.Text.Encodings.Web.HtmlEncoder.Default.Encode(next ?? string.Empty)}\">" +
            "<head><meta charset=\"utf-8\" /><title>Sign in with Microsoft</title></head><body></body></html>",
            "text/html; charset=utf-8");
    }

    // The sign-in endpoints are never framed, but these two pages are the end of SHIP's own hidden frame, while the setting
    // is on.
    private static async Task AllowFramingAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers.CacheControl = "no-store";
        if (!await SilentIsOnAsync(context))
        {
            return;
        }

        headers.ContentSecurityPolicy = SecurityHeaders.BuildContentSecurityPolicy(context.RequestServices.GetRequiredService<FrameAncestors>().Origins);
        headers.Remove("X-Frame-Options");
    }
}
