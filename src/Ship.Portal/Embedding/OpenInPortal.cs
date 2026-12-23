using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components.Endpoints;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Hosting;

namespace Ship.Portal.Embedding;

/// <summary>
/// "Always open SHIP inside" a paired portal (<c>OpenInside</c> in the Dock policy): a browser tab loading one of SHIP's
/// app pages goes to the portal's SHIP tab with that page in <c>?at=</c> instead. The target is only ever the paired origin
/// followed by its stored tab path, so it's never an open redirect. Signed-out visitors go too: the portal's sign-in may
/// use SHIP's own (<c>/oidc</c>), whose pages are never redirected, so neither side can loop.
/// </summary>
internal static class OpenInPortal
{
    /// <summary><c>?standalone=1</c> keeps SHIP by itself for the browser session; <c>0</c> ends that.</summary>
    public const string StandaloneParameter = "standalone";

    public const string StandaloneCookie = "ship-standalone";

    /// <summary>Set for a few seconds with each redirect: the same page asked for again straight away is served by SHIP.</summary>
    public const string RedirectedCookie = "ship-opened-inside";

    /// <summary>
    /// Set by a sign-in finished on SHIP: the next app page stays in SHIP. The way back from Microsoft has no SHIP Referer to
    /// say the person is here.
    /// </summary>
    public const string SignedInCookie = "ship-signed-in-here";

    private static readonly TimeSpan LoopWindow = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan SignedInWindow = TimeSpan.FromMinutes(1);

    private const int MaxPageLength = 2048;

    // Besides "/". For a portal where everything doesn't work, everything else (sign-in and its steps, passwords, setup,
    // Settings, email links, /auth, /oidc, /connect, /api, surfaces, files, health) is never redirected. Where everything
    // does, every page is but the ones FramePaths.KeptAtOwnAddress names. Nothing that isn't a Razor page ever is.
    private static readonly string[] AppAreas = ["/me", "/people", "/family", "/helpdesk", "/admin"];

    // The page goes into the portal's address (its history and logs), so only the app pages' own tabs, searches and filters
    // may come with it. Anything else (a token, code or state, ship_reauth, a link's secret, a popup's mark) stays in SHIP.
    private static readonly HashSet<string> PortableQuery = new(StringComparer.OrdinalIgnoreCase)
    {
        "q", "page", "tab", "type", "adv", "from", "to", "feature", "outcome", "actor", "object", "text", "days", "os",
        "inactive", "never", "expired", "users", "computers", "disabled", StandaloneParameter,
    };

    public static IApplicationBuilder UseShipOpenInPortal(this IApplicationBuilder app, PortalHostingOptions options)
    {
        var hosts = app.ApplicationServices.GetRequiredService<DockHosts>();
        var ancestors = app.ApplicationServices.GetRequiredService<FrameAncestors>();
        var publicUrl = Uri.TryCreate(options.PublicUrl, UriKind.Absolute, out var url) ? url : null;
        return app.Use(async (context, next) =>
        {
            if (!IsTopLevelLoad(context.Request) || KeptStandalone(context) || !IsPage(context, out var page))
            {
                await next(context);
                return;
            }

            await hosts.EnsureFreshAsync(TimeSpan.FromSeconds(2), context.RequestAborted);
            var portal = hosts.Current.FirstOrDefault(host => host.OpenInside);
            var everything = portal is not null && ancestors.FullAppOrigins.Contains(portal.Origin, StringComparer.Ordinal);
            if (!Moves(context.Request.Path.Value ?? "/", page, everything))
            {
                await next(context);
                return;
            }

            // Just signed in here: stay, this once.
            if (context.Request.Cookies.ContainsKey(SignedInCookie))
            {
                context.Response.Cookies.Delete(SignedInCookie);
                await next(context);
                return;
            }

            if (portal is null || !Applies(portal, context.Request, publicUrl, page, ancestors.Scope) ||
                (everything && await IsSignedOutPasswordChangeAsync(context)))
            {
                await next(context);
                return;
            }

            var key = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(page)))[..16];
            if (context.Request.Cookies[RedirectedCookie] == key)
            {
                context.Response.Cookies.Delete(RedirectedCookie);
                await next(context);
                return;
            }

            // Signed out with "Sign people in automatically": try here first, then come back to this page and move.
            if (await Auth.EntraSignInEndpoints.TrySilentFirstAsync(context, page))
            {
                return;
            }

            // A prefetch or prerender isn't a visit: its real load mustn't look like a loop.
            if (!context.Request.Headers.ContainsKey("Sec-Purpose"))
            {
                context.Response.Cookies.Append(RedirectedCookie, key,
                    new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, IsEssential = true, MaxAge = LoopWindow });
            }

            context.Response.Headers.CacheControl = "no-store";
            // The empty fragment stops the browser carrying the page's own #fragment over to the portal's address.
            context.Response.Redirect($"{portal.Origin}{portal.Tab}?at={Uri.EscapeDataString(page)}#");
        });
    }

    /// <summary>Marks a completed sign-in so that the page it goes on to stays in SHIP (<see cref="SignedInCookie"/>).</summary>
    public static void KeepNextLoad(HttpContext context, string returnUrl)
    {
        // Not when it's on the way elsewhere: to another app (/oidc), or a frame's popup or surface.
        if (returnUrl.StartsWith("/oidc/", StringComparison.OrdinalIgnoreCase) ||
            returnUrl.StartsWith("/auth/", StringComparison.OrdinalIgnoreCase) ||
            returnUrl.StartsWith(DockRoutes.SurfacePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        context.Response.Cookies.Append(SignedInCookie, "1",
            new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, IsEssential = true, MaxAge = SignedInWindow });
    }

    /// <summary>
    /// A browser tab loading a page. SHIP's service worker forwards those with an empty destination (but still as a
    /// navigation); frames keep theirs, and scripts can't make a navigation.
    /// </summary>
    internal static bool IsTopLevelLoad(HttpRequest request)
    {
        if (!HttpMethods.IsGet(request.Method))
        {
            return false;
        }

        var destination = request.Headers["Sec-Fetch-Dest"].ToString();
        return destination == "document" || (destination == "empty" && request.Headers["Sec-Fetch-Mode"].ToString() == "navigate");
    }

    // The escape hatch, for when the portal is down or SHIP is wanted by itself.
    private static bool KeptStandalone(HttpContext context)
    {
        switch (context.Request.Query[StandaloneParameter].ToString())
        {
            case "1":
                // No expiry: gone when the browser closes.
                context.Response.Cookies.Append(StandaloneCookie, "1", new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, IsEssential = true });
                return true;
            case "0":
                context.Response.Cookies.Delete(StandaloneCookie);
                return false;
            default:
                return context.Request.Cookies.ContainsKey(StandaloneCookie);
        }
    }

    // A SHIP page, with nothing in its address that mustn't reach the portal's.
    private static bool IsPage(HttpContext context, out string page)
    {
        var request = context.Request;
        page = request.Path.ToUriComponent() + request.QueryString.Value;
        return context.GetEndpoint()?.Metadata.GetMetadata<ComponentTypeMetadata>() is not null &&
               request.Query.Keys.All(PortableQuery.Contains) &&
               page.Length <= MaxPageLength;
    }

    // Whether the portal takes this page: never one that starts an action or only opens in SHIP's window.
    private static bool Moves(string path, string page, bool everything) => everything
        ? !FramePaths.KeptAtOwnAddress(path) && !FramePaths.RefusesHostNavigation(page, accountPages: true, fullApp: true)
        : (path == "/" || AppAreas.Any(area => path.Equals(area, StringComparison.OrdinalIgnoreCase) ||
                                               path.StartsWith(area + "/", StringComparison.OrdinalIgnoreCase))) &&
          !FramePaths.RefusesHostNavigation(page);

    // Signed out, Change password is a sign-in step (an expired password, the expiry email's link) the portal may need first.
    private static async Task<bool> IsSignedOutPasswordChangeAsync(HttpContext context) =>
        (context.Request.Path.Value ?? "/").TrimEnd('/').Equals("/password", StringComparison.OrdinalIgnoreCase) &&
        !(await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme)).Succeeded;

    private static bool Applies(DockHostGrant portal, HttpRequest request, Uri? publicUrl, string page, FrameScope scope)
    {
        var portalUri = new Uri(portal.Origin);
        // SHIP listed as its own portal would redirect to itself.
        if (IsShip(portalUri, request, publicUrl))
        {
            return false;
        }

        // The portal couldn't frame a console page it isn't allowed.
        if (FramePaths.IsConsole(page) && !(portal.AllowConsole && scope == FrameScope.All))
        {
            return false;
        }

        // A link on the portal or on SHIP means to open SHIP itself ("Open in a new tab", "Manage in SHIP"). The Referer tells:
        // Sec-Fetch-Site says same-origin for every load the service worker forwards, typed addresses too, so it only counts
        // on a load the browser sent itself.
        if (request.Headers["Sec-Fetch-Dest"].ToString() == "document" && request.Headers["Sec-Fetch-Site"].ToString() == "same-origin")
        {
            return false;
        }

        return !Uri.TryCreate(request.Headers.Referer.ToString(), UriKind.Absolute, out var from) ||
               (from.Scheme != Uri.UriSchemeHttps && from.Scheme != Uri.UriSchemeHttp) ||
               (DockOrigin.Of(from) != portal.Origin && !IsShip(from, request, publicUrl));
    }

    // By host and port: behind a proxy the scheme SHIP sees may not be the browser's.
    private static bool IsShip(Uri address, HttpRequest request, Uri? publicUrl) =>
        (string.Equals(address.Host, request.Host.Host, StringComparison.OrdinalIgnoreCase) &&
         (request.Host.Port is { } port ? address.Port == port : address.IsDefaultPort)) ||
        (publicUrl is not null && DockOrigin.Of(address) == DockOrigin.Of(publicUrl));
}
