using Ship.Portal.Embedding;

namespace Ship.Portal.Hosting;

internal static class SecurityHeaders
{
    /// <summary>
    /// Builds the Content-Security-Policy. Blazor Server needs inline styles (MudBlazor) and a WebSocket back to
    /// the same origin; everything else is locked to 'self'.
    /// </summary>
    /// <param name="framingNone">No frame at all, not even SHIP's own (pages that must only ever open top-level).</param>
    internal static string BuildContentSecurityPolicy(IEnumerable<string> frameAncestors, bool framingNone = false)
    {
        var ancestors = framingNone ? "'none'" : string.Join(' ', ["'self'", .. frameAncestors.Select(NormalizeOrigin)]);
        return "default-src 'self'; " +
               "script-src 'self'; " +
               "style-src 'self' 'unsafe-inline'; " +
               "img-src 'self' data: blob:; " +
               "font-src 'self' data:; " +
               "connect-src 'self'; " +
               // The service worker and the bot check's worker are SHIP's own scripts; the manifest is SHIP's too.
               "worker-src 'self'; " +
               "manifest-src 'self'; " +
               "form-action 'self'; " +
               // Blazor needs <base href="/">; 'self' still stops injected markup from pointing it elsewhere.
               "base-uri 'self'; " +
               "object-src 'none'; " +
               $"frame-ancestors {ancestors}";
    }

    /// <summary>Accepts only a bare http(s) origin so configuration can't inject other CSP directives.</summary>
    internal static string NormalizeOrigin(string value)
    {
        if (!Uri.TryCreate(value?.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            uri.PathAndQuery != "/" || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException(
                $"'{value}' in {PortalHostingOptions.SectionName}:FrameAncestors must be an origin like https://homepage.example.com");
        }

        return uri.GetLeftPart(UriPartial.Authority);
    }

    /// <summary>
    /// The browser features SHIP's pages may use: none but copying to the clipboard (recovery codes, the authenticator key)
    /// and, later, passkeys, both for SHIP itself (a frame gets them only when the host's iframe <c>allow</c> grants them).
    /// </summary>
    internal const string PermissionsPolicy =
        "accelerometer=(), autoplay=(), bluetooth=(), camera=(), display-capture=(), fullscreen=(), geolocation=(), gyroscope=(), " +
        "hid=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-create=(self), publickey-credentials-get=(self), " +
        "screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=(), clipboard-read=(), clipboard-write=(self)";

    /// <summary>
    /// What a home portal's own page may load from SHIP (Cross-Origin-Resource-Policy <c>same-site</c>): the manifest and the
    /// icons it names. Everything else is <c>same-origin</c>.
    /// </summary>
    internal static bool IsSharedWithSameSite(string path) =>
        path.Equals(Ship.Core.Dock.DockProtocol.ManifestPath, StringComparison.OrdinalIgnoreCase) ||
        (path.StartsWith("/dock/", StringComparison.OrdinalIgnoreCase) && !path.StartsWith(DockRoutes.SurfacePrefix, StringComparison.OrdinalIgnoreCase)) ||
        path.Equals("/ship-logo.svg", StringComparison.OrdinalIgnoreCase) ||
        path.Equals(Settings.BrandingEndpoints.LogoPath, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/icons/", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The OpenID Connect provider's public metadata (discovery and the key set), which any site's page may read with CORS,
    /// and its profile picture, which an app's page shows from the unguessable address userinfo gave it
    /// (Cross-Origin-Resource-Policy <c>cross-origin</c>).
    /// </summary>
    internal static bool IsSharedWithEveryone(string path) =>
        path.Equals(Oidc.OidcEndpoints.DiscoveryPath, StringComparison.OrdinalIgnoreCase) ||
        path.Equals(Oidc.OidcEndpoints.JwksPath, StringComparison.OrdinalIgnoreCase) ||
        path.Equals(Oidc.OidcUserInfoEndpoints.PicturePath, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The security headers on every answer. Who may frame SHIP is read per request (<see cref="FrameAncestors"/>), so a host
    /// paired or unpaired in Settings applies at once.
    /// </summary>
    internal static IApplicationBuilder UseShipSecurityHeaders(this IApplicationBuilder app)
    {
        var ancestors = app.ApplicationServices.GetRequiredService<FrameAncestors>();
        _ = ancestors.Configured;
        var timing = app.ApplicationServices.GetRequiredService<ILoggerFactory>().CreateLogger(ShipTiming.Category);
        return app.Use(async (context, next) =>
        {
            var path = context.Request.Path.Value ?? "/";
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            long hostsWait = 0;
            // A page a portal frames needs the current list of paired hosts, or the browser refuses it. So does a host's
            // credential-free check of "/" (Dock §10: no Sec-Fetch-Dest), which ends on the sign-in button page. A
            // surface probe may also omit fetch headers and needs its own grants, not a redirect to a different CSP.
            var hostCheck = DockRoutes.SurfaceOf(path) is not null ||
                (!context.Request.Headers.ContainsKey("Sec-Fetch-Dest") &&
                 (path == "/" || path.Equals(DockRoutes.LauncherPath, StringComparison.OrdinalIgnoreCase)));
            if (hostCheck || FramePaths.IsNested(context.Request))
            {
                await ancestors.EnsureFreshAsync(context.RequestAborted);
                hostsWait = (long)System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            }

            if (timing.IsEnabled(LogLevel.Debug) && (hostCheck || FramePaths.IsNested(context.Request)) &&
                HttpMethods.IsGet(context.Request.Method) && !path.StartsWith("/_", StringComparison.Ordinal))
            {
                var page = DockRoutes.SurfaceOf(path) ?? "page";
                var waited = hostsWait;
                context.Response.OnStarting(() =>
                {
                    var milliseconds = (long)System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    var signedIn = context.User.Identity?.IsAuthenticated == true;
                    ShipTiming.FramedAnswer(timing, page, milliseconds, waited, signedIn);
                    return Task.CompletedTask;
                });
            }

            var decision = ancestors.DecideFor(context.Request);
            context.Items[typeof(FrameDecision)] = decision;
            if (FramePaths.IsNested(context.Request))
            {
                // A page that takes a password shows in a frame only for a host allowed the account and password pages, and
                // only once the frame said which host it's in (so its CSP names that host alone). Any other frame gets the
                // button that opens it in SHIP's own window; frame.js comes back here at once when the host is allowed.
                if (HttpMethods.IsGet(context.Request.Method) && ancestors.AllowsFraming && FramePaths.TakesPassword(path) &&
                    !(decision.Hinted && decision.AccountAllowed))
                {
                    var page = path + context.Request.QueryString.Value;
                    context.Response.Redirect($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}={Uri.EscapeDataString(page)}");
                    return;
                }

                // A host can point its frame anywhere, so a quick action (?do=) never opens by itself in one: the page
                // loads without it. SHIP's own palette opens them inside the live page, which never comes through here.
                if (HttpMethods.IsGet(context.Request.Method) && FramePaths.WithoutAction(context.Request) is { } plain)
                {
                    context.Response.Redirect(plain);
                    return;
                }

                // A host's deep link to an admin page it may not show, or a reload of one, would be a blank rectangle.
                if ((HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method)) &&
                    ancestors.WouldBeBlank(context.Request, decision) &&
                    FramePaths.AdminOffer(path + context.Request.QueryString.Value) is { } offer)
                {
                    context.Response.Redirect($"{DockRoutes.LauncherPath}?{DockRoutes.LauncherPageParameter}={Uri.EscapeDataString(offer)}");
                    return;
                }
            }

            var headers = context.Response.Headers;
            var csp = decision.ContentSecurityPolicy;
            // The approval page's form answers with a 303 to the host, and browsers hold redirects after a form post to
            // form-action too, so that one (already checked) origin is added there.
            if (path.StartsWith(DockRoutes.PairingPath, StringComparison.OrdinalIgnoreCase) &&
                Ship.Core.Dock.DockOrigin.Parse(context.Request.Query[Ship.Core.Dock.DockProtocol.Pairing.HostOrigin].ToString()) is { } host)
            {
                csp = csp.Replace("form-action 'self';", $"form-action 'self' {host};", StringComparison.Ordinal);
            }
            headers.ContentSecurityPolicy = csp;
            headers.XContentTypeOptions = "nosniff";
            // The offer of an admin page names it in this page's address, so its link sends no referrer at all.
            headers["Referrer-Policy"] = path.Equals(DockRoutes.LauncherPath, StringComparison.OrdinalIgnoreCase) &&
                                         FramePaths.AdminOffer(context.Request.Query[DockRoutes.LauncherPageParameter].ToString()) is not null
                ? "no-referrer"
                : "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = PermissionsPolicy;
            headers["Origin-Agent-Cluster"] = "?1";
            // Top-level pages get a browsing context group of their own (ignored inside frames). A sign-in popup opened from
            // a frame loses window.opener because of it, so it tells the frame on a BroadcastChannel (frame.js).
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = IsSharedWithEveryone(path) ? "cross-origin" : IsSharedWithSameSite(path) ? "same-site" : "same-origin";
            // X-Frame-Options can't express a list of origins, so it's only sent when framing is limited to SHIP itself
            // (or to nothing at all).
            if (csp.EndsWith("frame-ancestors 'none'", StringComparison.Ordinal))
            {
                headers.XFrameOptions = "DENY";
            }
            else if (csp.EndsWith("frame-ancestors 'self'", StringComparison.Ordinal))
            {
                headers.XFrameOptions = "SAMEORIGIN";
            }

            await next(context);
        });
    }
}
