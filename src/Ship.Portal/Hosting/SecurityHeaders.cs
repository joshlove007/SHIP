namespace Ship.Portal.Hosting;

internal static class SecurityHeaders
{
    /// <summary>
    /// Builds the Content-Security-Policy. Blazor Server needs inline styles (MudBlazor) and a WebSocket back to
    /// the same origin; everything else is locked to 'self'.
    /// </summary>
    internal static string BuildContentSecurityPolicy(IEnumerable<string> frameAncestors)
    {
        var ancestors = string.Join(' ', ["'self'", .. frameAncestors.Select(NormalizeOrigin)]);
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

    internal static IApplicationBuilder UseShipSecurityHeaders(this IApplicationBuilder app, PortalHostingOptions options)
    {
        var csp = BuildContentSecurityPolicy(options.FrameAncestors);
        var allowFramingElsewhere = options.FrameAncestors.Count > 0;

        return app.Use((context, next) =>
        {
            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = csp;
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
            // X-Frame-Options can't express a list of origins, so only send it when framing is limited to SHIP itself.
            if (!allowFramingElsewhere)
            {
                headers.XFrameOptions = "SAMEORIGIN";
            }

            return next(context);
        });
    }
}
