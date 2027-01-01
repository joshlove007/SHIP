using Microsoft.AspNetCore.Http.Features;

namespace Ship.Portal.Hosting;

/// <summary>
/// The session and sign-in cookies get the <c>__Host-</c> prefix whenever SHIP's cookies are Secure (https, or the https
/// <see cref="PortalHostingOptions.PublicUrl"/>'s host behind the proxy). The browser then accepts them only from this exact
/// host, Secure, with Path=/ and no Domain, so another site under the same domain (an app at homeport.example.com) can't
/// plant one for SHIP ("cookie tossing"). Over plain http (the dev harness, the LAN address while the proxy is down) the
/// browser wouldn't accept the prefix, so they keep their plain names.
/// <para>
/// SHIP's code only ever uses the plain names: the cookie policy adds the prefix to what's set or deleted, and requests have
/// it taken off before anything reads them. In a secure request a cookie under a plain name is ignored, as it can only be
/// an old one or a planted one.
/// </para>
/// </summary>
internal static class HostCookies
{
    public const string Prefix = "__Host-";

    /// <summary>The antiforgery cookie's plain name (ASP.NET Core's default name changes with the app name).</summary>
    public const string Antiforgery = "ship.antiforgery";

    /// <summary>
    /// The cookies that get the prefix: the session, the second sign-in step, the Microsoft sign-in flow, antiforgery, and the
    /// host a docked frame says it's in (frame.js sets that one itself, prefixed over https).
    /// </summary>
    public static IReadOnlyList<string> Protected { get; } =
    [
        Auth.ShipAuthentication.SessionCookie,
        Auth.SecondFactorSignIn.PendingCookie,
        Auth.EntraSignInEndpoints.FlowCookie,
        Auth.EntraSignInEndpoints.SilentFlowCookie,
        Auth.EntraSignInEndpoints.SilentFrameFlowCookie,
        .. Auth.EntraSignInEndpoints.DirectFlowCookies,
        Auth.EntraSignInEndpoints.DirectTriedCookie,
        Auth.EntraSignInEndpoints.DirectWorksCookie,
        Auth.EntraSignInEndpoints.DirectOffCookie,
        Antiforgery,
        Embedding.FrameAncestors.HostHintCookie,
        Auth.SessionChains.CookieName,
    ];

    /// <summary>
    /// Whether <paramref name="name"/> (without the prefix) is one of <see cref="Protected"/>, or a chunk of the session cookie
    /// (<c>ship.sessionC1</c>, ... when it grows past what one cookie holds).
    /// </summary>
    public static bool IsProtected(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (var cookie in Protected)
        {
            if (name.Equals(cookie, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        var session = Auth.ShipAuthentication.SessionCookie + "C";
        if (name.Length <= session.Length || !name.StartsWith(session, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var c in name.AsSpan(session.Length))
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// For a cookie being set or deleted: Secure when <paramref name="secure"/>, and then for a protected one the prefixed name
    /// with Path=/ and no Domain, as the browser requires. Anything else keeps its name.
    /// </summary>
    public static string Apply(string name, CookieOptions options, bool secure)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Secure |= secure;
        if (!secure || !IsProtected(name))
        {
            return name;
        }

        options.Path = "/";
        options.Domain = null;
        return Prefix + name;
    }

    /// <summary>
    /// A secure request's Cookie header as SHIP's code reads it: the prefixed protected cookies under their plain names, and
    /// none sent any other way (a plain name, or the prefix spelled differently, which only browsers that enforce its rules
    /// for every spelling would refuse to let another site set). Works on the header as the browser sent it, before
    /// ASP.NET Core merges names that differ only in case. Null when nothing changes.
    /// </summary>
    internal static string? ForSecureRequest(string cookieHeader)
    {
        ArgumentNullException.ThrowIfNull(cookieHeader);
        var kept = new List<string>();
        var mapped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var changed = false;
        foreach (var part in cookieHeader.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = part.IndexOf('=', StringComparison.Ordinal);
            var name = (equals < 0 ? part : part[..equals]).Trim();
            var prefixed = name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);
            var plain = prefixed ? name[Prefix.Length..] : name;
            if (!IsProtected(plain))
            {
                kept.Add(part);
                continue;
            }

            changed = true;
            if (prefixed && name.StartsWith(Prefix, StringComparison.Ordinal) && equals > 0 && mapped.Add(plain))
            {
                kept.Add(plain + part[equals..]);
            }
        }

        return changed ? string.Join("; ", kept) : null;
    }

    /// <summary>Takes the prefix off the protected cookies of secure requests (see <see cref="ForSecureRequest"/>).</summary>
    internal static IApplicationBuilder UseShipHostCookies(this IApplicationBuilder app, PortalHostingOptions hosting) =>
        app.Use((context, next) =>
        {
            var headers = context.Request.Headers;
            if (headers.Cookie.Count > 0 && hosting.UsesSecureCookies(context) &&
                ForSecureRequest(string.Join("; ", headers.Cookie.Where(value => !string.IsNullOrEmpty(value)))) is { } cookies)
            {
                headers.Cookie = cookies;
                context.Features.Set<IRequestCookiesFeature>(new RequestCookiesFeature(context.Features));
            }

            return next(context);
        });
}
