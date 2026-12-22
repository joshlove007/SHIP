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

    /// <summary>The cookies that get the prefix: the session, the second sign-in step, the Microsoft sign-in flow and antiforgery.</summary>
    public static IReadOnlyList<string> Protected { get; } =
    [
        Auth.ShipAuthentication.SessionCookie,
        Auth.SecondFactorSignIn.PendingCookie,
        Auth.EntraSignInEndpoints.FlowCookie,
        Antiforgery,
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
    /// The request's cookies as SHIP's code reads them: in a secure request the prefixed ones under their plain names, and
    /// none of the protected ones sent without the prefix. Null when nothing changes.
    /// </summary>
    internal static IRequestCookieCollection? ForSecureRequest(IRequestCookieCollection cookies)
    {
        ArgumentNullException.ThrowIfNull(cookies);
        if (!cookies.Keys.Any(key => IsProtected(key) || key.StartsWith(Prefix, StringComparison.Ordinal)))
        {
            return null;
        }

        var kept = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in cookies)
        {
            // The prefix exactly as written: browsers only enforce its rules for that spelling, so "__host-" could be planted.
            if (key.StartsWith(Prefix, StringComparison.Ordinal) && IsProtected(key[Prefix.Length..]))
            {
                kept.TryAdd(key[Prefix.Length..], value);
            }
            else if (!IsProtected(key))
            {
                kept.TryAdd(key, value);
            }
        }

        return new Collection(kept);
    }

    /// <summary>Takes the prefix off the protected cookies of secure requests (see <see cref="ForSecureRequest"/>).</summary>
    internal static IApplicationBuilder UseShipHostCookies(this IApplicationBuilder app, PortalHostingOptions hosting) =>
        app.Use((context, next) =>
        {
            if (hosting.UsesSecureCookies(context) && ForSecureRequest(context.Request.Cookies) is { } cookies)
            {
                context.Features.Set<IRequestCookiesFeature>(new RequestCookiesFeature(cookies));
            }

            return next(context);
        });

    private sealed class Collection(Dictionary<string, string> cookies) : IRequestCookieCollection
    {
        public string? this[string key] => cookies.GetValueOrDefault(key);

        public int Count => cookies.Count;

        public ICollection<string> Keys => cookies.Keys;

        public bool ContainsKey(string key) => cookies.ContainsKey(key);

        public bool TryGetValue(string key, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value) => cookies.TryGetValue(key, out value);

        public IEnumerator<KeyValuePair<string, string>> GetEnumerator() => cookies.GetEnumerator();

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
