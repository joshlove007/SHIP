using System.Net;
using Ship.Core.AppTiles;

namespace Ship.Core.Dock;

/// <summary>
/// A Dock host's origin, in the form browsers give it (<c>event.origin</c>) and the CSP's <c>frame-ancestors</c> takes: a
/// lowercase scheme and host (IDN as punycode), and a port only when it isn't the scheme's default. https, or plain http only
/// to a private or loopback IPv4 address (a home network, or a test page on the same machine); nothing after the host, no user
/// name, never a wildcard or <c>null</c>. Never an IPv6 literal: CSP host sources can't name one, so it could never frame SHIP.
/// </summary>
public static class DockOrigin
{
    public const int MaxLength = 300;

    /// <summary>The origin in its canonical form, or null when it isn't one SHIP accepts for docking.</summary>
    public static string? Parse(string? value)
    {
        var text = value?.Trim();
        if (text is null || text.Length > MaxLength || text.IndexOfAny(['?', '#', '*']) >= 0 || AppTileUrl.Parse(text, MaxLength) is not { } uri ||
            uri.AbsolutePath != "/" || uri.HostNameType is UriHostNameType.Unknown or UriHostNameType.IPv6)
        {
            return null;
        }

        // Only "https://host" or "https://host/": a path of "/." or "/%2e" also comes out as "/".
        if (text[(uri.Scheme.Length + 3)..].TrimEnd('/').Contains('/', StringComparison.Ordinal))
        {
            return null;
        }

        if (uri.Scheme == Uri.UriSchemeHttp && !AppTileUrl.IsPrivateIPLiteral(uri) && !IsLoopbackLiteral(uri))
        {
            return null;
        }

        return Of(uri);
    }

    /// <summary>The canonical origin of an absolute http(s) address (its scheme, host and port).</summary>
    public static string Of(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        return $"{uri.Scheme}://{host.ToLowerInvariant()}{(uri.IsDefaultPort ? string.Empty : $":{uri.Port}")}";
    }

    /// <summary>Whether a host on <paramref name="hostOrigin"/> and SHIP on <paramref name="appHost"/> are known to be on the same site.</summary>
    /// <remarks>
    /// Dock §13.1: both https, and DNS names with the same registrable domain by the Public Suffix List, ICANN and private
    /// sections (<see cref="PublicSuffixes"/>), so home.example.com and ship.example.com are one site while one.github.io and
    /// two.github.io aren't. Never an IP address (itself included), a single-label name, a name ending in a dot, or a name
    /// that is itself a public suffix. A list past <see cref="PublicSuffixes.OutdatedAfterDays"/> counts as not known, and
    /// then nothing is. A bare SHIP host leaves its scheme to the caller. The approval page uses this to warn and to pick
    /// what starts ticked, never to allow anything.
    /// </remarks>
    public static bool LooksSameSite(string hostOrigin, string appHost, TimeProvider? time = null) =>
        LooksSameSiteBy(hostOrigin, appHost, PublicSuffixes.Usable(time ?? TimeProvider.System));

    /// <summary>
    /// <see cref="LooksSameSite(string, string, TimeProvider?)"/> with the given list; without one (not known), never.
    /// </summary>
    public static bool LooksSameSiteBy(string hostOrigin, string appHost, PublicSuffixes.Rules? suffixes)
    {
        if (suffixes is null || string.IsNullOrEmpty(appHost) || !Uri.TryCreate(hostOrigin, UriKind.Absolute, out var host) ||
            host.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        // An absolute SHIP address must be https too (schemeful sites); anything else that parses as one isn't a bare host.
        string right;
        if (Uri.TryCreate(appHost, UriKind.Absolute, out var app) && (app.Scheme == Uri.UriSchemeHttps || app.Scheme == Uri.UriSchemeHttp))
        {
            if (app.Scheme != Uri.UriSchemeHttps)
            {
                return false;
            }

            right = app.IdnHost;
        }
        else
        {
            right = appHost;
        }

        return SiteOf(host.IdnHost, suffixes) is { } site && site == SiteOf(right, suffixes);
    }

    // The registrable domain of a DNS name with at least two labels and no trailing dot, or null (never an IP address).
    private static string? SiteOf(string name, PublicSuffixes.Rules suffixes)
    {
        if (name.EndsWith('.') || IPAddress.TryParse(name.Trim('[', ']'), out _) || Uri.CheckHostName(name) != UriHostNameType.Dns ||
            !Uri.TryCreate($"https://{name}/", UriKind.Absolute, out var uri))
        {
            return null;
        }

        var dns = uri.IdnHost.ToLowerInvariant();
        return dns.Contains('.', StringComparison.Ordinal) ? suffixes.RegistrableDomainOf(dns) : null;
    }

    private static bool IsLoopbackLiteral(Uri uri) =>
        IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
}
