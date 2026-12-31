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
    /// A browser's site: the same registrable domain by the Public Suffix List, ICANN and private sections
    /// (<see cref="PublicSuffixes"/>), so home.example.com and ship.example.com are one site while alice.duckdns.org and
    /// bob.duckdns.org aren't. An IP address is only the same site as itself. An absolute SHIP address also checks the scheme
    /// (schemeful sites); a bare host leaves that to the caller. The approval page uses this to warn and to pick what starts
    /// ticked, never to allow anything.
    /// </remarks>
    public static bool LooksSameSite(string hostOrigin, string appHost) => LooksSameSite(hostOrigin, appHost, PublicSuffixes.List);

    /// <summary>
    /// <see cref="LooksSameSite(string, string)"/> with the given list: names under one registrable domain count as one site
    /// (a trailing dot makes a different name, as for cookies). Without a list, only the same name does.
    /// </summary>
    public static bool LooksSameSite(string hostOrigin, string appHost, PublicSuffixes.Rules? suffixes)
    {
        if (!Uri.TryCreate(hostOrigin, UriKind.Absolute, out var host) ||
            (host.Scheme != Uri.UriSchemeHttps && host.Scheme != Uri.UriSchemeHttp) || string.IsNullOrEmpty(appHost))
        {
            return false;
        }

        var absoluteApp = Uri.TryCreate(appHost, UriKind.Absolute, out var app) &&
            (app.Scheme == Uri.UriSchemeHttps || app.Scheme == Uri.UriSchemeHttp);
        if (absoluteApp && host.Scheme != app!.Scheme)
        {
            return false;
        }

        var right = absoluteApp ? app!.IdnHost : appHost;
        var left = host.IdnHost;
        if (IPAddress.TryParse(left.Trim('[', ']'), out var leftIp) ||
            IPAddress.TryParse(right.Trim('[', ']'), out _))
        {
            return leftIp is not null && IPAddress.TryParse(right.Trim('[', ']'), out var rightIp) && leftIp.Equals(rightIp);
        }

        static string? DnsName(string name)
        {
            if (Uri.CheckHostName(name) != UriHostNameType.Dns ||
                !Uri.TryCreate($"https://{name}/", UriKind.Absolute, out var uri))
            {
                return null;
            }

            return uri.IdnHost.ToLowerInvariant();
        }

        if (DnsName(left) is not { } leftName || DnsName(right) is not { } rightName)
        {
            return false;
        }

        // A trailing dot is a different name to the browser ("example.com." is not "example.com").
        if (leftName == rightName)
        {
            return true;
        }

        return suffixes is not null && leftName.EndsWith('.') == rightName.EndsWith('.') &&
            suffixes.RegistrableDomainOf(leftName) is { } site && site == suffixes.RegistrableDomainOf(rightName);
    }

    private static bool IsLoopbackLiteral(Uri uri) =>
        IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
}
