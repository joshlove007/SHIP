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
    /// Without the Public Suffix List (including private suffixes), only the same DNS name or IP address is conclusive.
    /// Different DNS names (including a trailing dot distinction) are unknown, not necessarily different sites. An absolute
    /// SHIP address also checks the scheme (schemeful sites); a bare host leaves that to the caller. The approval page uses
    /// this to warn, never to allow anything.
    /// </remarks>
    public static bool LooksSameSite(string hostOrigin, string appHost)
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

        return DnsName(left) is { } dns && dns == DnsName(right);
    }

    private static bool IsLoopbackLiteral(Uri uri) =>
        IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
}
