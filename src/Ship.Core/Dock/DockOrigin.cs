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

    /// <summary>Whether a host on <paramref name="hostOrigin"/> and SHIP on <paramref name="appHost"/> share a parent domain (or are the same IP address).</summary>
    /// <remarks>
    /// A heuristic, not the Public Suffix List: the last two labels of each name. The approval page uses it to warn, never to
    /// allow anything; a host on another site can't share SHIP's sign-in cookie, so SHIP would ask to sign in every time.
    /// </remarks>
    public static bool LooksSameSite(string hostOrigin, string appHost)
    {
        if (!Uri.TryCreate(hostOrigin, UriKind.Absolute, out var host) || string.IsNullOrEmpty(appHost))
        {
            return false;
        }

        var left = host.IdnHost.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        var right = appHost.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(left, out _) || IPAddress.TryParse(right, out _))
        {
            return left == right;
        }

        static string Parent(string name) => string.Join('.', name.Split('.').TakeLast(2));
        return Parent(left) == Parent(right);
    }

    private static bool IsLoopbackLiteral(Uri uri) =>
        IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
}
