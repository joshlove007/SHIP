using System.Net;
using System.Net.Sockets;
using Ship.Core.Network;

namespace Ship.Core.AppTiles;

/// <summary>
/// Where an app tile may point. Tiles are links people open in their own browser, so the rule is about not sending them to
/// a plain http page on the internet, nor at the device they open it on: https anywhere but localhost or loopback, and plain
/// http only to a home or office address (a private IP address, or a name that only works at home such as <c>nas.local</c>
/// or <c>jellyfin</c>), and only when the admin turned that on. Links never carry a username or password, and are always
/// handed to the browser in .NET's own canonical form, so what the browser opens is what was checked.
/// </summary>
public static class AppTileUrl
{
    public const int MaxLength = 500;

    // Names that only resolve at home. A single label (http://jellyfin:8096) counts too.
    private static readonly string[] LocalSuffixes = [".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain"];

    /// <summary>The link as a URI, when it's an absolute http(s) address with a host and no user name; otherwise null.</summary>
    public static Uri? Parse(string? url) => Parse(url, MaxLength);

    /// <summary>The same, for a link that may be longer than a tile's (at most <paramref name="maxLength"/> characters).</summary>
    public static Uri? Parse(string? url, int maxLength)
    {
        if (url?.Trim() is not { Length: > 0 } text || text.Length > maxLength ||
            text.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\') ||
            !Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            !text.StartsWith(uri.Scheme + "://", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo) || HasAtInAuthority(text) || !HasIdnHost(uri))
        {
            return null;
        }

        return uri;
    }

    // Some hosts Uri accepts (a zero-width joiner, "⒈") have no IDN form, and reading it later would throw. An IPv6 zone
    // (https://[::1%11]/) means nothing in a link, and the address the browser gets drops it, so it could hide loopback.
    private static bool HasIdnHost(Uri uri)
    {
        try
        {
            return !string.IsNullOrEmpty(uri.IdnHost) && !uri.IdnHost.Contains('%', StringComparison.Ordinal);
        }
        catch (UriFormatException)
        {
            return false;
        }
    }

    /// <summary>What's wrong with a tile's link, or null when it may be used.</summary>
    public static string? Problem(string? url, bool allowPrivateNetwork)
    {
        if (Parse(url) is not { } uri)
        {
            return "Enter the app's address, for example https://jellyfin.example.com.";
        }

        if (IsLoopback(uri))
        {
            return "This address points at the device the link is opened on, not at the app. Use the app's own address.";
        }

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            return null;
        }

        if (!IsHomeAddress(uri))
        {
            return "Use an https address. Plain http is only allowed for an app on your home network.";
        }

        return allowPrivateNetwork
            ? null
            : "This is a plain http address. Turn on \"Allow plain http on the home network\" to use it.";
    }

    /// <summary>The link as the browser gets it, or null when it isn't one.</summary>
    public static string? ForBrowser(string? url, bool allowPrivateNetwork) =>
        Problem(url, allowPrivateNetwork) is null ? Parse(url)!.AbsoluteUri : null;

    /// <summary>
    /// Whether the address is on a home or office network: a private IPv4 address (RFC 1918, or 100.64.0.0/10 as Tailscale
    /// uses), an IPv6 unique local address, or a name that only resolves there. Loopback and link-local never count.
    /// </summary>
    public static bool IsHomeAddress(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var host = uri.IdnHost.Trim('[', ']');
        if (IPAddress.TryParse(host, out var literal))
        {
            return IsPrivateAddress(literal, sharedAddressSpace: true);
        }

        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            NetworkRanges.LooksLikeIPv4(host))
        {
            return false;
        }

        return !host.Contains('.', StringComparison.Ordinal) ||
               LocalSuffixes.Any(suffix => host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Whether the address is a private IP address written as such: RFC 1918 IPv4 or an IPv6 unique local address. Names,
    /// loopback, link-local and 100.64.0.0/10 never count.
    /// </summary>
    public static bool IsPrivateIPLiteral(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var literal) && IsPrivateAddress(literal, sharedAddressSpace: false);
    }

    /// <summary>
    /// localhost, *.localhost, a loopback address or the unspecified address (0.0.0.0, ::), which some browsers also send to
    /// the device itself: wherever the link is opened, it would point at that device. A trailing dot, which browsers drop,
    /// doesn't hide one.
    /// </summary>
    public static bool IsLoopback(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var host = uri.IdnHost.Trim('[', ']').TrimEnd('.');
        if (IPAddress.TryParse(host, out var literal))
        {
            var address = NetworkRanges.Normalize(literal);
            return IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPrivateAddress(IPAddress address, bool sharedAddressSpace)
    {
        address = NetworkRanges.Normalize(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return address.GetAddressBytes() switch
            {
                [10, ..] or [192, 168, ..] => true,
                [172, var second, ..] when second is >= 16 and <= 31 => true,
                [100, var second, ..] when sharedAddressSpace && second is >= 64 and <= 127 => true,
                _ => false,
            };
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6 && (address.GetAddressBytes()[0] & 0xfe) == 0xfc;
    }

    // A user name in the address ("https://good.example@evil.example") is refused, written any way a browser might read it.
    private static bool HasAtInAuthority(string text)
    {
        var start = text.IndexOf("://", StringComparison.Ordinal) + 3;
        var end = text.IndexOfAny(['/', '?', '#'], start);
        var authority = end < 0 ? text[start..] : text[start..end];
        return authority.Contains('@', StringComparison.Ordinal);
    }
}
