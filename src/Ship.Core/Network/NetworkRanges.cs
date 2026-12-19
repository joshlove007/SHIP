using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Ship.Core.Network;

/// <summary>
/// Strict reading of IP addresses and CIDR ranges from settings and requests. .NET's own parsers also take shorthand
/// (<c>10.1</c>, <c>167772161</c>, <c>0x7f.1</c>) and read a zero-padded octet as octal (<c>192.168.010.1</c> is 192.168.8.1),
/// so a setting could quietly mean another address than the one written; here only plain decimal dotted quads and plain
/// IPv6 text count.
/// </summary>
public static class NetworkRanges
{
    /// <summary>A range (CIDR, or a single address as /32 or /128), or null when it isn't one or doesn't start at its first address.</summary>
    public static IPNetwork? Parse(string? text)
    {
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        var slash = value.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0)
        {
            return ParseAddress(value) is { } single
                ? new IPNetwork(single, single.AddressFamily == AddressFamily.InterNetwork ? 32 : 128)
                : null;
        }

        // A range must start at its first address: 192.168.1.5/24 is more likely a typo than 192.168.1.0/24.
        if (ParseAddress(value[..slash]) is not { } first || value[(slash + 1)..] is not { Length: > 0 and <= 3 } bits || !bits.All(char.IsAsciiDigit))
        {
            return null;
        }

        var prefix = int.Parse(bits, CultureInfo.InvariantCulture);
        if (prefix > (first.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            return null;
        }

        // The address is canonical text now, so .NET's parser can't read it differently from how it was written.
        return IPNetwork.TryParse($"{first}/{prefix}", out var network) && network.BaseAddress.Equals(first) ? network : null;
    }

    /// <summary>A plain IPv4 or IPv6 address (IPv4-mapped IPv6 counts as IPv4), or null.</summary>
    public static IPAddress? ParseAddress(string? text)
    {
        var value = text?.Trim();
        return value is { Length: > 0 and <= 64 } && IsPlain(value) && IPAddress.TryParse(value, out var address) ? Normalize(address) : null;
    }

    private static IReadOnlyList<IPNetwork> PrivateNetworks => field ??=
    [
        .. new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10" }
            .Select(range => Parse(range)!.Value),
    ];

    /// <summary>
    /// Whether an address is a home or office one rather than an internet one: RFC 1918, loopback, link-local, or IPv6
    /// unique local (ULA).
    /// </summary>
    public static bool IsPrivate(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var normalized = Normalize(address);
        return PrivateNetworks.Any(network => network.Contains(normalized));
    }

    /// <summary>IPv4 addresses that arrive as IPv6 (::ffff:192.168.1.5, from a dual-stack socket) count as IPv4.</summary>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    /// <summary>Text that's only digits and dots, so it's an IPv4 address or nothing (never a host name).</summary>
    public static bool LooksLikeIPv4(string? text) => text is { Length: > 0 } && text.All(c => char.IsAsciiDigit(c) || c == '.');

    private static bool IsPlain(string value)
    {
        if (!value.Contains(':', StringComparison.Ordinal))
        {
            return IsDottedQuad(value);
        }

        // IPv6: hex groups and colons, no zone ID; an embedded IPv4 tail follows the same rules as IPv4.
        var lastColon = value.LastIndexOf(':');
        var tail = value[(lastColon + 1)..];
        return value[..lastColon].All(c => Uri.IsHexDigit(c) || c == ':') &&
               (tail.Contains('.', StringComparison.Ordinal) ? IsDottedQuad(tail) : tail.All(Uri.IsHexDigit));
    }

    private static bool IsDottedQuad(string value) => value.Split('.') is { Length: 4 } octets && octets.All(IsOctet);

    private static bool IsOctet(string octet) =>
        octet is { Length: >= 1 and <= 3 } && octet.All(char.IsAsciiDigit) && (octet.Length == 1 || octet[0] != '0') &&
        int.Parse(octet, CultureInfo.InvariantCulture) <= 255;
}
