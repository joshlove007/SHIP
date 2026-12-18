using System.Net;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminPolicy.AllowedNetworks"/>: address ranges (CIDR, IPv4 or IPv6; a single address counts as one) the console
/// and Settings may be used from, checked against the client address the portal reports with each admin request.
/// </summary>
public static class AdminNetworks
{
    /// <summary>A range as written in the policy, or null when it isn't one (a range must start at its first address).</summary>
    public static IPNetwork? Parse(string? text)
    {
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        if (!value.Contains('/', StringComparison.Ordinal))
        {
            return IPAddress.TryParse(value, out var single) && IsPlainAddress(value)
                ? new IPNetwork(Normalize(single), single.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork || single.IsIPv4MappedToIPv6 ? 32 : 128)
                : null;
        }

        var slash = value.IndexOf('/', StringComparison.Ordinal);
        var start = value[..slash];
        // A range must start at its first address: 192.168.1.5/24 is more likely a typo than 192.168.1.0/24.
        return IsPlainAddress(start) && IPAddress.TryParse(start, out var first) &&
               value[(slash + 1)..] is { Length: > 0 and <= 3 } bits && bits.All(char.IsAsciiDigit) &&
               IPNetwork.TryParse(value, out var network) && network.BaseAddress.Equals(first)
            ? network
            : null;
    }

    /// <summary>
    /// Whether <paramref name="address"/> (as the portal reported it) may use the console: always when no ranges are set, and
    /// otherwise only when it's a valid address inside one of them. A missing or unreadable address is outside.
    /// </summary>
    public static bool Allows(IReadOnlyList<string> ranges, string? address)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        if (ranges.Count == 0)
        {
            return true;
        }

        return ParseAddress(address) is { } client && ranges.Select(Parse).Any(network => network is { } allowed && allowed.Contains(client));
    }

    /// <summary>A client address as the portal sends it, or null when it isn't a plain IPv4 or IPv6 address.</summary>
    public static IPAddress? ParseAddress(string? text)
    {
        var value = text?.Trim();
        return value is { Length: > 0 and <= 64 } && IsPlainAddress(value) && IPAddress.TryParse(value, out var address) ? Normalize(address) : null;
    }

    /// <summary>IPv4 addresses that arrive as IPv6 (::ffff:192.168.1.5, from a dual-stack socket) count as IPv4.</summary>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    // IPAddress.TryParse also takes shorthand like "10.1" or "167772161", and reads "010" as octal; only dotted quads of plain
    // decimal octets (0 to 255, no leading zeros) and IPv6 text count here.
    private static bool IsPlainAddress(string value) =>
        value.Contains(':', StringComparison.Ordinal) || (value.Split('.') is { Length: 4 } octets && octets.All(IsOctet));

    private static bool IsOctet(string octet) =>
        octet is { Length: >= 1 and <= 3 } && octet.All(char.IsAsciiDigit) && (octet.Length == 1 || octet[0] != '0') && int.Parse(octet, System.Globalization.CultureInfo.InvariantCulture) <= 255;
}
