using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// Which syslog servers the broker sends to. A collector on the DC itself or on the local network is normal, so loopback and
/// private addresses are fine; link-local (cloud metadata such as 169.254.169.254), multicast, broadcast and unspecified
/// addresses never are. Names are checked again, address by address, every time the broker connects.
/// </summary>
public static partial class SyslogAddress
{
    /// <summary>What's wrong with a server an admin entered, or null.</summary>
    public static string? Problem(string? host)
    {
        var text = host?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > 253)
        {
            return "Enter the syslog server's name or IP address, for example siem.example.com.";
        }

        if (IPAddress.TryParse(text.Trim('[', ']'), out var literal))
        {
            // IPAddress.TryParse also takes shorthand like "10.1" or "0x7f.1"; only the plain form means what it says.
            var plain = literal.ToString();
            if (!string.Equals(plain, text.Trim('[', ']'), StringComparison.OrdinalIgnoreCase))
            {
                return $"Write the address in full, for example {plain}.";
            }

            return IsAllowed(literal) ? null : "SHIP never sends to this address (link-local, multicast, broadcast or unspecified).";
        }

        return HostName().IsMatch(text) ? null : "Enter the syslog server's name or IP address, for example siem.example.com.";
    }

    /// <summary>Whether a connection to <paramref name="address"/> is allowed.</summary>
    public static bool IsAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            return bytes switch
            {
                [0, ..] or [169, 254, ..] or [>= 224, ..] => false,
                _ => true,
            };
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6 &&
               !address.Equals(IPAddress.IPv6None) && !address.Equals(IPAddress.IPv6Any) &&
               !address.IsIPv6LinkLocal && !address.IsIPv6Multicast;
    }

    [GeneratedRegex(@"\A(?=.{1,253}\z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();
}
