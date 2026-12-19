using System.Net;
using Ship.Core.Network;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminPolicy.AllowedNetworks"/>: address ranges (CIDR, IPv4 or IPv6; a single address counts as one) the console
/// and Settings may be used from, checked against the client address the portal reports with each admin request. Ranges and
/// addresses are read strictly (<see cref="NetworkRanges"/>).
/// </summary>
public static class AdminNetworks
{
    /// <summary>A range as written in the policy, or null when it isn't one (a range must start at its first address).</summary>
    public static IPNetwork? Parse(string? text) => NetworkRanges.Parse(text);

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
    public static IPAddress? ParseAddress(string? text) => NetworkRanges.ParseAddress(text);
}