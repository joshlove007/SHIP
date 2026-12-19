using System.Net;
using System.Net.Sockets;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// Which servers push messages may go to. The broker runs on a domain controller, so a push server must never be a way to
/// make it call something on the inside: loopback, link-local (cloud metadata), multicast and reserved addresses are always
/// refused, private networks only when the admin turned on <see cref="PushChannelsPolicy.AllowPrivateNetwork"/>, and plain
/// http only to a private address. Addresses are checked when the connection is made (every address a name resolves to),
/// so a name that later resolves somewhere else is caught too.
/// </summary>
public static class PushServerAddress
{
    public const int MaxLength = 300;

    /// <summary>The server address as a URI, when it's an absolute http(s) address without a user, query or fragment; otherwise null.</summary>
    public static Uri? Parse(string? url)
    {
        if (url?.Trim() is not { Length: > 0 and <= MaxLength } text ||
            !Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            string.IsNullOrEmpty(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment) || text.Contains('#', StringComparison.Ordinal) ||
            text.Any(char.IsControl))
        {
            return null;
        }

        return uri;
    }

    /// <summary>The address as the requests use it: no trailing slash, so a path can be added.</summary>
    public static string Normalize(Uri server)
    {
        ArgumentNullException.ThrowIfNull(server);
        return server.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    /// <summary>What's wrong with a server address an admin entered, or null. Names are checked again when they're used.</summary>
    public static string? Problem(string? url, bool allowPrivateNetwork)
    {
        if (Parse(url) is not { } uri)
        {
            return "Enter the server's address, for example https://ntfy.example.com.";
        }

        var https = uri.Scheme == Uri.UriSchemeHttps;
        if (!https && !allowPrivateNetwork)
        {
            return "Use an https address. Plain http is only allowed for a server on a private network, after turning that on.";
        }

        if (IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var literal))
        {
            return Classify(literal) switch
            {
                AddressClass.Refused => "SHIP never sends to this address (loopback, link-local or reserved).",
                AddressClass.Private when !allowPrivateNetwork => "This is a private address. Turn on \"Allow servers on a private network\" to use it.",
                AddressClass.Public when !https => "Plain http is only allowed for a server on a private network. Use https.",
                _ => null,
            };
        }

        if (string.Equals(uri.IdnHost, "localhost", StringComparison.OrdinalIgnoreCase) || uri.IdnHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return "SHIP never sends to this address (loopback, link-local or reserved).";
        }

        return null;
    }

    /// <summary>Whether a connection to <paramref name="address"/> is allowed, for an https request or (<paramref name="https"/> false) a plain http one.</summary>
    public static bool IsAllowed(IPAddress address, bool allowPrivateNetwork, bool https) => Classify(address) switch
    {
        AddressClass.Public => https,
        AddressClass.Private => allowPrivateNetwork,
        _ => false,
    };

    internal enum AddressClass
    {
        Public,
        Private,
        Refused,
    }

    internal static AddressClass Classify(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return ClassifyV4(address.GetAddressBytes());
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return AddressClass.Refused;
        }

        var bytes = address.GetAddressBytes();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.IPv6None) || address.IsIPv6LinkLocal || address.IsIPv6Multicast)
        {
            return AddressClass.Refused;
        }

        // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry an IPv4 address that decides.
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b && bytes.AsSpan(4, 8).IndexOfAnyExcept((byte)0) < 0)
        {
            return ClassifyV4(bytes.AsSpan(12, 4));
        }

        if (bytes[0] == 0x20 && bytes[1] == 0x02)
        {
            return ClassifyV4(bytes.AsSpan(2, 4));
        }

        // Unique local (fc00::/7) and the old site-local (fec0::/10).
        if ((bytes[0] & 0xfe) == 0xfc || address.IsIPv6SiteLocal)
        {
            return AddressClass.Private;
        }

        // Only global unicast (2000::/3) can be public. Everything else is reserved or special (the discard prefix 100::/64,
        // local-use NAT64 64:ff9b:1::/48, the old IPv4-compatible form...), and so is, inside it, the IETF block 2001::/23
        // (Teredo, benchmarking, ORCHID) and documentation (2001:db8::/32, 3fff::/20).
        if ((bytes[0] & 0xe0) != 0x20 ||
            (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] < 0x02) ||
            (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8) ||
            (bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0))
        {
            return AddressClass.Refused;
        }

        return AddressClass.Public;
    }

    private static AddressClass ClassifyV4(ReadOnlySpan<byte> b) => b switch
    {
        [0, ..] or [127, ..] or [169, 254, ..] or [>= 224, ..] => AddressClass.Refused,
        [192, 0, 0, ..] or [192, 0, 2, ..] or [198, 51, 100, ..] or [203, 0, 113, ..] or [198, 18 or 19, ..] => AddressClass.Refused,
        [10, ..] or [192, 168, ..] => AddressClass.Private,
        [172, var second, ..] when second is >= 16 and <= 31 => AddressClass.Private,
        [100, var second, ..] when second is >= 64 and <= 127 => AddressClass.Private,
        _ => AddressClass.Public,
    };
}
