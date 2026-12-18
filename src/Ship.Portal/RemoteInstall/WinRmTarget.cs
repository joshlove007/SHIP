using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Ship.Portal.RemoteInstall;

/// <summary>Where and how to reach WinRM on a domain controller.</summary>
/// <param name="Host">A DNS name or an IP address, checked with <see cref="IsValidHost"/>.</param>
/// <param name="UseHttps">HTTPS on 5986; otherwise HTTP on 5985 with every message encrypted.</param>
/// <param name="CertificateSha256">With HTTPS, the only server certificate to accept (lowercase hex).</param>
internal sealed partial record WinRmTarget(string Host, bool UseHttps, string? CertificateSha256)
{
    public const int HttpsPort = 5986;
    public const int HttpPort = 5985;

    public int Port => UseHttps ? HttpsPort : HttpPort;

    /// <summary>The WS-Management endpoint, which goes in every message's <c>To</c> header.</summary>
    public Uri Endpoint => new UriBuilder(UseHttps ? Uri.UriSchemeHttps : Uri.UriSchemeHttp, Host, Port, "/wsman").Uri;

    /// <summary>What the DC's name looks like in the NTLM target name (<c>HTTP/dc01.example.local</c>).</summary>
    public string ServicePrincipalName => $"HTTP/{Host}";

    /// <summary>A DNS name (<c>dc01</c>, <c>dc01.example.local</c>) or an IPv4 or IPv6 address, and nothing else.</summary>
    public static bool IsValidHost(string? host)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 253)
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var address))
        {
            // Only plain literals: no scope IDs, and IPv4 written the usual way (IPAddress also accepts "1" or "0x7f.1").
            return address.AddressFamily == AddressFamily.InterNetworkV6
                ? address.ScopeId == 0 && !host.Contains('%', StringComparison.Ordinal)
                : string.Equals(address.ToString(), host, StringComparison.Ordinal);
        }

        return HostNamePattern().IsMatch(host);
    }

    [GeneratedRegex(@"^(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$", RegexOptions.CultureInvariant)]
    private static partial Regex HostNamePattern();
}
