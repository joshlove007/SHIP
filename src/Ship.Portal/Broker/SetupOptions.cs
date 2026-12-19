using System.Net;

namespace Ship.Portal.Broker;

/// <summary>The <c>Ship:Setup</c> settings.</summary>
internal sealed class SetupOptions
{
    public const string SectionName = "Ship:Setup";

    public SetupCodeRequirement RequireCode { get; set; } = SetupCodeRequirement.Auto;

    /// <summary>
    /// Extra host names setup may skip its code on (<c>Ship__Setup__TrustedHosts__0</c>), besides IP addresses, localhost,
    /// <c>Ship__Hosting__PublicUrl</c>'s host and the <c>HostRedirects</c> hosts. Any other name could be an attacker's,
    /// pointed at this portal's LAN address (DNS rebinding) so a browser on the LAN opens setup for them.
    /// </summary>
    public IList<string> TrustedHosts { get; } = [];

    /// <summary>Whether the request's host is one setup may skip its code on: an IP address, localhost, or a configured name.</summary>
    public bool IsTrustedHost(string? host)
    {
        var name = host?.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        // A literal address can't be rebound to another server, and neither can localhost.
        return IPAddress.TryParse(name.Trim('[', ']'), out _) ||
               string.Equals(name, "localhost", StringComparison.OrdinalIgnoreCase) ||
               TrustedHosts.Any(trusted => string.Equals(trusted?.Trim().TrimEnd('.'), name, StringComparison.OrdinalIgnoreCase));
    }
}