namespace Ship.Broker.Core.Oidc;

/// <summary>The rules for SHIP's issuer (and, later, for the addresses an app registers).</summary>
public static class OidcUris
{
    public const int MaxLength = 2000;

    /// <summary>The hosts plain http is allowed to, for trying SHIP out on the admin's own machine.</summary>
    private static readonly string[] LoopbackHosts = ["localhost", "127.0.0.1", "[::1]"];

    /// <summary>
    /// Why <paramref name="value"/> can't be SHIP's issuer, or null. Apps compare the issuer exactly, so only one way of
    /// writing it is accepted: https (http only to a loopback host), lowercase, no default port, and nothing after the host
    /// name, not even a slash.
    /// </summary>
    public static string? IssuerProblem(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxLength || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return "Enter SHIP's address, like https://ship.example.com.";
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Host.Length == 0 ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && LoopbackHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))))
        {
            return "Use SHIP's https address, like https://ship.example.com.";
        }

        return string.Equals(uri.GetLeftPart(UriPartial.Authority), value, StringComparison.Ordinal) && uri.UserInfo.Length == 0
            ? null
            : "Write it exactly as Ship__Hosting__PublicUrl: lowercase, without a default port, and with nothing after the host name (not even a slash).";
    }
}
