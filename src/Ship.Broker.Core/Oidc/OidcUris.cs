namespace Ship.Broker.Core.Oidc;

/// <summary>The rules for the addresses an app registers and for SHIP's issuer.</summary>
public static class OidcUris
{
    public const int MaxLength = 2000;

    /// <summary>The hosts plain http is allowed to, for setting up an app (or SHIP) on the admin's own machine.</summary>
    private static readonly string[] LoopbackHosts = ["localhost", "127.0.0.1", "[::1]"];

    /// <summary>
    /// Why <paramref name="value"/> can't be a redirect (or sign-out, or back-channel) address, or null: an absolute https
    /// address (http only to a loopback host when <paramref name="allowLoopbackHttp"/>), with no wildcard, fragment, user
    /// name or whitespace. Apps' addresses are compared exactly, so nothing here is normalized.
    /// </summary>
    public static string? Problem(string? value, bool allowLoopbackHttp)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "Enter an address.";
        }

        if (value.Length > MaxLength || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return $"Use one address of at most {MaxLength} characters, without spaces.";
        }

        if (value.Contains('*', StringComparison.Ordinal))
        {
            return "Wildcards aren't allowed: list each address exactly.";
        }

        if (value.Contains('#', StringComparison.Ordinal))
        {
            return "Leave out the fragment (the part from #).";
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Host.Length == 0 || !value.Contains("://", StringComparison.Ordinal))
        {
            return "Enter a full address, like https://app.example.com/callback.";
        }

        if (uri.UserInfo.Length > 0)
        {
            return "Leave out the user name and password.";
        }

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            return null;
        }

        return uri.Scheme == Uri.UriSchemeHttp && allowLoopbackHttp && LoopbackHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase)
            ? null
            : allowLoopbackHttp
                ? "Use https (plain http only to localhost, 127.0.0.1 or [::1] while setting an app up)."
                : "Use https.";
    }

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
