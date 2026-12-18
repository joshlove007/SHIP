namespace Ship.Portal.Auth;

/// <summary>
/// The portal's side of "Sign in with Microsoft" (section <c>Ship:EntraSignIn</c>). Whether it's on, and which tenant and
/// app registration to use, is broker policy; these only let the portal redeem authorization codes. None of them can
/// change Active Directory.
/// </summary>
public sealed class EntraSignInOptions
{
    public const string SectionName = "Ship:EntraSignIn";

    /// <summary>
    /// The address people use to reach SHIP, for example <c>https://passwords.example.com</c>. The redirect URI registered
    /// in Entra is this plus <c>/auth/entra/callback</c>. Empty means: taken from each request (the reverse proxy's
    /// X-Forwarded-Host and X-Forwarded-Proto), which works when the proxy passes them on.
    /// </summary>
    public string? PublicBaseUrl { get; set; }

    /// <summary>
    /// A client secret from the app registration, as a fallback for the certificate SHIP creates. Prefer
    /// <see cref="ClientSecretFile"/> (a Docker secret) so it isn't visible in the container's environment.
    /// </summary>
    public string? ClientSecret { get; set; }

    /// <summary>A file holding the client secret, for example <c>/run/secrets/ship_entra_client_secret</c>.</summary>
    public string? ClientSecretFile { get; set; }

    internal bool UsesClientSecret => !string.IsNullOrWhiteSpace(ClientSecret) || !string.IsNullOrWhiteSpace(ClientSecretFile);

    /// <summary>The configured secret, read when it's needed so a rotated secret file takes effect without a restart.</summary>
    internal string? ReadClientSecret() =>
        !string.IsNullOrWhiteSpace(ClientSecretFile) ? File.ReadAllText(ClientSecretFile).Trim()
        : string.IsNullOrWhiteSpace(ClientSecret) ? null
        : ClientSecret.Trim();

    internal string? GetPublicBaseUrl()
    {
        if (string.IsNullOrWhiteSpace(PublicBaseUrl))
        {
            return null;
        }

        if (!Uri.TryCreate(PublicBaseUrl.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException($"{SectionName}:PublicBaseUrl must be an address like https://passwords.example.com");
        }

        return uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }
}
