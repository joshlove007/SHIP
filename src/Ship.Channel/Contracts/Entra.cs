using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Channel;

/// <summary>
/// Sign in with Microsoft Entra ID. The portal runs the browser side of the OpenID Connect flow and hands the ID token to
/// the broker, which checks it against the tenant's published keys itself and decides which AD account it belongs to.
/// </summary>
public static class EntraOperations
{
    /// <summary>No payload → <see cref="EntraSignInSettings"/>. Anonymous.</summary>
    public const string GetSettings = "auth.entra.settings";

    /// <summary><see cref="EntraSignInRequest"/> → <see cref="SignInResult"/>. Anonymous; the ID token is the proof.</summary>
    public const string SignIn = "auth.entra";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to Entra sign-in. Generic ones (invalid request, throttled) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class EntraErrorCodes
{
    /// <summary>Entra sign-in is turned off (or not fully configured) on the broker.</summary>
    public const string Disabled = "entra_disabled";

    /// <summary>The ID token didn't pass the broker's checks (signature, tenant, audience, lifetime, nonce, reuse).</summary>
    public const string InvalidToken = "entra_invalid_token";

    /// <summary>The Microsoft account isn't linked to an AD account that may sign in here.</summary>
    public const string NoAccount = "entra_no_account";

    /// <summary>The broker policy requires multifactor authentication and the token doesn't show it.</summary>
    public const string MfaRequired = "entra_mfa_required";

    /// <summary>The broker couldn't fetch the tenant's signing keys from Microsoft.</summary>
    public const string KeysUnavailable = "entra_keys_unavailable";
}

/// <summary>Whether Entra sign-in is offered, and the app registration the portal should send people to.</summary>
/// <param name="TenantId">The directory (tenant) ID; null when disabled.</param>
/// <param name="ClientId">The application (client) ID of the app registration; null when disabled.</param>
/// <param name="Silent">Try Microsoft without asking before showing a sign-in page (false from an older broker).</param>
public sealed record EntraSignInSettings(bool Enabled, string? TenantId, string? ClientId, bool Silent = false);

/// <summary>
/// Payload of <see cref="EntraOperations.SignIn"/>: the raw ID token from Microsoft's token endpoint, the nonce the portal
/// asked for, and the portal session the ticket will belong to. Apart from <paramref name="Enrolled"/> (see
/// <see cref="RememberedEnrollments"/>; it can only refuse) and <paramref name="Silent"/> (made without a click, so a
/// refusal doesn't count against the account's sign-in throttle), the broker reads nothing else from the portal.
/// </summary>
public sealed record EntraSignInRequest(string IdToken, string Nonce, string PortalSessionId, RememberedEnrollments? Enrolled = null, bool Silent = false)
{
    // Records print every property by default; the token must never reach a log line.
    public override string ToString() => nameof(EntraSignInRequest);
}

/// <summary>Names and values both sides of Entra sign-in agree on.</summary>
public static class EntraSignIn
{
    /// <summary>Microsoft Entra ID's sign-in host (the global cloud).</summary>
    public const string Authority = "https://login.microsoftonline.com";

    /// <summary>The auth method recorded in session tickets for Entra sign-ins.</summary>
    public const string Method = "entra";

    /// <summary>The issuer of v2.0 ID tokens for <paramref name="tenantId"/>.</summary>
    public static string Issuer(string tenantId) => $"{Authority}/{tenantId}/v2.0";

    /// <summary>
    /// The nonce for a sign-in that will become portal session <paramref name="portalSessionId"/>. Derived from the session
    /// id so an ID token only works for the browser session that asked for it: the broker recomputes it, and the session
    /// id never appears in the token or the URL.
    /// </summary>
    public static string NonceFor(string portalSessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes("ship-entra-nonce:" + portalSessionId)));
    }
}
