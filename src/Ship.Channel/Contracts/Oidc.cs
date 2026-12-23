using System.Text.Json.Serialization;

namespace Ship.Channel;

/// <summary>
/// SHIP as an OpenID Connect provider for other apps (docs/oidc-provider.md). The signing key lives on the broker and never
/// leaves it: the portal only ever gets its public half. Broker mode only: in direct LDAP mode every operation answers <see cref="OidcErrorCodes.Unavailable"/>.
/// </summary>
public static class OidcOperations
{
    /// <summary>No payload → <see cref="OidcKeySet"/>. Anonymous: public keys only, for the portal's discovery and JWKS.</summary>
    public const string GetKeys = "oidc.keys";

    /// <summary><see cref="OidcAdminRequest"/> → <see cref="OidcKeyChangeResult"/>: announces the next signing key. An admin with a recent sign-in.</summary>
    public const string PrepareNextKey = "oidc.keys.prepare";

    /// <summary><see cref="OidcAdminRequest"/> → <see cref="OidcKeyChangeResult"/>: signs with the announced key from now on. An admin with a recent sign-in.</summary>
    public const string SwitchKey = "oidc.keys.switch";

    /// <summary>
    /// <see cref="OidcClientSecretRequest"/> → <see cref="OidcClientSecretResult"/>: a new secret for a registered app, replacing
    /// its old one. The broker makes it, stores only its SHA-256 hash, and returns it this once. An admin with a recent sign-in.
    /// </summary>
    public const string NewClientSecret = "oidc.clients.secret";

    /// <summary>
    /// <see cref="OidcIdTokenRequest"/> → <see cref="OidcIdTokenResult"/>: an ID token for the session's account and an app. The
    /// broker builds every claim and the header itself, from its own session ticket and the app's registration; the portal
    /// can't supply any.
    /// </summary>
    public const string SignIdToken = "oidc.idtoken.sign";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to the OpenID Connect provider.</summary>
public static class OidcErrorCodes
{
    /// <summary>This SHIP can't be a provider: direct LDAP mode, where no key may sign for apps.</summary>
    public const string Unavailable = "oidc_unavailable";

    /// <summary>The provider isn't set up (no <c>OidcClients:Issuer</c>), or its settings can't be used.</summary>
    public const string NotConfigured = "oidc_not_configured";

    /// <summary>The signing key can't be read or made right now (the key store or its state file refused). Nothing is signed.</summary>
    public const string KeyUnavailable = "oidc_key_unavailable";

    /// <summary>A key change that can't be made now, with why (no key announced, too early to switch, one already announced).</summary>
    public const string KeyChangeRefused = "oidc_key_change_refused";

    /// <summary>No app is registered with that client ID (or, for signing, it has no secret yet).</summary>
    public const string UnknownClient = "oidc_unknown_client";

    /// <summary>The account may not use this app, as read: not in its allowed groups.</summary>
    public const string AccessDenied = "oidc_access_denied";

    /// <summary>Whether the account may use the app couldn't be read (the directory, or its objectGUID). Never a "no".</summary>
    public const string TemporarilyUnavailable = "oidc_temporarily_unavailable";

    /// <summary>The sign-in is older than <c>max_age</c> allows: sign in again.</summary>
    public const string LoginRequired = "oidc_login_required";

    /// <summary>The app needs a second factor this session didn't prove (in time).</summary>
    public const string InteractionRequired = "oidc_interaction_required";
}

/// <summary>Where a signing key is in its life.</summary>
public enum OidcKeyStatus
{
    /// <summary>Signs every new token.</summary>
    Current,

    /// <summary>Announced: published so apps can pin it, not signing yet.</summary>
    Next,

    /// <summary>Replaced: no longer signs, still published until the tokens it signed have expired.</summary>
    Retiring,
}

/// <summary>The provider's issuer and its published signing keys, every one an RSA key for RS256.</summary>
/// <param name="Issuer">The broker's <c>OidcClients:Issuer</c>: the only issuer it signs for.</param>
/// <param name="Keys">The current key first, then any announced and retiring ones. Never empty.</param>
public sealed record OidcKeySet(string Issuer, IReadOnlyList<OidcPublicKey> Keys);

/// <summary>The public half of one signing key, as a JWK (RFC 7517) plus where it is in its life.</summary>
/// <param name="Kid">The key's RFC 7638 JWK thumbprint (SHA-256, base64url), which is also its <c>kid</c>.</param>
/// <param name="N">The RSA modulus, base64url.</param>
/// <param name="E">The RSA public exponent, base64url.</param>
/// <param name="SwitchableAt">For the announced key: from when it can become the current one.</param>
/// <param name="PublishedUntil">For a retiring key: when it leaves the key set.</param>
public sealed record OidcPublicKey(
    string Kid,
    string N,
    string E,
    OidcKeyStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? SwitchableAt = null,
    DateTimeOffset? PublishedUntil = null);

/// <summary>Payload of the admin operations that take nothing but the admin's session.</summary>
public sealed record OidcAdminRequest(SessionRequest Session);

/// <summary>What a key change did: the key it's about, and a sentence for the admin.</summary>
public sealed record OidcKeyChangeResult(OidcPublicKey Key, string Message);

/// <summary>Payload of <see cref="OidcOperations.NewClientSecret"/>.</summary>
public sealed record OidcClientSecretRequest(SessionRequest Session, string ClientId);

/// <summary>A new client secret, shown to the admin once and never again. Only its hash is stored.</summary>
public sealed record OidcClientSecretResult(string ClientId, string Secret)
{
    public override string ToString() => $"{nameof(OidcClientSecretResult)} {{ ClientId = {ClientId} }}";
}

/// <summary>
/// Payload of <see cref="OidcOperations.SignIdToken"/>: who (the session), for which app, and the request's own parameters.
/// Anything else (claims, a header, an issuer, a lifetime) is refused, never ignored: the broker decides those.
/// </summary>
/// <param name="Nonce">The app's <c>nonce</c>, copied into the token.</param>
/// <param name="MaxAge">The app's <c>max_age</c> in seconds, if it sent one.</param>
/// <param name="AcrValues">The app's <c>acr_values</c>, if it sent any (<c>mfa</c> asks for a second factor).</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record OidcIdTokenRequest(SessionRequest Session, string ClientId, string Nonce, long? MaxAge = null, IReadOnlyList<string>? AcrValues = null)
{
    public const int MaxNonceLength = 256;
    public const int MaxAcrValues = 5;

    public override string ToString() => $"{nameof(OidcIdTokenRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>A signed ID token (a compact JWS).</summary>
/// <param name="Kid">The key that signed it.</param>
public sealed record OidcIdTokenResult(string IdToken, string Kid, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(OidcIdTokenResult)} {{ Kid = {Kid}, ExpiresAt = {ExpiresAt:u} }}";
}
