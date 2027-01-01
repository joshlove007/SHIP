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

    /// <summary>
    /// <see cref="OidcLogoutTokenRequest"/> → <see cref="OidcLogoutTokenResult"/>: a back-channel <c>logout_token</c> (OpenID
    /// Connect Back-Channel Logout 1.0) for a registered app with a back-channel address, and that address. The broker builds
    /// every claim and the header; the portal names only the app and the session (<c>sid</c>) or person (<c>sub</c>). It can only
    /// ever sign someone out of an app, never in.
    /// </summary>
    public const string SignLogoutToken = "oidc.logouttoken.sign";

    /// <summary>
    /// <see cref="OidcAuthorizeCheckRequest"/> → <see cref="OidcAuthorizeCheckResult"/>: whether an authorization request names a
    /// registered app, one of its exact redirect URIs and scopes it may ask for, and whether its <c>id_token_hint</c> is one this
    /// provider signed for that app. Anonymous: the portal asks before it knows who's signed in.
    /// </summary>
    public const string CheckAuthorize = "oidc.authorize.check";

    /// <summary>
    /// <see cref="OidcClientAuthenticateRequest"/> → <see cref="OidcClientAuthenticateResult"/>: whether a client secret is the
    /// app's (compared with its stored hash in constant time). Anonymous: the token endpoint's client authentication.
    /// </summary>
    public const string AuthenticateClient = "oidc.clients.authenticate";

    /// <summary>
    /// <see cref="OidcFeedAuthorizeRequest"/> → <see cref="OidcFeedAuthorizeResult"/>: whether a client secret is the app's AND an admin
    /// turned the directory feed on for it (docs/directory-feed.md), and if so the broker's short-lived proof for the feed. Anonymous:
    /// the token endpoint's client credentials grant.
    /// </summary>
    public const string AuthorizeFeed = "oidc.feed.authorize";

    /// <summary>
    /// <see cref="OidcSessionActivityCheckRequest"/> → <see cref="OidcSessionActivityCheckResult"/>: whether the app's proof (from
    /// <see cref="AuthorizeFeed"/> with <see cref="OidcGrantScopes.SessionActivity"/>) is the broker's and an admin still has "Keep SHIP
    /// sign-ins alive" on for it (suite contract C30). Anonymous: the portal's session activity endpoint, once per call.
    /// </summary>
    public const string CheckSessionActivity = "oidc.session-activity.check";
}

/// <summary>Scopes of the client credentials grant.</summary>
public static class OidcGrantScopes
{
    /// <summary>The directory feed (C24).</summary>
    public const string DirectoryRead = "ship.directory.read";

    /// <summary>Using a portal keeps the SHIP sign-in alive (C30): the app may move the idle timer of sessions SHIP gave it.</summary>
    public const string SessionActivity = "ship.session.activity";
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

    /// <summary>The redirect URI isn't one the app registered exactly. Never redirected to.</summary>
    public const string InvalidRedirectUri = "oidc_invalid_redirect_uri";

    /// <summary>The scopes don't include <c>openid</c>, or ask for one the app may not have.</summary>
    public const string InvalidScope = "oidc_invalid_scope";

    /// <summary>The <c>id_token_hint</c> isn't an ID token this provider signed for this app (an expired one is fine).</summary>
    public const string InvalidHint = "oidc_invalid_hint";

    /// <summary>The client secret isn't the app's, or the app is unknown.</summary>
    public const string InvalidClient = "oidc_invalid_client";

    /// <summary>Userinfo without the broker's own proof for this person, app and scopes (forged, expired, or the broker restarted).</summary>
    public const string InvalidUserInfoProof = "oidc_invalid_userinfo_proof";

    /// <summary>The app has no back-channel sign-out address (none registered, and none SHIP can tell from a HomePort's callback).</summary>
    public const string NoBackchannel = "oidc_no_backchannel";

    /// <summary>The app's secret is right, but an admin hasn't turned the directory feed on for it.</summary>
    public const string FeedNotAllowed = "oidc_feed_not_allowed";

    /// <summary>The app's secret is right, but an admin hasn't turned "Keep SHIP sign-ins alive" on for it, or has turned it off.</summary>
    public const string SessionActivityNotAllowed = "oidc_session_activity_not_allowed";

    /// <summary>The proof isn't the broker's for this app (forged, expired, or the broker restarted).</summary>
    public const string InvalidProof = "oidc_invalid_proof";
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
/// <param name="SignedInWithin">Where a new sign-in was demanded (<c>prompt=login</c>, <c>max_age=0</c>): how many seconds ago at most the
/// session's first proof (a password, or Microsoft's own sign-in) was made, which is when the demand was made. Apart from
/// <paramref name="MaxAge"/>, which goes by the finished sign-in's time: a code entered after the demand moves that, but
/// must not make an older first proof count as new.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
/// <param name="RedirectUri">Where the code goes: refused unless it's exactly one the app registered.</param>
/// <param name="Scopes">The scopes the app asked for: <c>openid</c> and only ones it may have.</param>
/// <param name="IdTokenHint">The app's <c>id_token_hint</c>, if it sent one: the token must be this provider's for this app, and the
/// session's person must be its <c>sub</c> (suite sign-in profile §2.7).</param>
public sealed record OidcIdTokenRequest(
    SessionRequest Session,
    string ClientId,
    string RedirectUri,
    IReadOnlyList<string> Scopes,
    string Nonce,
    long? MaxAge = null,
    IReadOnlyList<string>? AcrValues = null,
    string? IdTokenHint = null,
    long? SignedInWithin = null)
{
    public const int MaxNonceLength = 256;
    public const int MaxAcrValues = 5;
    public const int MaxScopes = 10;
    public const int MaxRedirectUriLength = 2000;
    public const int MaxHintLength = 8192;

    public override string ToString() => $"{nameof(OidcIdTokenRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>A signed ID token (a compact JWS).</summary>
/// <param name="Kid">The key that signed it.</param>
/// <param name="UserInfoProof">The broker's short-lived permission to read this person's userinfo for this app and these scopes.
/// The portal keeps it with the access token and never gives it to the app.</param>
public sealed record OidcIdTokenResult(string IdToken, string Kid, DateTimeOffset ExpiresAt, string? UserInfoProof = null)
{
    public override string ToString() => $"{nameof(OidcIdTokenResult)} {{ Kid = {Kid}, ExpiresAt = {ExpiresAt:u} }}";
}

/// <summary>Payload of <see cref="OidcOperations.CheckAuthorize"/>.</summary>
public sealed record OidcAuthorizeCheckRequest(string ClientId, string RedirectUri, IReadOnlyList<string> Scopes, string? IdTokenHint = null);

/// <summary>The app an authorization request is for, as registered.</summary>
/// <param name="HintSubject">The <c>sub</c> of the request's <c>id_token_hint</c>, when it sent one that checked out.</param>
public sealed record OidcAuthorizeCheckResult(string ClientId, string Name, string? HintSubject);

/// <summary>Payload of <see cref="OidcOperations.AuthenticateClient"/>.</summary>
public sealed record OidcClientAuthenticateRequest(string ClientId, string Secret)
{
    public override string ToString() => $"{nameof(OidcClientAuthenticateRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>The app whose secret checked out.</summary>
public sealed record OidcClientAuthenticateResult(string ClientId);

/// <summary>Payload of <see cref="OidcOperations.AuthorizeFeed"/>.</summary>
/// <param name="Scope">The one scope asked for: <see cref="OidcGrantScopes.DirectoryRead"/> (also when null) or <see cref="OidcGrantScopes.SessionActivity"/>.</param>
public sealed record OidcFeedAuthorizeRequest(string ClientId, string Secret, string? Scope = null)
{
    public override string ToString() => $"{nameof(OidcFeedAuthorizeRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>An app whose secret checked out and that may read the directory feed.</summary>
/// <param name="Proof">The broker's permission to read the feed as this app, kept with the access token and never given to the app.
/// Every feed read needs it, so a portal that was taken over can't read the feed for an app that never asked.</param>
public sealed record OidcFeedAuthorizeResult(string ClientId, string Proof)
{
    public override string ToString() => $"{nameof(OidcFeedAuthorizeResult)} {{ ClientId = {ClientId} }}";
}

/// <summary>Payload of <see cref="OidcOperations.CheckSessionActivity"/>.</summary>
public sealed record OidcSessionActivityCheckRequest(string ClientId, string Proof)
{
    public override string ToString() => $"{nameof(OidcSessionActivityCheckRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>The app may keep its sessions' sign-ins alive now.</summary>
public sealed record OidcSessionActivityCheckResult(string ClientId);

/// <summary>Payload of <see cref="OidcOperations.SignLogoutToken"/>: at least one of <paramref name="Sid"/> and <paramref name="Subject"/>.</summary>
/// <param name="ClientId">
/// The app; null for the one ticked Home portal, signing out inside its own frame: then <paramref name="FramedBy"/> must be
/// the home portal's origin, and nothing is signed when <paramref name="SessionApps"/> already names it (its session's own
/// <c>sid</c> token tells it).
/// </param>
/// <param name="Sid">The SHIP session that ended, as the app's ID tokens named it (<see cref="OidcSessionIds"/>).</param>
/// <param name="Subject">The person (their objectGUID, as <c>sub</c>): alone, it signs them out of all their sessions in the app.</param>
/// <param name="FramedBy">The origin of the page that framed SHIP when the person signed out there (as its CSP named it).</param>
/// <param name="SessionApps">The apps the framed session itself signed in to.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record OidcLogoutTokenRequest(
    string? ClientId, string? Sid, string? Subject = null, string? FramedBy = null, IReadOnlyList<string>? SessionApps = null);

/// <summary>A signed <c>logout_token</c> and where to post it (https, the app's registered or HomePort's own back-channel address).</summary>
public sealed record OidcLogoutTokenResult(string LogoutToken, string Address)
{
    public override string ToString() => $"{nameof(OidcLogoutTokenResult)} {{ Address = {Address} }}";
}
