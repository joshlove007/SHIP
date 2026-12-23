using System.Text.Json.Nodes;

namespace Ship.Channel;

/// <summary>Userinfo and sign-out for apps (docs/oidc-provider.md), kept apart from the sign-in operations.</summary>
public static class OidcUserInfoOperations
{
    /// <summary>
    /// <see cref="OidcUserInfoRequest"/> → <see cref="OidcUserInfoResult"/>: the claims the granted scopes give an app about a
    /// person. Refused without the proof the broker issued when it signed their ID token.
    /// </summary>
    public const string UserInfo = "oidc.userinfo";

    /// <summary>
    /// <see cref="OidcLogoutRequest"/> → <see cref="OidcLogoutResult"/>: whether an app's sign-out request has a genuine
    /// <c>id_token_hint</c> and an exactly registered destination. Anonymous, and it reads no directory.
    /// </summary>
    public const string Logout = "oidc.logout";
}

/// <param name="Subject">The person's <c>sub</c> (objectGUID).</param>
/// <param name="Proof"><see cref="OidcIdTokenResult.UserInfoProof"/>, which names the same person, app and scopes.</param>
public sealed record OidcUserInfoRequest(string ClientId, string Subject, IReadOnlyList<string> Scopes, string? Proof = null)
{
    public override string ToString() => $"{nameof(OidcUserInfoRequest)} {{ ClientId = {ClientId} }}";
}

/// <summary>The claims and the person's own photo, never another person's. A null photo means none is available.</summary>
public sealed record OidcUserInfoResult(JsonObject Claims, string? PhotoDataUrl)
{
    public override string ToString() => nameof(OidcUserInfoResult);
}

public sealed record OidcLogoutRequest(string? ClientId, string? IdTokenHint, string? PostLogoutRedirectUri)
{
    public override string ToString() => nameof(OidcLogoutRequest);
}

/// <param name="Subject">The hint's <c>sub</c>, or null without a hint.</param>
/// <param name="RedirectUri">The destination asked for, checked against the app's registration.</param>
public sealed record OidcLogoutResult(string? Subject, string? ClientId, string? RedirectUri);
