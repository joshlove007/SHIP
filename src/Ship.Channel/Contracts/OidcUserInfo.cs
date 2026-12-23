using System.Text.Json.Nodes;

namespace Ship.Channel;

/// <summary>The portal's subject-bound userinfo and logout checks (the portal verifies the opaque token).</summary>
public static class OidcUserInfoOperations
{
    public const string UserInfo = "oidc.userinfo";
    public const string Logout = "oidc.logout";
}

public sealed record OidcUserInfoRequest(string ClientId, string Subject, IReadOnlyList<string> Scopes);

/// <summary>The claims and the subject's own photo, never another person's. A null photo means none is available.</summary>
public sealed record OidcUserInfoResult(JsonObject Claims, string? PhotoDataUrl)
{
    public override string ToString() => nameof(OidcUserInfoResult);
}

public sealed record OidcLogoutRequest(string? ClientId, string? IdTokenHint, string? PostLogoutRedirectUri)
{
    public override string ToString() => nameof(OidcLogoutRequest);
}

public sealed record OidcLogoutResult(string? Subject, string? ClientId, string? RedirectUri);
