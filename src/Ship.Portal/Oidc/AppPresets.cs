using System.Text.Json.Nodes;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Apps;

namespace Ship.Portal.Oidc;

/// <summary>
/// Apps people commonly sign in to with SHIP: what SHIP has to know about each, and what to type into the app. Only apps that
/// send PKCE (S256), which SHIP requires.
/// </summary>
/// <param name="RedirectPaths">The app's callback paths, under its address; an empty path is the address itself.</param>
/// <param name="Settings">What to type into the app, given SHIP's issuer, the client ID, the secret and the app's address.</param>
public sealed record AppPreset(
    string Name, string ClientId, string AddressExample, string Where, IReadOnlyList<string> RedirectPaths,
    Func<string, string, string, string, IReadOnlyList<AppSetting>> Settings, string? Note = null)
{
    private const string Scopes = "openid email profile";

    public static readonly IReadOnlyList<AppPreset> All =
    [
        new("Grafana", "grafana", "https://grafana.example.com",
            "Set these environment variables on Grafana (or the same keys in grafana.ini), then restart it.",
            ["/login/generic_oauth"],
            (issuer, id, secret, address) =>
            [
                Env("GF_SERVER_ROOT_URL", address + "/"),
                Env("GF_AUTH_GENERIC_OAUTH_ENABLED", "true"),
                Env("GF_AUTH_GENERIC_OAUTH_NAME", "SHIP"),
                Env("GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP", "true"),
                Env("GF_AUTH_GENERIC_OAUTH_CLIENT_ID", id),
                Env("GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET", secret),
                Env("GF_AUTH_GENERIC_OAUTH_SCOPES", Scopes),
                Env("GF_AUTH_GENERIC_OAUTH_AUTH_URL", issuer + "/oidc/authorize"),
                Env("GF_AUTH_GENERIC_OAUTH_TOKEN_URL", issuer + "/oidc/token"),
                Env("GF_AUTH_GENERIC_OAUTH_API_URL", issuer + "/oidc/userinfo"),
                Env("GF_AUTH_GENERIC_OAUTH_USE_PKCE", "true"),
                Env("GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH", "preferred_username"),
            ]),
        new("Immich", "immich", "https://photos.example.com",
            "In Immich: Administration, Settings, Authentication, OAuth.",
            ["/auth/login", "/user-settings", "/api/oauth/mobile-redirect"],
            (issuer, id, secret, address) =>
            [
                new("Issuer URL", issuer),
                new("Client ID", id),
                new("Client secret", secret),
                new("Scope", Scopes),
                new("Mobile redirect URI override", address + "/api/oauth/mobile-redirect", "Turn the override on, so the phone apps can sign in."),
            ],
            "Everyone who signs in needs an email address in the directory."),
        new("Nextcloud", "nextcloud", "https://cloud.example.com",
            "Install the \"OpenID Connect user backend\" app (user_oidc), then run this with Nextcloud's occ.",
            ["/apps/user_oidc/code", "/index.php/apps/user_oidc/code"],
            (issuer, id, secret, _) =>
            [
                new("occ command",
                    $"occ user_oidc:provider SHIP --clientid=\"{id}\" --clientsecret=\"{secret}\" --discoveryuri=\"{issuer}/.well-known/openid-configuration\" --scope=\"{Scopes}\""),
            ]),
        new("Proxmox VE", "proxmox", "https://pve.example.com:8006",
            "In Proxmox VE: Datacenter, Permissions, Realms, Add, OpenID Connect Server.",
            [""],
            (issuer, id, secret, _) =>
            [
                new("Issuer URL", issuer),
                new("Realm", "ship"),
                new("Client ID", id),
                new("Client key", secret),
                new("Scopes", Scopes),
                new("Username claim", "username", "It can't be changed after the realm is made."),
                new("Autocreate users", "On"),
            ],
            "New Proxmox users can't do anything until you give them permissions there."),
    ];

    /// <summary>
    /// The app's address as redirect URIs are built from it (scheme, host and port), or null when it isn't just that. A path is
    /// refused rather than cut off: it's usually a page copied from the address bar, but could be an app served under a folder.
    /// </summary>
    public static string? Address(string? typed) =>
        Uri.TryCreate(typed?.Trim(), UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) &&
        uri.UserInfo.Length == 0 && uri.AbsolutePath == "/" && uri.Query.Length == 0 && uri.Fragment.Length == 0
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;

    /// <summary>The entry for SHIP's list of apps.</summary>
    public JsonObject Client(string address, string clientId, IEnumerable<string> allowedGroups) => new()
    {
        [nameof(ClientId)] = clientId,
        [nameof(Name)] = Name,
        ["RedirectUris"] = new JsonArray([.. RedirectPaths.Select(path => (JsonNode)(address + path))]),
        ["AllowedGroups"] = new JsonArray([.. allowedGroups.Select(group => (JsonNode)group)]),
        ["AllowedScopes"] = new JsonArray(OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email),
    };

    private static AppSetting Env(string name, string value) => new(name, value);
}
