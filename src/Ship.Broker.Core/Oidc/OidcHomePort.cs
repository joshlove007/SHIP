namespace Ship.Broker.Core.Oidc;

/// <summary>
/// The sign-out addresses of a HomePort, worked out from what its admin already registered, so nobody copies them: an app
/// ticked <see cref="OidcClient.HomePortal"/> whose redirect URI is HomePort's SHIP callback,
/// <c>https://home.example.com[/base]/api/v2/oidc/ship/callback</c>. From that address SHIP knows HomePort's back-channel
/// logout address (<c>.../api/v2/oidc/ship/backchannel-logout</c>) and its sign-out return page (<c>.../signed-out</c>).
/// Nothing is written to the settings: an address an admin entered always wins, and these follow the callback if it changes.
/// </summary>
public static class OidcHomePort
{
    public const string CallbackPath = "/api/v2/oidc/ship/callback";
    public const string BackchannelPath = "/api/v2/oidc/ship/backchannel-logout";
    public const string SignedOutPath = "/signed-out";

    /// <summary>HomePort's address (with its base path), from its callback; null when the app isn't a HomePort set up that way.</summary>
    public static string? BaseOf(OidcClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (!client.HomePortal)
        {
            return null;
        }

        // The path itself must end with the callback, so the base keeps the callback's own scheme, host and port.
        var bases = client.RedirectUris
            .Select(uri => Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && parsed.Scheme == Uri.UriSchemeHttps && parsed.UserInfo.Length == 0 &&
                parsed.Query.Length == 0 && parsed.Fragment.Length == 0 && parsed.AbsolutePath.EndsWith(CallbackPath, StringComparison.Ordinal)
                    ? parsed.GetLeftPart(UriPartial.Authority) + parsed.AbsolutePath[..^CallbackPath.Length]
                    : null)
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .ToList();
        // Two different HomePorts on one app would make it a guess which one to tell.
        return bases.Count == 1 ? bases[0] : null;
    }

    /// <summary>Where to send the app's back-channel logout tokens: the registered address, or HomePort's own; null for none.</summary>
    public static string? BackchannelUri(OidcClient client) =>
        client.BackchannelLogoutUri is { Length: > 0 } registered ? registered : BaseOf(client) is { } home ? home + BackchannelPath : null;

    /// <summary>
    /// Whether the app may send people to <paramref name="uri"/> after signing out: registered exactly, or HomePort's own page,
    /// compared the way <see cref="BaseOf"/> wrote it (so <c>:443</c> or an upper-case host is the same page).
    /// </summary>
    public static bool AllowsPostLogout(OidcClient client, string uri)
    {
        ArgumentNullException.ThrowIfNull(client);
        return client.PostLogoutRedirectUris.Contains(uri, StringComparer.Ordinal) ||
            (BaseOf(client) is { } home && Normalized(uri) is { } asked && string.Equals(asked, home + SignedOutPath, StringComparison.Ordinal));
    }

    // Scheme, host and default port as Uri writes them, the path as sent; null for anything BaseOf would never have written.
    private static string? Normalized(string uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && parsed.Scheme == Uri.UriSchemeHttps && parsed.UserInfo.Length == 0 &&
        parsed.Query.Length == 0 && parsed.Fragment.Length == 0
            ? parsed.GetLeftPart(UriPartial.Authority) + parsed.AbsolutePath
            : null;
}
