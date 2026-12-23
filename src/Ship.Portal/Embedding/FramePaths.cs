namespace Ship.Portal.Embedding;

/// <summary>
/// Which of SHIP's pages a frame may show, by address. Kept in one place for the CSP (<see cref="FrameAncestors"/>), the
/// framed layout and the host's navigation requests.
/// </summary>
internal static class FramePaths
{
    /// <summary>The admin console and the helpdesk: framed only for hosts allowed the console, within FrameScope.</summary>
    private static readonly string[] ConsoleAreas = ["/admin", "/helpdesk"];

    /// <summary>
    /// Pages that always open top-level, whatever the host may do: Settings (saves), the setup wizard, BitLocker key search,
    /// delegation, pairing itself, the "Wasn't me" link page (its token ends every session), and pages that take a password for someone else (a new or copied user, a kid's account,
    /// an import).
    /// </summary>
    private static readonly string[] TopLevelAreas = ["/settings", "/setup", "/secure-account", "/admin/computers/bitlocker", "/connect", "/admin/new", "/admin/import", "/admin/family"];

    /// <summary>
    /// Pages that take a password: in a frame they offer to continue in SHIP's own window instead, so a password is never
    /// typed into a frame (a fake one inside a portal then stands out).
    /// </summary>
    private static readonly string[] PasswordAreas = ["/signin", "/password", "/forgot", "/register", "/set-password"];

    /// <summary>
    /// What a host may never navigate a frame to (besides the password pages): sign-out, sign-in endpoints, pairing, and the
    /// OpenID Connect provider's discovery and endpoints.
    /// </summary>
    private static readonly string[] NoHostNavigation = ["/auth", "/connect", "/oidc", Oidc.OidcEndpoints.DiscoveryPath];

    /// <summary>
    /// Whether a request is for a document nested in another page (an iframe, a frame, an object or an embed), from its
    /// Sec-Fetch-Dest. All of them count: frame-ancestors lets a paired origin use any of them.
    /// </summary>
    public static bool IsNested(Microsoft.AspNetCore.Http.HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Headers["Sec-Fetch-Dest"].ToString().ToLowerInvariant() is "iframe" or "frame" or "object" or "embed";
    }

    /// <summary>The address without a quick action (<c>?do=</c>), or null when it has none.</summary>
    public static string? WithoutAction(Microsoft.AspNetCore.Http.HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(request.QueryString.Value);
        if (!query.Keys.Any(key => key.Equals("do", StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        var kept = query.Where(pair => !pair.Key.Equals("do", StringComparison.OrdinalIgnoreCase))
            .SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value)));
        // Only ever a path on SHIP (//evil.example/x?do=1 must not become a redirect elsewhere), still encoded as it came.
        var rest = Microsoft.AspNetCore.Http.QueryString.Create(kept).Value ?? string.Empty;
        return Auth.ShipAuthentication.SafeReturnUrl(request.Path.ToUriComponent() + rest);
    }

    public static bool IsConsole(string path) => IsUnder(path, ConsoleAreas);

    public static bool IsTopLevelOnly(string path) =>
        IsUnder(path, TopLevelAreas) ||
        (IsUnder(path, ["/admin/objects"]) && Bare(path).EndsWith("/delegate", StringComparison.OrdinalIgnoreCase)) ||
        (IsUnder(path, ["/admin/users"]) && Bare(path).EndsWith("/copy", StringComparison.OrdinalIgnoreCase));

    public static bool TakesPassword(string path) => IsUnder(path, PasswordAreas);

    /// <summary>Pages no frame may show, not even SHIP's own: pairing, the pages that take a password, the sign-in endpoints and the OpenID Connect provider.</summary>
    public static bool NeverFramed(string path) => TakesPassword(path) || IsUnder(path, NoHostNavigation);

    /// <summary>Whether a host's <c>dock:navigate</c> to this path (with its query) is ignored.</summary>
    public static bool RefusesHostNavigation(string pathAndQuery) =>
        TakesPassword(pathAndQuery) || IsTopLevelOnly(pathAndQuery) || IsUnder(pathAndQuery, NoHostNavigation) || HasAction(pathAndQuery);

    // A quick action (?do=reset) opens a dialog by itself, so a host can't start one.
    private static bool HasAction(string pathAndQuery)
    {
        var query = pathAndQuery.IndexOf('?', StringComparison.Ordinal);
        return query >= 0 && pathAndQuery[(query + 1)..].Split('&').Any(part =>
            part.Split('=')[0] is var name && Uri.UnescapeDataString(name).Equals("do", StringComparison.OrdinalIgnoreCase));
    }

    private static string Bare(string path)
    {
        var end = path.IndexOfAny(['?', '#']);
        // Decoded, as routing sees it: /sign%69n is the sign-in page too.
        return Uri.UnescapeDataString(end < 0 ? path : path[..end]).TrimEnd('/');
    }

    private static bool IsUnder(string path, string[] areas)
    {
        var bare = Bare(path);
        return areas.Any(area => bare.Equals(area, StringComparison.OrdinalIgnoreCase) ||
                                 (bare.Length > area.Length && bare[area.Length] == '/' && bare.StartsWith(area, StringComparison.OrdinalIgnoreCase)));
    }
}
