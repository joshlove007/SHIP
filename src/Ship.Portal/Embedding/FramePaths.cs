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
    /// delegation, pairing itself, and pages that take a password for someone else (a new or copied user, a kid's account,
    /// an import).
    /// </summary>
    private static readonly string[] TopLevelAreas = ["/settings", "/setup", "/admin/computers/bitlocker", "/connect", "/admin/new", "/admin/import", "/admin/family"];

    /// <summary>
    /// Pages that take a password: in a frame they offer to continue in SHIP's own window instead, so a password is never
    /// typed into a frame (a fake one inside a portal then stands out).
    /// </summary>
    private static readonly string[] PasswordAreas = ["/signin", "/password", "/forgot", "/register", "/set-password"];

    /// <summary>What a host may never navigate a frame to (besides the password pages): sign-out, sign-in endpoints, pairing.</summary>
    private static readonly string[] NoHostNavigation = ["/auth", "/connect"];

    public static bool IsConsole(string path) => IsUnder(path, ConsoleAreas);

    public static bool IsTopLevelOnly(string path) =>
        IsUnder(path, TopLevelAreas) ||
        (IsUnder(path, ["/admin/objects"]) && Bare(path).EndsWith("/delegate", StringComparison.OrdinalIgnoreCase)) ||
        (IsUnder(path, ["/admin/users"]) && Bare(path).EndsWith("/copy", StringComparison.OrdinalIgnoreCase));

    public static bool TakesPassword(string path) => IsUnder(path, PasswordAreas);

    /// <summary>Pages no frame may show, not even SHIP's own: pairing, the pages that take a password and the sign-in endpoints.</summary>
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
