namespace Ship.Portal.Embedding;

/// <summary>Which hosts may show a page in a frame, by the page's address (see <see cref="FramePaths.ClassOf"/>).</summary>
internal enum FrameClass
{
    /// <summary>Every host that may frame SHIP (the configured origins and every paired host).</summary>
    Everyone,

    /// <summary>The admin console and the helpdesk: hosts allowed the console, within FrameScope.</summary>
    Console,

    /// <summary>The pages that take a password: only paired hosts allowed "Account and password pages".</summary>
    Account,

    /// <summary>Pages that set someone else's password and most of Settings: hosts allowed both the console and account pages.</summary>
    AccountConsole,

    /// <summary>Only in SHIP's own window (frame-ancestors 'self'), whatever any host may do.</summary>
    TopLevel,

    /// <summary>Never in any frame, not even SHIP's own (frame-ancestors 'none').</summary>
    Never,
}

/// <summary>
/// Which of SHIP's pages a frame may show, by address. Kept in one place for the CSP (<see cref="FrameAncestors"/>), the
/// framed layout and the host's navigation requests.
/// </summary>
internal static class FramePaths
{
    /// <summary>The admin console and the helpdesk: framed only for hosts allowed the console, within FrameScope.</summary>
    private static readonly string[] ConsoleAreas = ["/admin", "/helpdesk"];

    /// <summary>
    /// Pages that always open top-level, whatever the host may do: the setup wizard (its setup code), BitLocker key search,
    /// bulk import, and the "Wasn't me" link page (its token ends every session). Delegation and the Settings that change
    /// trust are matched separately (<see cref="IsTopLevelOnly"/>).
    /// </summary>
    private static readonly string[] TopLevelAreas = ["/setup", "/secure-account", "/admin/computers/bitlocker", "/admin/import"];

    /// <summary>
    /// Pages that take a password for someone else (a new or copied user, a kid's account) and Settings: framed only for hosts
    /// allowed both the console and the account and password pages. Copying a user is matched separately.
    /// </summary>
    private static readonly string[] AccountConsoleAreas = ["/admin/new", "/admin/family"];

    /// <summary>
    /// Pages that take a password: framed only for hosts allowed the account and password pages. For any other host a frame
    /// gets a button that opens them in SHIP's own window instead.
    /// </summary>
    private static readonly string[] PasswordAreas = ["/signin", "/password", "/forgot", "/register", "/set-password"];

    /// <summary>The password pages a host allowed the account pages may navigate its frame to (never sign-in, sign-up or a set-password link).</summary>
    private static readonly string[] HostNavigablePasswordAreas = ["/password"];

    /// <summary>
    /// Never in any frame, and never a host's navigation: pairing, sign-in and sign-out endpoints (Microsoft refuses frames
    /// anyway), and the OpenID Connect provider's discovery and endpoints.
    /// </summary>
    private static readonly string[] NeverAreas = ["/auth", "/connect", "/oidc", Oidc.OidcEndpoints.DiscoveryPath];

    private const string SettingsArea = "/settings";

    /// <summary>
    /// The Settings sections that decide who may do what or where SHIP points people, so a frame could widen its own framing or
    /// lower a gate with them: never framed, for any host. By key (<c>/settings/{key}</c>, matched without regard to case):
    /// <list type="bullet">
    /// <item><c>Dock</c>: the paired portals and what each may show (framing itself).</item>
    /// <item><c>Admin</c>: the admin group, protected accounts, recent sign-in for sensitive changes and AllowedNetworks.</item>
    /// <item><c>EntraSignIn</c>: Sign in with Microsoft (who can sign in, and how).</item>
    /// <item><c>OidcClients</c>: apps that sign in with SHIP, their client secrets and SHIP's signing key.</item>
    /// <item><c>Authenticator</c>: who must use an authenticator app (the second factor these frames rely on).</item>
    /// <item><c>AuditForwarding</c>: where the audit trail goes.</item>
    /// <item><c>general</c> (also plain <c>/settings</c>): the site's name, look and home portal address.</item>
    /// <item><c>Notifications</c>: the portal address every email links to.</item>
    /// <item><c>broker</c> and <c>DirectLdap</c>: the connection to the domain controller, its pairing and certificate.</item>
    /// <item><c>import</c>: importing a PWM configuration, which can change any of the above.</item>
    /// </list>
    /// A section this list doesn't know as framable (<see cref="FramableSettings"/>) is top-level too.
    /// </summary>
    internal static readonly IReadOnlyList<string> TrustSettings =
        ["Dock", "Admin", "EntraSignIn", "OidcClients", "Authenticator", "AuditForwarding", "general", "Notifications", "broker", "DirectLdap", "import"];

    /// <summary>The Settings sections a host allowed both the console and account pages may show: every other known section.</summary>
    internal static readonly IReadOnlyList<string> FramableSettings =
    [
        "AppTiles", "ProofOfWork", "SecureAccount", "PasswordRules", "Recovery", "SecurityQuestions", "Registration", "Profile", "People",
        "AdminTemplates", "AdminLifecycle", "Queries", "RecycleBin", "PasswordPolicies", "History", "AdminDelegation", "AdminLockout",
        "Helpdesk", "Mail", "MailTemplates", "PushChannels", "Family", "Cleanup", "ImportExport", "Reports",
    ];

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

    /// <summary>Which hosts may show the page at <paramref name="path"/> in a frame.</summary>
    public static FrameClass ClassOf(string path)
    {
        if (IsUnder(path, NeverAreas))
        {
            return FrameClass.Never;
        }

        if (IsTopLevelOnly(path))
        {
            return FrameClass.TopLevel;
        }

        if (IsUnder(path, PasswordAreas))
        {
            return FrameClass.Account;
        }

        if (IsUnder(path, AccountConsoleAreas) || IsUnder(path, [SettingsArea]) ||
            (IsUnder(path, ["/admin/users"]) && Bare(path).EndsWith("/copy", StringComparison.OrdinalIgnoreCase)))
        {
            return FrameClass.AccountConsole;
        }

        return IsUnder(path, ConsoleAreas) ? FrameClass.Console : FrameClass.Everyone;
    }

    /// <summary>Whether the page is shown to hosts allowed the console (the console itself, and the pages that also need account pages).</summary>
    public static bool IsConsole(string path) => ClassOf(path) is FrameClass.Console or FrameClass.AccountConsole;

    /// <summary>Pages that only ever open in SHIP's own window, whatever a host may do.</summary>
    public static bool IsTopLevelOnly(string path) =>
        IsUnder(path, TopLevelAreas) ||
        (IsUnder(path, ["/admin/objects"]) && Bare(path).EndsWith("/delegate", StringComparison.OrdinalIgnoreCase)) ||
        (IsUnder(path, [SettingsArea]) && !IsFramableSettings(path));

    public static bool TakesPassword(string path) => IsUnder(path, PasswordAreas);

    /// <summary>Pages no frame may show, not even SHIP's own: pairing, the sign-in endpoints and the OpenID Connect provider.</summary>
    public static bool NeverFramed(string path) => ClassOf(path) == FrameClass.Never;

    /// <summary>
    /// Whether a host's <c>dock:navigate</c> to this path (with its query) is ignored. A host allowed the account and password
    /// pages (<paramref name="accountPages"/>) may open the change password page; sign-in, sign-up, forgotten passwords,
    /// set-password links, pairing, sign-out, the pages that only open top-level or for someone else's password, and quick
    /// actions (<c>?do=</c>) stay refused for every host.
    /// </summary>
    public static bool RefusesHostNavigation(string pathAndQuery, bool accountPages = false) =>
        (TakesPassword(pathAndQuery) && !(accountPages && IsUnder(pathAndQuery, HostNavigablePasswordAreas))) ||
        ClassOf(pathAndQuery) is FrameClass.TopLevel or FrameClass.AccountConsole or FrameClass.Never ||
        HasAction(pathAndQuery);

    // /settings/{key} for a key on the list (only one level: anything deeper isn't a Settings page anyone may frame).
    private static bool IsFramableSettings(string path)
    {
        var bare = Bare(path);
        var key = bare.Length > SettingsArea.Length ? bare[(SettingsArea.Length + 1)..] : string.Empty;
        return key.Length > 0 && !key.Contains('/', StringComparison.Ordinal) &&
               FramableSettings.Contains(key, StringComparer.OrdinalIgnoreCase) && !TrustSettings.Contains(key, StringComparer.OrdinalIgnoreCase);
    }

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
