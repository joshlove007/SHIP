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

    /// <summary>
    /// The pages that change trust or act on everyone: only hosts where everything works (both grants and
    /// <c>FullApp</c>); for any other host they only open in SHIP's own window.
    /// </summary>
    FullApp,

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
    /// Pages only a host where everything works may frame: the setup wizard (its setup code), BitLocker key search, bulk
    /// import, and the "Wasn't me" link page (its token ends every session). Delegation and the Settings that change trust
    /// are matched separately (<see cref="IsFullAppOnly"/>).
    /// </summary>
    private static readonly string[] FullAppAreas = ["/setup", SecureAccountPath, "/admin/computers/bitlocker", "/admin/import"];

    private const string SecureAccountPath = "/secure-account";

    /// <summary>
    /// Pages that take a password for someone else (a new or copied user, a kid's account) and Settings: framed only for hosts
    /// allowed both the console and the account and password pages. Copying a user is matched separately.
    /// </summary>
    private static readonly string[] AccountConsoleAreas = ["/admin/new", "/admin/users/new", "/admin/family"];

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

    private static readonly string[] OwnAddressAreas =
        ["/signin", "/forgot", "/forgot-username", "/register", "/set-password", SecureAccountPath, "/dock", DockRoutes.LauncherPath, "/error", "/not-found"];

    /// <summary>
    /// The Settings sections that decide who may do what or where SHIP points people, so a frame could widen its own framing or
    /// lower a gate with them: framed only for a host where everything works, and saving one there asks the person to confirm
    /// it's them. By key (<c>/settings/{key}</c>, matched without regard to case):
    /// <list type="bullet">
    /// <item><c>Dock</c>: the paired portals and what each may show (framing itself).</item>
    /// <item><c>Admin</c>: the admin group, protected accounts, recent sign-in for sensitive changes and AllowedNetworks.</item>
    /// <item><c>EntraSignIn</c>: Sign in with Microsoft (who can sign in, and how).</item>
    /// <item><c>OidcClients</c>: apps that sign in with SHIP, their client secrets and SHIP's signing key.</item>
    /// <item><c>Authenticator</c>: who must use an authenticator app (the second factor these frames rely on).</item>
    /// <item><c>AuditForwarding</c>: where the audit trail goes.</item>
    /// <item><c>general</c> (also plain <c>/settings</c>): the site's name, look and home portal address.</item>
    /// <item><c>Passkeys</c>: the site passkeys are made for.</item>
    /// <item><c>Notifications</c>: the portal address every email links to.</item>
    /// <item><c>broker</c> and <c>DirectLdap</c>: the connection to the domain controller, its pairing and certificate.</item>
    /// <item><c>import</c>: importing a PWM configuration, which can change any of the above.</item>
    /// <item><c>Backup</c>: whose key can open the backups of SHIP's keys.</item>
    /// <item><c>BrokerUpdates</c>: whether the portal may have the broker install a new release.</item>
    /// <item><c>transfer</c>: importing a settings file, which can change any of the above.</item>
    /// </list>
    /// A section this list doesn't know as routine (<see cref="FramableSettings"/>) counts as one of these too.
    /// </summary>
    internal static readonly IReadOnlyList<string> TrustSettings =
        ["Dock", "Admin", "EntraSignIn", "OidcClients", "Authenticator", "Passkeys", "AuditForwarding", "AdminAlerts", "general", "Notifications", "broker", "DirectLdap", "import", "transfer", "Backup", "BrokerUpdates"];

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

        if (IsFullAppOnly(path))
        {
            return FrameClass.FullApp;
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

    /// <summary>Whether the page is shown to hosts allowed the console (the console itself, and the pages that also need more).</summary>
    public static bool IsConsole(string path) => ClassOf(path) is FrameClass.Console or FrameClass.AccountConsole or FrameClass.FullApp;

    /// <summary>Pages that only open inside a host where everything works, and otherwise in SHIP's own window.</summary>
    public static bool IsFullAppOnly(string path) =>
        IsUnder(path, FullAppAreas) ||
        (IsUnder(path, ["/admin/objects"]) && Bare(path).EndsWith("/delegate", StringComparison.OrdinalIgnoreCase)) ||
        (IsUnder(path, [SettingsArea]) && !IsFramableSettings(path));

    /// <summary>Whether saving the Settings section <paramref name="key"/> changes trust (<see cref="TrustSettings"/>, or unknown).</summary>
    public static bool IsTrustSetting(string key) =>
        !FramableSettings.Contains(key, StringComparer.OrdinalIgnoreCase) || TrustSettings.Contains(key, StringComparer.OrdinalIgnoreCase);

    public static bool TakesPassword(string path) => IsUnder(path, PasswordAreas);

    /// <summary>Pages no frame may show, not even SHIP's own: pairing, the sign-in endpoints and the OpenID Connect provider.</summary>
    public static bool NeverFramed(string path) => ClassOf(path) == FrameClass.Never;

    /// <summary>
    /// Whether a host's <c>dock:navigate</c> to this path (with its query) is ignored. A host allowed the account and password
    /// pages (<paramref name="accountPages"/>) may open the change password page. A host where everything works
    /// (<paramref name="fullApp"/>, Dock 1.3 §8.1) may open any page: sign-in, registration, password reset, setup, the
    /// trust Settings and revocation included. Pairing, third-party sign-in and sign-out (<c>/connect</c>, <c>/auth</c>,
    /// <c>/oidc</c>) and quick actions (<c>?do=</c>) stay refused for every host; for others, also sign-in, sign-up,
    /// forgotten passwords, set-password and "Wasn't me" links, and the pages only for someone else's password or trust.
    /// </summary>
    public static bool RefusesHostNavigation(string pathAndQuery, bool accountPages = false, bool fullApp = false) =>
        ClassOf(pathAndQuery) == FrameClass.Never ||
        HasAction(pathAndQuery) ||
        (!fullApp &&
         ((TakesPassword(pathAndQuery) && !(accountPages && IsUnder(pathAndQuery, HostNavigablePasswordAreas))) ||
          ClassOf(pathAndQuery) is FrameClass.FullApp or FrameClass.AccountConsole));

    /// <summary>The admin's pages: Settings, setup, the directory console and the helpdesk. Not email links, which carry a token.</summary>
    public static bool IsAdminPage(string path) => IsUnder(path, [SettingsArea, "/setup", .. ConsoleAreas]);

    /// <summary>
    /// The one check on an address <see cref="DockRoutes.LauncherPath"/> is asked to open: a plain path on SHIP, decoded,
    /// with its query and fragment as they came. Null for anything a browser could read as another page or another site:
    /// <c>//host</c>, a scheme, a backslash, an encoded separator (<c>%2F</c>, <c>%5C</c>), a dot segment however it's
    /// encoded, or a control character.
    /// </summary>
    private static string? OwnWindowTarget(string? pathAndQuery)
    {
        if (string.IsNullOrEmpty(pathAndQuery))
        {
            return null;
        }

        var end = pathAndQuery.IndexOfAny(['?', '#']);
        var path = end < 0 ? pathAndQuery : pathAndQuery[..end];
        var rest = end < 0 ? string.Empty : pathAndQuery[end..];
        // Decoded until nothing changes, so nothing hides behind a second round of encoding.
        while (true)
        {
            if (path.Contains("%2f", StringComparison.OrdinalIgnoreCase) || path.Contains("%5c", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            var decoded = Uri.UnescapeDataString(path);
            if (decoded == path)
            {
                break;
            }

            path = decoded;
        }

        // Only the characters SHIP's own addresses use: no backslash, colon, percent or control character gets past this.
        return path.StartsWith('/') && !path.Contains("//", StringComparison.Ordinal) &&
               path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '.' or '_' or '~') &&
               !path.Split('/').Any(segment => segment is "." or "..") &&
               !rest.Any(c => char.IsControl(c) || c == '\\')
            ? path + rest
            : null;
    }

    /// <summary>
    /// The password page the "opens in its own window" button may open for <paramref name="pathAndQuery"/>, keeping its query
    /// (a sign-in keeps where it was going), or null when it isn't a plain address of one.
    /// </summary>
    public static string? PasswordOffer(string? pathAndQuery) =>
        OwnWindowTarget(pathAndQuery) is { } target && TakesPassword(target) ? target : null;

    /// <summary>
    /// The address the "opens in its own window" offer may link to for <paramref name="pathAndQuery"/>: a plain path to one
    /// of the admin's pages (<see cref="IsAdminPage"/>), keeping only a <c>tab</c> from the query. Null for anything else.
    /// </summary>
    public static string? AdminOffer(string? pathAndQuery)
    {
        if (OwnWindowTarget(pathAndQuery) is not { } target || !IsAdminPage(target))
        {
            return null;
        }

        var end = target.IndexOfAny(['?', '#']);
        var tab = end >= 0 && target[end] == '?'
            ? target[(end + 1)..].Split('#')[0].Split('&').FirstOrDefault(part =>
                part.Length > 4 && part.StartsWith("tab=", StringComparison.Ordinal) && part[4..].All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            : null;
        var path = end < 0 ? target : target[..end];
        return tab is null ? path : $"{path}?{tab}";
    }

    /// <summary>The pages SHIP shows inside a home portal with the security phrase: trust, setup and account management.</summary>
    public static bool ShowsIdentityCue(string path) => IsUnder(path, [SettingsArea, "/setup", "/admin", "/me", "/password"]);

    /// <summary>A plain page reached from an email link: no live page to hear the welcome, so frame.js holds its button.</summary>
    public static bool IsLinkPage(string path) => IsUnder(path, [SecureAccountPath]);

    /// <summary>
    /// Pages that stay at SHIP's own address even for a portal that opens SHIP and where everything works: signing in and
    /// what happens signed out (the portal may need SHIP's sign-in first), email links, surfaces and SHIP's frame and error
    /// pages. Pairing, <c>/auth</c> and <c>/oidc</c> are never framed at all.
    /// </summary>
    public static bool KeptAtOwnAddress(string path) => IsUnder(path, OwnAddressAreas);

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
