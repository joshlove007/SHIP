using MudBlazor;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Settings;

/// <summary>
/// How the Settings menu groups its sections by the job an admin is doing, the icon each one gets, and extra words its search
/// matches (so "SMTP" finds Mail and "MFA" finds the authenticator). Sections are matched by their policy.json key; one this
/// list doesn't know yet lands under Advanced, so a new broker section always shows up.
/// </summary>
public static class SettingsMenu
{
    public const string General = "general";
    public const string Broker = "broker";
    public const string Import = "import";

    public const string Transfer = "transfer";

    /// <summary>The group headings, in menu order.</summary>
    public static readonly IReadOnlyList<string> Groups =
    [
        "Site",
        "Sign-in & security",
        "Password recovery",
        "Registration & profile",
        "Admin console",
        "Helpdesk",
        "Email & notifications",
        "Directory connection",
        "Advanced",
    ];

    private const string Advanced = "Advanced";

    private static readonly Dictionary<string, (string Group, string Icon, string Words)> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        [General] = ("Site", Icons.Material.Outlined.Palette, "branding logo site name tagline accent color colour look theme appearance"),
        ["AppTiles"] = ("Site", Icons.Material.Outlined.Apps, "app tiles apps shortcuts links launcher home page icons favicon jellyfin immich vaultwarden"),
        ["Dock"] = ("Site", Icons.Material.Outlined.Dock, "docking dock home portal homeport frame iframe embed pair unpair connect tab"),

        ["EntraSignIn"] = ("Sign-in & security", Icons.Material.Outlined.Login, "entra azure microsoft sso single sign-on oidc openid app registration"),
        ["OidcClients"] = ("Sign-in & security", Icons.Material.Outlined.Key, "apps sign in with ship oidc openid connect provider sso single sign-on clients issuer jwks signing key rotation homeport grafana portainer"),
        ["Authenticator"] = ("Sign-in & security", Icons.Material.Outlined.PhonelinkLock, "mfa 2fa two-factor second factor totp otp authenticator app"),
        ["Passkeys"] = ("Sign-in & security", Icons.Material.Outlined.Fingerprint, "passkey webauthn fido2 security key biometric phone"),
        ["ProofOfWork"] = ("Sign-in & security", Icons.Material.Outlined.SmartToy, "captcha bot robot spam proof of work pow"),
        ["SecureAccount"] = ("Sign-in & security", Icons.Material.Outlined.GppMaybe, "wasn't me sign out everywhere sessions secure account"),
        ["PasswordRules"] = ("Sign-in & security", Icons.Material.Outlined.Rule, "password rules strength breach pwned banned words length complexity"),

        ["Recovery"] = ("Password recovery", Icons.Material.Outlined.LockReset, "forgot forgotten reset recovery profiles verify"),
        ["SecurityQuestions"] = ("Password recovery", Icons.Material.Outlined.Quiz, "security questions answers"),

        ["Registration"] = ("Registration & profile", Icons.Material.Outlined.PersonAdd, "register sign up self-service new accounts"),
        ["Profile"] = ("Registration & profile", Icons.Material.Outlined.Badge, "my profile edit contact details phone photo"),
        ["People"] = ("Registration & profile", Icons.Material.Outlined.Groups, "people search directory colleagues org chart photos"),

        ["Admin"] = ("Admin console", Icons.Material.Outlined.AdminPanelSettings, "admin group console access protected accounts allowed networks"),
        ["AdminTemplates"] = ("Admin console", Icons.Material.Outlined.ContentCopy, "templates new user create objects"),
        ["AdminLifecycle"] = ("Admin console", Icons.Material.Outlined.DriveFileMove, "copy rename move delete lifecycle"),
        ["Queries"] = ("Admin console", Icons.Material.Outlined.ManageSearch, "queries reports bulk actions export csv"),
        ["RecycleBin"] = ("Admin console", Icons.Material.Outlined.SettingsBackupRestore, "recycle bin deleted objects restore undelete"),
        ["PasswordPolicies"] = ("Admin console", Icons.Material.Outlined.Policy, "fine-grained password policies pso fgpp"),
        ["History"] = ("Admin console", Icons.Material.Outlined.History, "history activity audit log replication metadata"),
        ["AdminDelegation"] = ("Admin console", Icons.Material.Outlined.HowToReg, "delegation delegate control permissions acl rights ou"),
        ["AdminLockout"] = ("Admin console", Icons.Material.Outlined.LockClock, "lockout locked out bad password last sign-in security log event"),

        ["Helpdesk"] = ("Helpdesk", Icons.Material.Outlined.SupportAgent, "helpdesk support caller verify unlock reset"),

        ["Mail"] = ("Email & notifications", Icons.Material.Outlined.Email, "mail email smtp server relay tls test email"),
        ["MailTemplates"] = ("Email & notifications", Icons.Material.Outlined.Drafts, "emails templates wording subject body messages"),
        ["Notifications"] = ("Email & notifications", Icons.Material.Outlined.NotificationsActive, "notifications notices reminders password expiry portal address"),

        [Broker] = ("Directory connection", Icons.Material.Outlined.Lan, "broker domain controller dc connection channel certificate ldap"),
        ["DirectLdap"] = ("Directory connection", Icons.Material.Outlined.Cable, "direct ldap service account ldaps"),

        [Transfer] = (Advanced, Icons.Material.Outlined.ImportExport, "export import backup copy restore settings file json diff compare migrate"),
        [Import] = (Advanced, Icons.Material.Outlined.UploadFile, "pwm import migrate migration configuration"),
    };

    /// <summary>The section's group heading.</summary>
    public static string GroupOf(string key) => Known.TryGetValue(key, out var known) ? known.Group : Advanced;

    /// <summary>The group heading Home mode tucks away: the heading itself, so the page can fold it.</summary>
    public const string AdvancedGroup = Advanced;

    // The enterprise sections Home mode moves under Advanced. Nothing is removed: they are one click further away.
    private static readonly HashSet<string> HomeAdvanced = new(StringComparer.OrdinalIgnoreCase)
    {
        "AdminTemplates", "AdminLifecycle", "AdminLockout", "AdminDelegation", "Queries", "RecycleBin", "PasswordPolicies", "History",
        "Helpdesk", "ProofOfWork", "SecureAccount", "People",
    };

    /// <summary>
    /// The section's group heading in <paramref name="mode"/>: Home mode moves the enterprise sections under Advanced, and brings
    /// Family accounts (otherwise there) up into the menu while they're on.
    /// </summary>
    public static string GroupOf(string key, ShipMode mode, bool familyOn = false) =>
        mode != ShipMode.Home ? GroupOf(key)
        : familyOn && string.Equals(key, "Family", StringComparison.OrdinalIgnoreCase) ? "Registration & profile"
        : HomeAdvanced.Contains(key) ? Advanced
        : GroupOf(key);

    /// <summary>The section keys Home mode moves under Advanced.</summary>
    internal static IReadOnlyCollection<string> HomeAdvancedKeys => HomeAdvanced;

    /// <summary>Every section key this menu knows.</summary>
    internal static IEnumerable<string> KnownKeys => Known.Keys;

    /// <summary>The section's icon.</summary>
    public static string IconOf(string key) => Known.TryGetValue(key, out var known) ? known.Icon : Icons.Material.Outlined.Tune;

    /// <summary>Extra words the search matches for the section, besides its title and description.</summary>
    public static string WordsOf(string key) => Known.TryGetValue(key, out var known) ? known.Words : string.Empty;

    /// <summary>Where the group sits in the menu.</summary>
    public static int GroupOrder(string group) => Groups.IndexOf(group) is var index and >= 0 ? index : Groups.Count;

    /// <summary>
    /// Whether every word of the search appears in one of the texts (case-insensitive), so "reset email" finds a section that
    /// mentions both anywhere. An empty search matches everything.
    /// </summary>
    public static bool Matches(string? search, params string?[] texts)
    {
        var words = (search ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return words.All(word => texts.Any(text => text?.Contains(word, StringComparison.OrdinalIgnoreCase) == true));
    }

    /// <summary>Whether at least one word of the search appears in one of the texts.</summary>
    public static bool MatchesAny(string? search, params string?[] texts) =>
        (search ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(word => texts.Any(text => text?.Contains(word, StringComparison.OrdinalIgnoreCase) == true));

    private static int IndexOf(this IReadOnlyList<string> list, string value)
    {
        for (var i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i], value, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }
}
