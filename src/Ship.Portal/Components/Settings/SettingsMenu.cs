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
        Site,
        SignIn,
        PeopleGroup,
        Email,
        Apps,
        Directory,
        Maintenance,
        Advanced,
    ];

    private const string Site = "Site";
    private const string SignIn = "Sign-in & security";
    private const string PeopleGroup = "People & accounts";
    private const string Email = "Email & notifications";
    private const string Apps = "Apps & connections";
    private const string Directory = "Directory";
    private const string Maintenance = "Maintenance";
    private const string Advanced = "Advanced";

    private static readonly Dictionary<string, (string Group, string Icon, string Words)> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        [General] = (Site, Icons.Material.Outlined.Palette, "branding logo site name tagline accent color colour look theme appearance"),

        ["EntraSignIn"] = (SignIn, Icons.Material.Outlined.Login, "entra azure microsoft sso single sign-on oidc openid app registration"),
        ["Authenticator"] = (SignIn, Icons.Material.Outlined.PhonelinkLock, "mfa 2fa two-factor second factor totp otp authenticator app"),
        ["Passkeys"] = (SignIn, Icons.Material.Outlined.Fingerprint, "passkey webauthn fido2 security key biometric phone"),
        ["PasswordRules"] = (SignIn, Icons.Material.Outlined.Rule, "password rules strength breach pwned banned words length complexity"),
        ["Recovery"] = (SignIn, Icons.Material.Outlined.LockReset, "forgot forgotten reset recovery profiles verify"),
        ["SecurityQuestions"] = (SignIn, Icons.Material.Outlined.Quiz, "security questions answers"),
        ["SecureAccount"] = (SignIn, Icons.Material.Outlined.GppMaybe, "wasn't me sign out everywhere sessions secure account"),
        ["AdminAlerts"] = (SignIn, Icons.Material.Outlined.NotificationImportant, "admin alerts privileged group changes webhook broker lost security warnings"),
        ["ProofOfWork"] = (SignIn, Icons.Material.Outlined.SmartToy, "captcha bot robot spam proof of work pow"),
        // The "Confirm it's you" settings belong here, with the rest of signing in.

        ["Registration"] = (PeopleGroup, Icons.Material.Outlined.PersonAdd, "register sign up self-service new accounts"),
        ["Profile"] = (PeopleGroup, Icons.Material.Outlined.Badge, "my profile edit contact details phone photo"),
        ["People"] = (PeopleGroup, Icons.Material.Outlined.Groups, "people search directory colleagues org chart photos"),
        ["Family"] = (PeopleGroup, Icons.Material.Outlined.FamilyRestroom, "family kids children parents bedtime pause"),
        ["Helpdesk"] = (PeopleGroup, Icons.Material.Outlined.SupportAgent, "helpdesk support caller verify unlock reset"),

        ["Mail"] = (Email, Icons.Material.Outlined.Email, "mail email smtp server relay tls test email"),
        ["MailTemplates"] = (Email, Icons.Material.Outlined.Drafts, "emails templates wording subject body messages"),
        ["Notifications"] = (Email, Icons.Material.Outlined.NotificationsActive, "notifications notices reminders password expiry portal address"),
        ["PushChannels"] = (Email, Icons.Material.Outlined.PhoneIphone, "push channels phone notifications ntfy gotify webhook"),

        ["AppTiles"] = (Apps, Icons.Material.Outlined.Apps, "app tiles apps shortcuts links launcher home page icons favicon jellyfin immich vaultwarden"),
        ["Dock"] = (Apps, Icons.Material.Outlined.Dock, "docking dock home portal homeport frame iframe embed pair unpair connect tab"),
        ["OidcClients"] = (Apps, Icons.Material.Outlined.Key, "apps sign in with ship oidc openid connect provider sso single sign-on clients issuer jwks signing key rotation homeport grafana portainer"),

        ["Admin"] = (Directory, Icons.Material.Outlined.AdminPanelSettings, "admin group console access protected accounts allowed networks"),
        ["AdminTemplates"] = (Directory, Icons.Material.Outlined.ContentCopy, "templates new user create objects"),
        ["AdminLifecycle"] = (Directory, Icons.Material.Outlined.DriveFileMove, "copy rename move delete lifecycle"),
        ["AdminDelegation"] = (Directory, Icons.Material.Outlined.HowToReg, "delegation delegate control permissions acl rights ou"),
        ["AdminLockout"] = (Directory, Icons.Material.Outlined.LockClock, "lockout locked out bad password last sign-in security log event"),
        ["Queries"] = (Directory, Icons.Material.Outlined.ManageSearch, "queries reports bulk actions export csv"),
        ["RecycleBin"] = (Directory, Icons.Material.Outlined.SettingsBackupRestore, "recycle bin deleted objects restore undelete"),
        ["PasswordPolicies"] = (Directory, Icons.Material.Outlined.Policy, "fine-grained password policies pso fgpp"),
        ["History"] = (Directory, Icons.Material.Outlined.History, "history activity audit log replication metadata"),
        [Broker] = (Directory, Icons.Material.Outlined.Lan, "broker domain controller dc connection channel certificate ldap"),
        ["DirectLdap"] = (Directory, Icons.Material.Outlined.Cable, "direct ldap service account ldaps"),

        ["Cleanup"] = (Maintenance, Icons.Material.Outlined.CleaningServices, "stale accounts cleanup inactive disable move report"),
        ["Reports"] = (Maintenance, Icons.Material.Outlined.Assessment, "reports enrollment usage expiring email schedule"),
        ["AuditForwarding"] = (Maintenance, Icons.Material.Outlined.Forward, "audit forwarding syslog siem events log"),
        ["ImportExport"] = (Maintenance, Icons.Material.Outlined.ImportExport, "import export csv ldif objects"),
        ["Backup"] = (Maintenance, Icons.Material.Outlined.Save, "backup back up restore encrypted keys schedule disaster recovery"),
        ["BrokerUpdates"] = (Maintenance, Icons.Material.Outlined.SystemUpdateAlt, "broker update upgrade new version release github signed"),
        [Transfer] = (Maintenance, Icons.Material.Outlined.SwapHoriz, "export import backup copy restore settings file json diff compare migrate"),
        [Import] = (Maintenance, Icons.Material.Outlined.UploadFile, "pwm import migrate migration configuration"),
    };

    /// <summary>The section's group heading.</summary>
    public static string GroupOf(string key) => Known.TryGetValue(key, out var known) ? known.Group : Advanced;

    /// <summary>The group heading Home mode tucks away: the heading itself, so the page can fold it.</summary>
    public const string AdvancedGroup = Advanced;

    // Home mode shows fewer areas: everything in Directory and Maintenance, and the enterprise sections of the others, goes
    // under Advanced. Nothing is removed: it is one click further away.
    private static readonly HashSet<string> HomeAdvanced = new(
        Known.Where(pair => pair.Value.Group is Directory or Maintenance).Select(pair => pair.Key)
            .Concat(["Helpdesk", "ProofOfWork", "SecureAccount", "People", "Family"]),
        StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The section's group heading in <paramref name="mode"/>: Home mode moves the directory, maintenance and
    /// enterprise sections under Advanced, and Family accounts too while they're off.
    /// </summary>
    public static string GroupOf(string key, ShipMode mode, bool familyOn = false) =>
        mode != ShipMode.Home ? GroupOf(key)
        : familyOn && string.Equals(key, "Family", StringComparison.OrdinalIgnoreCase) ? PeopleGroup
        : HomeAdvanced.Contains(key) ? Advanced
        : GroupOf(key);

    /// <summary>The section keys Home mode moves under Advanced.</summary>
    internal static IReadOnlyCollection<string> HomeAdvancedKeys => HomeAdvanced;

    /// <summary>Every section key this menu knows.</summary>
    internal static IEnumerable<string> KnownKeys => Known.Keys;

    /// <summary>The heading for the guided setup's menu entry, which isn't a settings section.</summary>
    public static string GuidedSetupGroup(ShipMode mode) => mode == ShipMode.Home ? Advanced : Maintenance;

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
