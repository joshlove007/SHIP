using System.ComponentModel.DataAnnotations;
using Ship.Core.Directory;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The <c>Admin</c> section of the broker policy (<c>policy.json</c> on the DC): who may use the directory admin console,
/// and how careful it is.
/// </summary>
/// <example>
/// <code>
/// "Admin": {
///   "Group": "SHIP Admins",
///   "RequireFreshSignIn": true,
///   "ProtectedActionMaxSignInAge": "00:15:00",
///   "AllowProtectedAccounts": true,
///   "AllowSelfChanges": false,
///   "AllowedNetworks": [ "192.168.1.0/24" ],
///   "AllowAttributeEditing": true,
///   "ReadOnlyAttributes": [],
///   "HiddenAttributes": [ "employeeNumber" ],
///   "AllowLapsReveal": true,
///   "AllowBitLockerReveal": true,
///   "RevealMaxSignInAge": "00:15:00"
/// }
/// </code>
/// </example>
[SettingsSection("Directory admin", Description = "Who may use the directory admin console and these settings, and how careful SHIP is with sensitive changes.", Order = 10)]
public sealed class AdminPolicy : IValidatableObject
{
    public const string SectionName = "Admin";

    /// <summary>
    /// The AD group (sAMAccountName or distinguished name) whose members, directly or through nested groups, may use the
    /// console. Default: none, which switches the console off.
    /// </summary>
    [Display(Name = "Admin group", Description = "Members, including members of nested groups, may use the directory admin console and Settings. Everything they do still runs with their own Active Directory permissions.", Order = 10)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(256)]
    public string? Group { get; set; }

    /// <summary>
    /// Whether admin changes ask for a recent sign-in at all (the age is <see cref="ProtectedActionMaxSignInAge"/> and the other
    /// <c>...MaxSignInAge</c> settings). Off, a signed-in session with the right role is proof enough, except for the few actions
    /// that always ask (see <see cref="AdminGate.HasStrictRecentSignIn"/>). The sign-in itself, with its second factor, is
    /// untouched. Default: on, so nothing changes until an admin turns it off.
    /// </summary>
    [Display(Name = "Ask for a fresh sign-in before admin changes", Description = "On: password resets, creating users, changing settings and other sensitive changes need a recent sign-in (the age is below), and older sessions are sent through sign-in again first. Off: being signed in with the right role is enough, so admins are not asked to sign in again; the second factor at sign-in itself still applies. Even when off, these still need a fresh sign-in: changes to protected accounts and groups (adminCount=1, such as Domain Admins) to your own account and to accounts in the SHIP admin group or a group inside it, including in bulk actions, imports and password policies (signing yourself out everywhere never needs one); any change to who is delegated control of an OU; adding anyone to the SHIP admin group or a group inside it, including by making a group inside it a security group; every restore from the Recycle Bin; Connect an app and changes to the accounts it made; changes to who SHIP trusts (the Directory admin settings, Sign in with Microsoft, the settings of apps that sign in with SHIP, the direct LDAP connection and rules, audit forwarding, unpairing the broker and pairing or changing portals); saving or resetting the settings that could be used to take over an account (Mail, Emails, Notifications, Push channels, Password recovery, Security questions, Authenticator, Helpdesk, Family, Registration and Profile editing); showing LAPS passwords and BitLocker keys, and OIDC signing keys. Turning this off needs a fresh sign-in; turning it on does not.", Order = 19)]
    public bool RequireFreshSignIn { get; set; } = true;

    /// <summary>
    /// Password resets, and any action on a protected account (adminCount=1), need a session that signed in at most this
    /// long ago. Older sessions are sent back through sign-in first. Default: 15 minutes.
    /// </summary>
    [Display(Name = "Recent sign-in for sensitive changes", Description = "Password resets, changes to protected accounts and changes to these settings need a sign-in at most this old (when fresh sign-ins are asked for above; protected accounts always are). Older sessions are sent through sign-in again first.", Order = 20)]
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan ProtectedActionMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Lets admins act on protected accounts (adminCount=1) at all. AD's own permissions still apply. Default: on.</summary>
    [Display(Name = "Allow changes to protected accounts", Description = "Accounts with adminCount=1, such as members of Domain Admins. Active Directory's own permissions still apply.", Order = 30)]
    public bool AllowProtectedAccounts { get; set; } = true;

    /// <summary>
    /// Lets an admin change their own account in the console's Account, Organization and All attributes tabs, even though it's
    /// protected and <see cref="AllowProtectedAccounts"/> is off. It always needs a recent sign-in and is recorded (event
    /// 7602). Whatever this says, SHIP never lets admins disable or delete their own account, take themselves out of the admin
    /// group (directly or by changing their primary group), or make themselves change a password they can't change, and asks
    /// them to confirm expiry, logon hours, "Log on to" and smart card changes that could lock them out. Default: off.
    /// </summary>
    [Display(Name = "Let admins change their own account", Description = "Lets an admin change their own account in the Account, Organization and All attributes tabs, even when it's protected and changes to protected accounts are off. It always needs a recent sign-in and is recorded in the event log. SHIP still never lets admins disable or delete their own account or take themselves out of the admin group, and asks them to confirm changes that could lock them out.", Order = 35)]
    public bool AllowSelfChanges { get; set; }

    /// <summary>
    /// Address ranges (CIDR, such as <c>192.168.1.0/24</c> or <c>fd00::/8</c>; a single address counts as one) the directory admin
    /// console and Settings may be used from, by the client address the portal reports with each request (behind a reverse
    /// proxy, the address a trusted proxy forwards; an address the portal isn't sure of counts as outside). Self-service pages
    /// stay available everywhere. Settings refuses a list that leaves out the address of the admin saving it. Default: none,
    /// which allows any address.
    /// </summary>
    [Display(Name = "Allowed networks", Description = "The directory admin console, the helpdesk and Settings only work from these address ranges, for example 192.168.1.0/24 or fd00::/8 (a single address counts too). Leave it empty to allow any address. Sign-in, password changes, My profile and People keep working from anywhere. You can't save a list that leaves out the address you're using now.", Order = 15)]
    [MaxLength(100)]
    public IReadOnlyList<string> AllowedNetworks { get; set; } = [];

    /// <summary>
    /// Lets admins change values in the All attributes tab. Active Directory's permissions still decide what each admin may
    /// change. When off, the tab only shows values. Default: on.
    /// </summary>
    [Display(Name = "Edit attributes", Description = "Lets admins change values in the All attributes tab. Active Directory's own permissions still decide what each admin may change. When off, the tab only shows values.", GroupName = "All attributes", Order = 40)]
    public bool AllowAttributeEditing { get; set; } = true;

    /// <summary>
    /// Attributes the All attributes tab shows but never changes, on top of the ones SHIP never edits (identifiers and what
    /// Active Directory keeps itself). Default: none.
    /// </summary>
    [Display(Name = "Read-only attributes", Description = "Shown but never changed in the All attributes tab, on top of the ones SHIP never edits (identifiers and what Active Directory keeps itself).", GroupName = "All attributes", Order = 50)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(200)]
    public IReadOnlyList<string> ReadOnlyAttributes { get; set; } = [];

    /// <summary>
    /// Attributes whose values the group, computer and OU pages and the All attributes tab never read or show, for example
    /// ones holding personal data. Passwords, security answers and authenticator secrets are never read anyway, and LAPS passwords and
    /// BitLocker keys only by their own Show buttons (which skip hidden attributes too). Default: none.
    /// </summary>
    [Display(Name = "Hidden attributes", Description = "Never read or shown on the group, computer and OU pages or in the All attributes tab, for example attributes holding personal data. Passwords, security answers and authenticator secrets are never read anyway, and LAPS passwords and BitLocker keys only by their own Show buttons on computer pages, which leave hidden attributes out too.", GroupName = "All attributes", Order = 60)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(200)]
    public IReadOnlyList<string> HiddenAttributes { get; set; } = [];

    /// <summary>
    /// Lets admins show a computer's Windows LAPS (or legacy LAPS) password on its page. Active Directory's permissions still
    /// decide who can read it, and each time it's shown is recorded. Default: on.
    /// </summary>
    [Display(Name = "Show LAPS passwords", Description = "Lets admins show a computer's local administrator password from Windows LAPS or legacy LAPS. Active Directory's own permissions still decide who can read it, and every time it's shown is recorded in the event log.", GroupName = "LAPS and BitLocker", Order = 70)]
    public bool AllowLapsReveal { get; set; } = true;

    /// <summary>
    /// Lets admins show BitLocker recovery passwords stored for a computer. Active Directory's permissions still decide who can
    /// read them, and each time one is shown is recorded. Default: on.
    /// </summary>
    [Display(Name = "Show BitLocker recovery keys", Description = "Lets admins show the BitLocker recovery passwords stored for a computer. Active Directory's own permissions still decide who can read them, and every time one is shown is recorded in the event log.", GroupName = "LAPS and BitLocker", Order = 80)]
    public bool AllowBitLockerReveal { get; set; } = true;

    /// <summary>Showing a LAPS password or a BitLocker recovery key needs a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in to show them", Description = "Showing a LAPS password or a BitLocker recovery key needs a sign-in at most this old. Older sessions are sent through sign-in again first.", GroupName = "LAPS and BitLocker", Order = 90)]
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan RevealMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// What the broker reads to decide what's allowed (protected, critical, which object it is, whether a deleted object can be
    /// restored and where to, and whether a change to an admin's own account would make them change a password they can't).
    /// Hiding one would make protected and critical objects look ordinary, or such a change look safe, so they can't be hidden.
    /// </summary>
    public static IReadOnlySet<string> DecisionAttributes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "objectGUID", "objectClass", "objectSid", "sAMAccountName", "userAccountControl", "adminCount", "isCriticalSystemObject",
        "allowedAttributes", "allowedAttributesEffective", "showInAdvancedViewOnly", "isDeleted", "isRecycled", "lastKnownParent", "msDS-LastKnownRDN", "pwdLastSet",
    };

    /// <summary>
    /// Attributes that can't be named as where secrets are kept (SecurityQuestions or Authenticator <c>Attribute</c>): the
    /// console never reads those, so a decision attribute (or group membership) named there would make protected and
    /// critical objects look ordinary.
    /// </summary>
    public static IReadOnlySet<string> NotForSecrets { get; } =
        new HashSet<string>(DecisionAttributes.Concat(["memberOf", "member", "primaryGroupID", "distinguishedName", "nTSecurityDescriptor"]), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Whether an attribute can't be where SecurityQuestions or Authenticator keep their secrets: it's one SHIP decides with
    /// (<see cref="NotForSecrets"/>), or it already holds another secret or what goes with one: passwords and keys
    /// (<see cref="AdminAttributeRules.NeverRead"/>, except PWM's own answer and authenticator attributes), and anything of
    /// LAPS, BitLocker, the KDS root keys or TPM owner information.
    /// </summary>
    public static bool IsReservedFromSecrets(string attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        var name = attribute.Trim();
        return NotForSecrets.Contains(name) ||
               (AdminAttributeRules.NeverRead.Contains(name) && !PwmSecretAttributes.Contains(name)) ||
               SecretFamilies.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly HashSet<string> PwmSecretAttributes = new(StringComparer.OrdinalIgnoreCase) { "pwmResponseSet", "pwmOtpSecret" };

    private static readonly string[] SecretFamilies = ["msLAPS-", "ms-Mcs-AdmPwd", "msFVE-", "msKds-", "msTPM-"];

    public bool ConsoleEnabled => !string.IsNullOrWhiteSpace(Group);

    /// <summary>
    /// Whether <paramref name="configured"/> (an <see cref="Group"/> value) names this group: by sAMAccountName, or by DN compared
    /// the way LDAP does (<see cref="LdapDn.AreEqual"/>, so <c>CN=Ops\2C East</c> and <c>CN=Ops\, East</c> are the same group).
    /// </summary>
    public static bool Names(string? configured, string? samAccountName, string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var name = configured?.Trim();
        return !string.IsNullOrEmpty(name) &&
               (string.Equals(name, samAccountName, StringComparison.OrdinalIgnoreCase) ||
                (name.Contains('=', StringComparison.Ordinal) && LdapDn.AreEqual(name, distinguishedName)));
    }

    /// <summary>Whether this policy's admin group is the one with this sAMAccountName or DN.</summary>
    public bool IsAdminGroup(string? samAccountName, string distinguishedName) => Names(Group, samAccountName, distinguishedName);

    public IReadOnlySet<string> ReadOnly => ToSet(ReadOnlyAttributes);

    public IReadOnlySet<string> Hidden => ToSet(HiddenAttributes);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (HiddenAttributes.FirstOrDefault(name => DecisionAttributes.Contains(name?.Trim() ?? string.Empty)) is { } needed)
        {
            yield return new ValidationResult($"{needed.Trim()} can't be hidden: SHIP reads it to decide what's allowed.", [nameof(HiddenAttributes)]);
        }

        if (AllowedNetworks.Any(range => AdminNetworks.Parse(range) is null))
        {
            var invalid = AllowedNetworks.First(range => AdminNetworks.Parse(range) is null);
            yield return new ValidationResult(
                $"\"{invalid?.Trim()}\" isn't an address range. Write each one like 192.168.1.0/24 or fd00::/8, starting at the range's first address, or as a single address.",
                [nameof(AllowedNetworks)]);
        }
    }

    /// <summary>Whether a request from <paramref name="clientAddress"/> (as the portal reported it) may use the console and Settings.</summary>
    public bool AllowsAddress(string? clientAddress) => AdminNetworks.Allows(AllowedNetworks, clientAddress);

    private static HashSet<string> ToSet(IEnumerable<string> names) =>
        new(names.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()), StringComparer.OrdinalIgnoreCase);
}
