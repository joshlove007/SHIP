using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Questions;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// The Delegate control wizard's common tasks, like ADUC's (delegwiz.inf) plus LAPS and BitLocker. Each entry names what
/// it's limited to by name (an attribute, class or extended right), resolved against the forest's schema when it's used:
/// a name that doesn't resolve makes the task unavailable rather than grant something else.
/// </summary>
public static class DelegationTasks
{
    /// <summary>One entry of a task.</summary>
    /// <param name="ObjectType">What it's limited to: <c>attribute:name</c>, <c>class:name</c>, <c>right:cn</c> or <c>set:cn</c>; null for all of it.</param>
    /// <param name="AppliesTo">The class of descendants it applies to; null for this OU and everything below it.</param>
    /// <param name="Optional">Left out when the forest doesn't have it (LAPS has two schemas); the task needs at least one of its entries.</param>
    public sealed record TaskEntry(int Mask, string? ObjectType, string? AppliesTo, bool Optional = false);

    /// <param name="Warning">Shown when the task is chosen, for tasks that hand out secrets or full control.</param>
    public sealed record DelegationTask(string Key, string Name, string Description, IReadOnlyList<TaskEntry> Entries, string? Warning = null);

    private const int ReadWrite = AccessRights.ReadProperty | AccessRights.WriteProperty;
    private const int ReadSecret = AccessRights.ReadProperty | AccessRights.ControlAccess;

    public static IReadOnlyList<DelegationTask> All { get; } =
    [
        new("reset-passwords", "Reset user passwords and force password change at next sign-in",
            "Reset Password on user accounts, and read and write pwdLastSet.",
            [new(AccessRights.ControlAccess, "right:User-Force-Change-Password", "user"), new(ReadWrite, "attribute:pwdLastSet", "user")]),
        new("unlock-accounts", "Unlock user accounts", "Read and write lockoutTime on user accounts.",
            [new(ReadWrite, "attribute:lockoutTime", "user")]),
        new("read-user-info", "Read all user information", "Read on user accounts: list them and read every property that isn't confidential.",
            [new(AccessRights.Read, null, "user")]),
        new("manage-users", "Create, delete and manage user accounts",
            "Create and delete user objects here and in OUs below, and full control of user accounts.",
            [new(AccessRights.CreateChild | AccessRights.DeleteChild, "class:user", null), new(AccessRights.FullControl, null, "user")],
            "Full control of user accounts lets them take over any account in this OU that isn't protected, including changing its permissions."),
        new("manage-groups", "Create, delete and manage groups",
            "Create and delete group objects here and in OUs below, and full control of groups.",
            [new(AccessRights.CreateChild | AccessRights.DeleteChild, "class:group", null), new(AccessRights.FullControl, null, "group")],
            "Full control of groups lets them add anyone to any group in this OU that isn't protected."),
        new("group-membership", "Modify the membership of a group", "Read and write member on groups.",
            [new(ReadWrite, "attribute:member", "group")]),
        new("join-computers", "Join computers to the domain in this OU",
            "Create computer objects here and in OUs below; on computers, reset the password, write account restrictions and the validated DNS host name and service principal names.",
            [
                new(AccessRights.CreateChild, "class:computer", null),
                new(AccessRights.ControlAccess, "right:User-Force-Change-Password", "computer"),
                new(ReadWrite, "set:User-Account-Restrictions", "computer"),
                new(AccessRights.Self, "right:Validated-DNS-Host-Name", "computer"),
                new(AccessRights.Self, "right:Validated-SPN", "computer"),
            ],
            "Writing account restrictions on computers in this OU (userAccountControl, resource-based delegation) can let them take those computers over."),
        new("read-laps", "Read LAPS passwords",
            "Read the local administrator passwords Windows LAPS and legacy LAPS keep on computers.",
            [
                new(ReadSecret, "attribute:msLAPS-Password", "computer", Optional: true),
                new(ReadSecret, "attribute:msLAPS-EncryptedPassword", "computer", Optional: true),
                new(ReadSecret, "attribute:msLAPS-EncryptedPasswordHistory", "computer", Optional: true),
                new(ReadSecret, "attribute:ms-Mcs-AdmPwd", "computer", Optional: true),
            ],
            "They can read the local administrator password of every computer in this OU (encrypted Windows LAPS passwords still need them to be an authorized decryptor)."),
        new("read-bitlocker", "Read BitLocker recovery keys",
            "Read the BitLocker recovery information stored under computers.",
            [
                new(AccessRights.Read, null, "msFVE-RecoveryInformation"),
                new(ReadSecret, "attribute:msFVE-RecoveryPassword", "msFVE-RecoveryInformation"),
                new(ReadSecret, "attribute:msFVE-KeyPackage", "msFVE-RecoveryInformation"),
            ],
            "They can unlock the BitLocker-encrypted drives of every computer in this OU."),
    ];

    public static DelegationTask? Find(string key) => All.FirstOrDefault(task => string.Equals(task.Key, key, StringComparison.Ordinal));

    /// <summary>The key of the Helpdesk preset (<see cref="Helpdesk"/>), which follows the broker policy rather than a fixed list.</summary>
    public const string HelpdeskKey = "helpdesk";

    /// <summary>Whether <paramref name="key"/> names a task the wizard offers: one of <see cref="All"/> or the Helpdesk preset.</summary>
    public static bool IsKnown(string? key) => key is not null && (key == HelpdeskKey || key == FamilyKey || Find(key) is not null);

    /// <summary>The key of the Family preset (<see cref="Family"/>).</summary>
    public const string FamilyKey = "family";

    /// <summary>
    /// The Family preset, for the parents' group on the kids' OUs: exactly what My family does in Active Directory as the
    /// parent (S4U). Reset Password for setting a kid's password, reading and writing logonHours for extensions, and reading
    /// and writing userAccountControl for pausing; reading lastLogonTimestamp and lockoutTime for what My family shows. SHIP
    /// itself narrows it to each parent's own kids. Null with no reason while family accounts are off (the wizard doesn't
    /// offer it), and with why while the Family section can't be used.
    /// </summary>
    public static (DelegationTask? Task, string? Unavailable) Family(FamilyPolicy? family)
    {
        if (family is null)
        {
            return (null, "The Family settings can't be used right now, so SHIP can't tell what parents need.");
        }

        if (!family.Enabled)
        {
            return (null, null);
        }

        List<TaskEntry> entries =
        [
            new(AccessRights.ControlAccess, "right:User-Force-Change-Password", "user"),
            new(ReadWrite, "attribute:logonHours", "user"),
            new(ReadWrite, "attribute:userAccountControl", "user"),
            new(AccessRights.ReadProperty, "attribute:lastLogonTimestamp", "user", Optional: true),
            new(AccessRights.ReadProperty, "attribute:lockoutTime", "user", Optional: true),
        ];
        return (new DelegationTask(FamilyKey, "Family",
            "Exactly what parents do from My family, as the parent, on user accounts: Reset Password; read and write logonHours and userAccountControl; read lastLogonTimestamp and lockoutTime. SHIP only lets each parent act on their own kids.",
            entries,
            "They can write userAccountControl on every user in this OU, which holds other account options too (such as \"password not required\"); SHIP only ever switches the disabled flag. Give it to the parents' group on the kids' OUs only, and keep parents' and admins' accounts out of those OUs."), null);
    }

    /// <summary>
    /// The Helpdesk preset: exactly what SHIP's helpdesk does in Active Directory as the helpdesk user (S4U), for the actions the
    /// <c>Helpdesk</c> section allows. Reset Password and pwdLastSet for password resets (must change at next sign-in), pwdLastSet
    /// also for clearing answers or authenticators SHIP keeps in its own files (the AD right those changes need), lockoutTime
    /// for unlocking, reading userAccountControl and the profile fields the card shows, and writing the security answers or
    /// authenticator attribute only when SHIP keeps them in one and the helpdesk may clear or reset them. Nothing else: the
    /// broker reads recovery details, answers and group membership with its own rights. Null (with why) when the Helpdesk
    /// section can't be used or leaves nothing for Active Directory to delegate.
    /// </summary>
    public static (DelegationTask? Task, string? Unavailable) Helpdesk(
        HelpdeskPolicy? helpdesk, SecurityQuestionsPolicy? questions, AuthenticatorPolicy? authenticator, Passkeys.PasskeyPolicy? passkeys = null)
    {
        if (helpdesk is null)
        {
            return (null, "The Helpdesk settings can't be used right now, so SHIP can't tell what the helpdesk needs.");
        }

        var entries = new List<TaskEntry>();
        var parts = new List<string>();
        if (helpdesk.AllowPasswordReset)
        {
            entries.Add(new(AccessRights.ControlAccess, "right:User-Force-Change-Password", "user"));
            entries.Add(new(ReadWrite, "attribute:pwdLastSet", "user"));
            parts.Add("Reset Password and read and write pwdLastSet");
        }
        else if ((helpdesk.AllowClearQuestions && questions is { Enabled: true } && questions.Storage != ResponseStorage.DirectoryAttribute) ||
                 (helpdesk.AllowResetAuthenticator && authenticator is { Enabled: true } && authenticator.Storage != AuthenticatorStorage.DirectoryAttribute) ||
                 (helpdesk.AllowResetAuthenticator && passkeys is { Enabled: true }))
        {
            // Answers, authenticators or passkeys in SHIP's files are only cleared where the helpdesk user may write pwdLastSet (HelpdeskFileSecrets).
            entries.Add(new(ReadWrite, "attribute:pwdLastSet", "user"));
            parts.Add("read and write pwdLastSet");
        }

        if (helpdesk.AllowUnlock)
        {
            entries.Add(new(ReadWrite, "attribute:lockoutTime", "user"));
            parts.Add("read and write lockoutTime");
        }

        var secrets = new List<string>();
        if (helpdesk.AllowClearQuestions && questions is { Enabled: true, Storage: ResponseStorage.DirectoryAttribute, ValidAttribute: { } answers })
        {
            entries.Add(new(AccessRights.WriteProperty, $"attribute:{answers}", "user"));
            secrets.Add(answers);
        }

        if (helpdesk.AllowResetAuthenticator && authenticator is { Enabled: true, Storage: AuthenticatorStorage.DirectoryAttribute, ValidAttribute: { } secret })
        {
            entries.Add(new(AccessRights.WriteProperty, $"attribute:{secret}", "user"));
            secrets.Add(secret);
        }

        if (entries.Count == 0)
        {
            return (null, "The Helpdesk settings allow nothing Active Directory has to delegate (no password resets or unlocking, and no answers or authenticators kept in an attribute).");
        }

        if (secrets.Count > 0)
        {
            parts.Add("write " + string.Join(" and ", secrets.Distinct(StringComparer.OrdinalIgnoreCase)));
        }

        // Reading what the card shows; left out quietly where the schema doesn't have one, which only ever grants less.
        List<string> read = ["userAccountControl", .. helpdesk.ProfileFields.OfType<string>().Select(field => field.Trim()).Where(HelpdeskPolicy.FieldLabels.ContainsKey)];
        read = [.. read.Distinct(StringComparer.OrdinalIgnoreCase)];
        entries.AddRange(read.Select(name => new TaskEntry(AccessRights.ReadProperty, $"attribute:{name}", "user", Optional: true)));
        parts.Add("read " + string.Join(", ", read));

        var warning = secrets.Count == 0
            ? null
            : $"They can write {string.Join(" and ", secrets.Distinct(StringComparer.OrdinalIgnoreCase))} on every user in this OU, so they can clear or replace those users' security answers or authenticator. Keep helpdesk accounts out of this OU: SHIP refuses authenticator sign-ins for anyone who can write their own.";
        return (new DelegationTask(HelpdeskKey, "Helpdesk",
            $"Exactly what SHIP's helpdesk does as the helpdesk user, as the Helpdesk settings are now, on user accounts: {string.Join("; ", parts)}.", entries, warning), null);
    }
}
