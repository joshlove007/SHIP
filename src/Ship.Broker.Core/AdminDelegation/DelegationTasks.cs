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
}
