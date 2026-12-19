namespace Ship.Channel;

/// <summary>
/// Permissions in the directory admin console: an object's owner and permissions (its DACL) decoded, an estimate of what
/// one account or group may do there, and the Delegate control wizard, which adds permissions to an OU and takes back the
/// ones it can recognize. Like <see cref="AdminObjectOperations"/>, every call takes the admin's session and runs as the
/// admin (S4U), so Active Directory's own permissions decide who may read and change them. None of them are offered in
/// direct LDAP mode.
/// </summary>
public static class AdminDelegationOperations
{
    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminPermissions"/>: the owner and every permission entry, decoded.</summary>
    public const string Permissions = "admin.permissions.get";

    /// <summary><see cref="AdminEffectiveAccessRequest"/> → <see cref="AdminEffectiveAccess"/>: an estimate of what someone may do on an object.</summary>
    public const string EffectiveAccess = "admin.permissions.effective";

    /// <summary><see cref="AdminObjectRequest"/> (an OU) → <see cref="AdminDelegationOptions"/>: the tasks and permissions the wizard offers there.</summary>
    public const string Options = "admin.delegation.options";

    /// <summary><see cref="AdminDelegationRequest"/> → <see cref="AdminDelegationPreview"/>: exactly the entries applying it would add.</summary>
    public const string Preview = "admin.delegation.preview";

    /// <summary><see cref="AdminDelegationRequest"/> with the preview's plan → <see cref="AdminPermissions"/>: adds the entries.</summary>
    public const string Apply = "admin.delegation.apply";

    /// <summary><see cref="AdminDelegationRemoveRequest"/> → <see cref="AdminPermissions"/>: removes delegated entries.</summary>
    public const string Remove = "admin.delegation.remove";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to permissions and delegation.</summary>
public static class AdminDelegationErrorCodes
{
    /// <summary>The Delegate control wizard (and taking delegations back) is turned off in the broker policy.</summary>
    public const string DelegationDisabled = "admin_delegation_disabled";

    /// <summary>Custom permissions are turned off in the broker policy; only the common tasks are offered.</summary>
    public const string CustomDisabled = "admin_delegation_custom_disabled";

    /// <summary>Granting permissions to Everyone, Authenticated Users, Domain Users and the like is turned off in the broker policy.</summary>
    public const string BroadTrusteeDisabled = "admin_delegation_broad_disabled";

    /// <summary>The change comes with warnings the admin hasn't confirmed yet.</summary>
    public const string ConfirmationNeeded = "admin_delegation_confirmation_needed";

    /// <summary>The admin can't read the object's permissions (or the groups of an account, for an estimate).</summary>
    public const string PermissionsUnreadable = "admin_permissions_unreadable";

    /// <summary>The permissions aren't in the order Windows keeps them in, so SHIP doesn't add to them.</summary>
    public const string NotCanonical = "admin_permissions_not_canonical";

    /// <summary>A task or permission that can't be used here (for example LAPS isn't in the schema, or an attribute doesn't exist).</summary>
    public const string TaskUnavailable = "admin_delegation_task_unavailable";

    /// <summary>More entries than one change may add or remove (<c>AdminDelegation:MaxEntriesPerChange</c>).</summary>
    public const string TooMany = "admin_delegation_too_many";

    /// <summary>An entry to remove isn't one SHIP takes back: inherited, a deny entry, or one for a built-in or administrative account.</summary>
    public const string NotRemovable = "admin_delegation_not_removable";
}

/// <summary>Who a permission entry is for.</summary>
/// <param name="Sid">The SID as text.</param>
/// <param name="Name">The account or group name, a well-known name such as Everyone, or the SID when it can't be resolved.</param>
/// <param name="Id">The objectGUID, when it's an object in the domain the admin can see.</param>
/// <param name="IsBroad">It holds (almost) every account: Everyone, Authenticated Users, Domain Users, Users and the like.</param>
/// <param name="IsPrivileged">An administrator or the system itself: Domain Admins, Enterprise Admins, Administrators, SYSTEM, domain controllers.</param>
public sealed record AdminTrustee(string Sid, string Name, Guid? Id = null, AdminObjectKind? Kind = null, bool IsBroad = false, bool IsPrivileged = false);

/// <summary>Exactly one permission entry, as the portal names it to remove it. The broker removes only an entry that matches all of it.</summary>
/// <param name="Mask">The access mask as stored.</param>
/// <param name="Flags">The entry's flags (inheritance) as stored.</param>
/// <param name="ObjectType">The property, property set, extended right or class the entry is limited to.</param>
/// <param name="InheritedObjectType">The class of descendant objects that inherit it.</param>
public sealed record AdminAccessEntrySpec(string Sid, bool Allow, int Mask, int Flags, Guid? ObjectType = null, Guid? InheritedObjectType = null);

/// <summary>One permission entry, decoded the way ADUC's Advanced Security Settings shows it.</summary>
/// <param name="Rights">What it allows or denies, in ADUC's words ("Full control", "Reset password", "Read and write pwdLastSet").</param>
/// <param name="AppliesTo">"This object only", "This object and all descendant objects", "Descendant user objects" and so on.</param>
/// <param name="Inherited">Inherited from a parent (changed there, not here).</param>
/// <param name="Danger">Why the entry is risky (for example full control or changing permissions for an account that isn't an admin), or null.</param>
/// <param name="Removable">An entry the Delegate control wizard could have added, which SHIP can take back here.</param>
/// <param name="Task">The wizard's common task this entry belongs to, when every entry of that task is there for the same account.</param>
public sealed record AdminAccessEntry(
    AdminTrustee Trustee,
    bool Allow,
    IReadOnlyList<string> Rights,
    string AppliesTo,
    bool Inherited,
    AdminAccessEntrySpec Spec,
    string? Danger = null,
    bool Removable = false,
    string? Task = null);

/// <summary>An object's owner and permissions.</summary>
/// <param name="Owner">Null when the owner can't be read.</param>
/// <param name="InheritanceBlocked">"Include inheritable permissions from this object's parent" is off.</param>
/// <param name="Version">Identifies the permissions as read; a removal made from an older copy is refused.</param>
/// <param name="CanDelegate">The Delegate control wizard is offered here (an OU, and turned on in the broker policy).</param>
/// <param name="DelegateBlocker">Why it isn't, for an OU or container where people might expect it.</param>
/// <param name="NamesComplete">False when some rights or object types couldn't be named and are shown as GUIDs.</param>
/// <param name="Unverified">
/// Only in the answer to a delegation or a removal: it was written, but reading the permissions back right after showed
/// something else or nothing (Active Directory changed an entry, or someone wrote at the same moment), so it isn't confirmed.
/// </param>
public sealed record AdminPermissions(
    AdminObjectSummary Target,
    AdminTrustee? Owner,
    bool InheritanceBlocked,
    IReadOnlyList<AdminAccessEntry> Entries,
    string Version,
    bool CanDelegate,
    string? DelegateBlocker,
    bool NamesComplete = true,
    bool Unverified = false);

/// <summary>Payload of <see cref="AdminDelegationOperations.EffectiveAccess"/>.</summary>
/// <param name="Principal">The user, group or computer (objectGUID) to estimate for.</param>
public sealed record AdminEffectiveAccessRequest(SessionRequest Session, string Target, string Principal);

public enum AdminEffectiveDecision
{
    Allowed,
    Denied,
    NotGranted,
}

/// <summary>One right in an estimate, and the entry that decided it.</summary>
public sealed record AdminEffectiveRight(string Name, AdminEffectiveDecision Decision, string? Because = null);

/// <summary>
/// What <see cref="Principal"/> may do on <see cref="Target"/>, worked out from the permissions and the groups the principal
/// is in (tokenGroups): an estimate, since privileges, claims, how they sign in and conditional entries aren't considered.
/// </summary>
/// <param name="GroupCount">How many groups (with nested ones) were counted.</param>
public sealed record AdminEffectiveAccess(AdminObjectSummary Target, AdminTrustee Principal, IReadOnlyList<AdminEffectiveRight> Rights, int GroupCount);

/// <summary>One of the wizard's common tasks.</summary>
/// <param name="Unavailable">Why it can't be used here (for example LAPS isn't in the schema), or null.</param>
public sealed record AdminDelegationTask(string Key, string Name, string Description, string? Unavailable = null, string? Warning = null);

/// <summary>A choice in the custom permissions part of the wizard.</summary>
/// <param name="Warning">Shown next to it when it's risky.</param>
public sealed record AdminDelegationChoice(string Key, string Label, string? Warning = null);

/// <summary>What the Delegate control wizard offers on an OU.</summary>
/// <param name="CustomAllowed">Custom permissions may be chosen (not only the common tasks).</param>
/// <param name="AppliesTo">For custom permissions: which objects they apply to.</param>
/// <param name="GeneralRights">For custom permissions: general rights such as Read or Full control (key as in <see cref="AdminDelegationCustom.Rights"/>).</param>
/// <param name="ExtendedRights">Extended rights and validated writes known to the forest (key <c>right:cn</c> or <c>validated:cn</c>).</param>
/// <param name="BroadTrusteesAllowed">Everyone and Authenticated Users may be picked (with a warning and a recent sign-in).</param>
/// <param name="Notes">Things to know about this OU, such as protected accounts inside that don't inherit permissions.</param>
public sealed record AdminDelegationOptions(
    AdminObjectSummary Target,
    IReadOnlyList<AdminDelegationTask> Tasks,
    bool CustomAllowed,
    IReadOnlyList<AdminDelegationChoice> AppliesTo,
    IReadOnlyList<AdminDelegationChoice> GeneralRights,
    IReadOnlyList<AdminDelegationChoice> ExtendedRights,
    bool BroadTrusteesAllowed,
    int MaxEntries,
    IReadOnlyList<string> Notes);

/// <summary>
/// Custom permissions. <see cref="AppliesTo"/> is <c>this-and-descendants</c>, <c>descendants</c> or <c>class:name</c>
/// (descendant objects of that class). Each right is a general right (<c>read</c>, <c>full-control</c>, ...), or
/// <c>read:attribute</c>, <c>write:attribute</c> (an attribute or property set), <c>create:class</c>, <c>delete:class</c>,
/// <c>right:cn</c> (an extended right) or <c>validated:cn</c> (a validated write).
/// </summary>
public sealed record AdminDelegationCustom(string AppliesTo, IReadOnlyList<string> Rights)
{
    public const int MaxRights = 50;
    public const int MaxRightLength = 140;
}

/// <summary>Payload of <see cref="AdminDelegationOperations.Preview"/> and <see cref="AdminDelegationOperations.Apply"/>.</summary>
/// <param name="Target">The OU (objectGUID).</param>
/// <param name="Trustees">Who gets the permissions: objectGUIDs of users, groups or computers, or <c>everyone</c> / <c>authenticated-users</c>.</param>
/// <param name="Tasks">Keys of common tasks (<see cref="AdminDelegationTask.Key"/>).</param>
/// <param name="Plan">For Apply: <see cref="AdminDelegationPreview.Plan"/> of the preview the admin confirmed.</param>
/// <param name="ConfirmWarnings">For Apply: the admin confirmed the preview's warnings.</param>
public sealed record AdminDelegationRequest(
    SessionRequest Session,
    string Target,
    IReadOnlyList<string> Trustees,
    IReadOnlyList<string> Tasks,
    AdminDelegationCustom? Custom = null,
    string? Plan = null,
    bool ConfirmWarnings = false)
{
    public const int MaxTrustees = 20;
    public const int MaxTasks = 20;
    public const string Everyone = "everyone";
    public const string AuthenticatedUsers = "authenticated-users";
}

/// <summary>Exactly what applying a delegation adds.</summary>
/// <param name="Entries">The entries that would be added, in the order they'd be written.</param>
/// <param name="AlreadyThere">How many of the planned entries are already there, and aren't added again.</param>
/// <param name="Warnings">Risks to confirm before applying (grants to almost everyone, full control, changing permissions, reading secrets).</param>
/// <param name="Plan">Names this plan; Apply refuses if what it would add differs.</param>
public sealed record AdminDelegationPreview(
    AdminObjectSummary Target,
    IReadOnlyList<AdminTrustee> Trustees,
    IReadOnlyList<AdminAccessEntry> Entries,
    int AlreadyThere,
    IReadOnlyList<string> Warnings,
    string Plan);

/// <summary>Payload of <see cref="AdminDelegationOperations.Remove"/>.</summary>
/// <param name="Version"><see cref="AdminPermissions.Version"/> of the permissions the admin looked at.</param>
public sealed record AdminDelegationRemoveRequest(SessionRequest Session, string Target, IReadOnlyList<AdminAccessEntrySpec> Entries, string Version)
{
    public const int MaxEntries = 200;
}
