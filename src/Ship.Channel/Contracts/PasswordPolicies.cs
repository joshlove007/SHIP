namespace Ship.Channel;

/// <summary>
/// Fine-grained password policies (Password Settings Objects, PSOs) in the directory admin console, and the rules that apply
/// to the signed-in user's own password. Like <see cref="AdminObjectOperations"/>, the console's calls take the admin's
/// session, run as the admin (S4U) and name objects by objectGUID only, so they aren't offered in direct LDAP mode
/// (<see cref="AdminErrorCodes.ObjectsUnavailable"/>). Every change needs a recent sign-in.
/// </summary>
public static class PasswordPolicyOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="PasswordPolicyOverview"/>: the domain's rules and every PSO.</summary>
    public const string List = "admin.passwordPolicies.list";

    /// <summary><see cref="AdminObjectRequest"/> → <see cref="PasswordSettingsDetails"/>.</summary>
    public const string Get = "admin.passwordPolicies.get";

    /// <summary><see cref="PasswordSettingsCreateRequest"/> → <see cref="PasswordSettingsCreated"/>.</summary>
    public const string Create = "admin.passwordPolicies.create";

    /// <summary><see cref="PasswordSettingsChangeRequest"/> → <see cref="PasswordSettingsDetails"/>, applied as the admin in one change.</summary>
    public const string Change = "admin.passwordPolicies.change";

    /// <summary><see cref="PasswordSettingsDeleteRequest"/> → <see cref="PasswordSettingsDeleted"/>.</summary>
    public const string Delete = "admin.passwordPolicies.delete";

    /// <summary><see cref="PasswordSettingsAppliesToRequest"/> → <see cref="PasswordSettingsDetails"/>: applies a PSO to users and global security groups, or stops applying it.</summary>
    public const string ChangeAppliesTo = "admin.passwordPolicies.appliesTo";

    /// <summary>
    /// <see cref="SessionRequest"/> → <see cref="OwnPasswordPolicy"/>: the rules a new password for the signed-in user must
    /// meet (their fine-grained password policy, or the domain's), for the change-password checklist.
    /// </summary>
    public const string Own = "password.policy.own";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for fine-grained password policies; the console's shared ones are in <see cref="AdminErrorCodes"/>.</summary>
public static class PasswordPolicyErrorCodes
{
    /// <summary>Creating, changing, deleting and applying policies is turned off in the broker policy.</summary>
    public const string ChangesDisabled = "pso_changes_disabled";

    /// <summary>A setting breaks Active Directory's rules for password policies. The message says which.</summary>
    public const string InvalidSettings = "pso_invalid_settings";

    /// <summary>A policy with that name already exists.</summary>
    public const string NameTaken = "pso_name_taken";

    /// <summary>The Password Settings Container can't be read (the admin can't read it, or the domain is older than Windows Server 2008).</summary>
    public const string Unavailable = "pso_unavailable";

    /// <summary>A policy can only apply to users and global security groups.</summary>
    public const string NotApplicable = "pso_not_applicable";

    /// <summary>The name typed to confirm a delete isn't the policy's name.</summary>
    public const string ConfirmationMismatch = "pso_confirmation_mismatch";

    /// <summary>The policy is protected from accidental deletion.</summary>
    public const string ProtectedFromDeletion = "pso_protected_from_deletion";
}

/// <summary>
/// The settings of a password policy, the domain's or a PSO's. Ages and durations are stored by Active Directory as
/// negative 100 ns intervals; null stands for its "never" value.
/// </summary>
/// <param name="MaximumAge">How long a password lasts; null when passwords never expire.</param>
/// <param name="LockoutThreshold">Failed sign-ins before the account locks; 0 never locks it.</param>
/// <param name="LockoutDuration">How long a lockout lasts; null until an admin unlocks the account.</param>
/// <param name="LockoutObservationWindow">How long failed sign-ins are counted before the count starts again; null when never.</param>
public sealed record PasswordSettings(
    int MinimumLength,
    bool ComplexityRequired,
    bool ReversibleEncryption,
    int HistoryLength,
    TimeSpan MinimumAge,
    TimeSpan? MaximumAge,
    int LockoutThreshold,
    TimeSpan? LockoutDuration,
    TimeSpan? LockoutObservationWindow)
{
    /// <summary>The longest age or duration SHIP writes (100 years).</summary>
    public static TimeSpan MaxInterval { get; } = TimeSpan.FromDays(36500);

    public const int MaxLength = 255;
    public const int MaxHistory = 1024;
    public const int MaxLockoutThreshold = 65535;
}

/// <summary>What an admin edits on a PSO (its name is chosen when it's created).</summary>
/// <param name="Precedence">Lower wins when more than one policy applies; at least 1.</param>
public sealed record PasswordSettingsValues(int Precedence, string? Description, PasswordSettings Settings)
{
    public const int MaxDescriptionLength = 1024;
}

/// <summary>A PSO in a list.</summary>
/// <param name="Precedence">Null when the admin can't read it.</param>
/// <param name="Settings">Null when the admin can't read every setting.</param>
/// <param name="AppliesToCount">Users and groups it's applied to directly (msDS-PSOAppliesTo).</param>
/// <param name="AppliesToTruncated">It applies to more than SHIP read.</param>
public sealed record PasswordSettingsSummary(
    Guid Id,
    string Name,
    string? Description,
    int? Precedence,
    PasswordSettings? Settings,
    int AppliesToCount,
    bool AppliesToTruncated);

/// <summary>The domain's password rules and its fine-grained password policies, lowest precedence first.</summary>
/// <param name="Domain">From the domain object (the Default Domain Policy writes them there); null when it couldn't be read.</param>
/// <param name="Truncated">There are more policies than SHIP lists.</param>
/// <param name="ChangesAllowed">The broker policy lets admins create, change, delete and apply policies.</param>
/// <param name="Note">Why policies can't be listed or created, when they can't.</param>
public sealed record PasswordPolicyOverview(
    PasswordSettings? Domain,
    IReadOnlyList<PasswordSettingsSummary> Policies,
    bool Truncated,
    bool ChangesAllowed,
    string? Note = null)
{
    public const int MaxPolicies = 200;
}

/// <summary>One PSO with who it applies to.</summary>
/// <param name="AppliesTo">The users and groups it's applied to directly, by name; ones the admin can't see are listed by their name in the link.</param>
/// <param name="AppliesToProtected">
/// It applies to a protected account or group (adminCount=1), or to something SHIP couldn't check: changing or deleting
/// it follows the rules for protected accounts.
/// </param>
/// <param name="ProtectedFromDeletion">Null when the permissions couldn't be read.</param>
/// <param name="EditingNote">Why it can't be changed here, when that's the case.</param>
public sealed record PasswordSettingsDetails(
    PasswordSettingsSummary Summary,
    string DistinguishedName,
    DateTimeOffset? Created,
    DateTimeOffset? Modified,
    IReadOnlyList<AdminObjectSummary> AppliesTo,
    bool AppliesToProtected,
    bool? ProtectedFromDeletion,
    bool ChangesAllowed,
    string? EditingNote = null)
{
    public const int MaxListed = 500;
}

/// <summary>Payload of <see cref="PasswordPolicyOperations.Create"/>.</summary>
/// <param name="Name">The PSO's name (its cn), up to 64 characters.</param>
public sealed record PasswordSettingsCreateRequest(SessionRequest Session, string Name, PasswordSettingsValues Values)
{
    public const int MaxNameLength = 64;

    public override string ToString() => $"{nameof(PasswordSettingsCreateRequest)} {{ Name = {Name} }}";
}

/// <param name="Id">The new policy's objectGUID, when it could be read back.</param>
public sealed record PasswordSettingsCreated(Guid? Id, string Name);

/// <summary>
/// Payload of <see cref="PasswordPolicyOperations.Change"/>. Only what differs between <see cref="Seen"/> (as the admin
/// opened it) and <see cref="Wanted"/> changes, and only if it's still what the admin saw; settings someone else changed
/// meanwhile that the admin didn't touch are kept.
/// </summary>
public sealed record PasswordSettingsChangeRequest(SessionRequest Session, string Target, PasswordSettingsValues Seen, PasswordSettingsValues Wanted)
{
    public override string ToString() => $"{nameof(PasswordSettingsChangeRequest)} {{ Target = {Target} }}";
}

/// <summary>Payload of <see cref="PasswordPolicyOperations.Delete"/>.</summary>
/// <param name="ConfirmName">The policy's name, typed by the admin to confirm.</param>
public sealed record PasswordSettingsDeleteRequest(SessionRequest Session, string Target, string ConfirmName);

public sealed record PasswordSettingsDeleted(Guid Id, string Name);

/// <summary>Payload of <see cref="PasswordPolicyOperations.ChangeAppliesTo"/>: every principal is added to (or removed from) the policy's msDS-PSOAppliesTo.</summary>
/// <param name="Principals">objectGUIDs of users and global security groups.</param>
public sealed record PasswordSettingsAppliesToRequest(SessionRequest Session, string Target, IReadOnlyList<string> Principals, bool Add)
{
    public const int MaxPrincipals = 50;
}

/// <summary>The rules a new password for the signed-in user must meet.</summary>
/// <param name="FineGrained">A fine-grained password policy applies to the account, and <see cref="Policy"/> holds its rules.</param>
/// <param name="FineGrainedUnreadable">One applies but couldn't be read: <see cref="Policy"/> is the domain's, and the domain controller checks the real ones.</param>
public sealed record OwnPasswordPolicy(PasswordPolicy Policy, bool FineGrained, bool FineGrainedUnreadable);
