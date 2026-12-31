namespace Ship.Channel;

/// <summary>
/// The Account and Organization tabs of a user's page in the admin console (ADUC's Account, Organization, Telephones and
/// Address tabs), and the password rules shown when resetting a password. Like <see cref="AdminObjectOperations"/>, every
/// call takes the admin's session, runs as the admin (S4U) and names users by objectGUID only, so they aren't offered in
/// direct LDAP mode (<see cref="AdminErrorCodes.ObjectsUnavailable"/>), except <see cref="PasswordRules"/>.
/// </summary>
public static class AdminAccountOperations
{
    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminAccountTab"/>.</summary>
    public const string Get = "admin.users.account.get";

    /// <summary><see cref="AdminAccountChangeRequest"/> → <see cref="AdminAccountTab"/>.</summary>
    public const string Change = "admin.users.account.change";

    /// <summary><see cref="AdminObjectRequest"/> → <see cref="AdminOrganizationTab"/>.</summary>
    public const string GetOrganization = "admin.users.organization.get";

    /// <summary><see cref="AdminOrganizationChangeRequest"/> → <see cref="AdminOrganizationTab"/>, applied as the admin in one change.</summary>
    public const string ChangeOrganization = "admin.users.organization.change";

    /// <summary>
    /// <see cref="AdminUserRequest"/> → <see cref="AdminPasswordRules"/>: the rules a new password for this user must meet (the
    /// fine-grained password policy that applies to them, or the domain's), and where a reset notice would go.
    /// </summary>
    public const string PasswordRules = "admin.users.passwordRules";
}

/// <summary>The names <see cref="AdminAccountTab.Locked"/> and <see cref="AdminAccountTab.Unread"/> use for each part of the Account tab.</summary>
public static class AdminAccountFields
{
    public const string AccountExpires = "accountExpires";
    public const string LogonHours = "logonHours";
    public const string Workstations = "userWorkstations";

    /// <summary>The account options kept in userAccountControl.</summary>
    public const string Options = "userAccountControl";

    /// <summary>"User must change password at next logon" (pwdLastSet).</summary>
    public const string MustChangePassword = "pwdLastSet";

    /// <summary>"This account supports Kerberos AES 128/256 bit encryption".</summary>
    public const string EncryptionTypes = "msDS-SupportedEncryptionTypes";

    /// <summary>"User cannot change password", kept in the account's permissions rather than an attribute.</summary>
    public const string CannotChangePassword = "cannotChangePassword";
}

/// <summary>The account options ADUC shows as checkboxes (except the two about the password, which are in <see cref="AdminAccountState"/>).</summary>
/// <param name="UseDesKeyOnly">Legacy: shown, and can be turned off, but SHIP never turns it on.</param>
public sealed record AdminAccountOptions(
    bool PasswordNeverExpires = false,
    bool ReversibleEncryption = false,
    bool Disabled = false,
    bool SmartCardRequired = false,
    bool NotDelegated = false,
    bool UseDesKeyOnly = false,
    bool NoPreauthRequired = false,
    bool Aes128 = false,
    bool Aes256 = false);

/// <summary>Everything the Account tab edits, as read or as the admin wants it.</summary>
/// <param name="MustChangePassword">pwdLastSet is 0 and the password isn't set never to expire (Windows ignores it then).</param>
/// <param name="CannotChangePassword">From the account's permissions; null when they couldn't be read (or, in a change, when it stays as it is).</param>
/// <param name="AccountExpires">The stored FILETIME (0 or <see cref="long.MaxValue"/> mean never); null when the attribute isn't set.</param>
/// <param name="LogonHours">The 21-byte logonHours bitmap as hex (UTC-based, bit 0 of byte 0 is Sunday 00:00 UTC); null when not set (any time).</param>
/// <param name="Workstations">The computers (NetBIOS names) the account may sign in to; empty for all of them.</param>
public sealed record AdminAccountState(
    AdminAccountOptions Options,
    bool MustChangePassword,
    bool? CannotChangePassword,
    long? AccountExpires,
    string? LogonHours,
    IReadOnlyList<string> Workstations);

/// <summary>A user's Account tab as the admin can read it.</summary>
/// <param name="UserAccountControl">The raw value, for showing what else is set.</param>
/// <param name="EditingNote">Why nothing here can be changed (a critical or protected account, or the admin's own), when that's the case.</param>
/// <param name="Locked">Parts (<see cref="AdminAccountFields"/>) that can't be changed here, with why.</param>
/// <param name="Unread">Parts whose values SHIP didn't read (the broker policy hides them).</param>
/// <param name="MustChangeWaiting">
/// pwdLastSet is 0 but the password is set never to expire, so Windows ignores it for now: turning off "Password never
/// expires" makes the user change their password at next logon.
/// </param>
/// <param name="OwnAccount">
/// It's the admin's own account. When it can be changed (Admin:AllowSelfChanges), every change needs a recent sign-in, the
/// account can't be disabled, and changes that could lock the admin out need their confirmation.
/// </param>
public sealed record AdminAccountTab(
    AdminObjectSummary Target,
    AdminAccountState State,
    long UserAccountControl,
    long? EncryptionTypes,
    string? EditingNote,
    IReadOnlyDictionary<string, string> Locked,
    IReadOnlyList<string> Unread,
    bool MustChangeWaiting = false,
    bool OwnAccount = false);

/// <summary>
/// Payload of <see cref="AdminAccountOperations.Change"/>. Only what differs between <see cref="Seen"/> (the tab as it was
/// read) and <see cref="Wanted"/> changes. Account options are changed bit by bit, so options someone else changed meanwhile
/// are kept; expiry, logon hours and workstations are refused if they changed since they were read.
/// </summary>
/// <param name="ConfirmSelfLockout">
/// The admin confirmed a change to their own account that could lock them out, after
/// <see cref="AdminErrorCodes.SelfLockoutUnconfirmed"/> explained why.
/// </param>
public sealed record AdminAccountChangeRequest(SessionRequest Session, string Target, AdminAccountState Seen, AdminAccountState Wanted, bool ConfirmSelfLockout = false)
{
    public override string ToString() => $"{nameof(AdminAccountChangeRequest)} {{ Target = {Target} }}";
}

/// <summary>A user's organization, telephones and address, as attribute rows with what may be changed.</summary>
/// <param name="EditingNote">Why nothing here can be changed, when that's the case.</param>
/// <param name="Fields">The organization, telephone and address attributes the user's classes allow, set or not.</param>
/// <param name="DirectReports">The people whose manager this user is (directReports), as far as the admin can see them.</param>
/// <param name="DirectReportsTruncated">More direct reports exist than are listed.</param>
/// <param name="DirectReportsNote">Why direct reports aren't shown, when they aren't (the broker policy hides them).</param>
/// <param name="Parents">This user's parents, when family accounts are on and name them in secretary; null otherwise (the manager is the parent).</param>
/// <param name="Children">The kids naming this user in secretary, as far as the admin can see them; null like <paramref name="Parents"/>.</param>
/// <param name="ChildrenTruncated">More children may exist than are listed.</param>
/// <param name="ParentsNote">Why parents and children aren't shown, when they aren't.</param>
public sealed record AdminOrganizationTab(
    AdminObjectSummary Target,
    string? EditingNote,
    IReadOnlyList<AdminAttributeRow> Fields,
    IReadOnlyList<AdminObjectSummary> DirectReports,
    bool DirectReportsTruncated,
    string? DirectReportsNote = null,
    IReadOnlyList<AdminObjectSummary>? Parents = null,
    IReadOnlyList<AdminObjectSummary>? Children = null,
    bool ChildrenTruncated = false,
    string? ParentsNote = null)
{
    public const int MaxDirectReports = 200;
}

/// <summary>Payload of <see cref="AdminAccountOperations.ChangeOrganization"/>: edits like the attribute editor's, to organization attributes only.</summary>
public sealed record AdminOrganizationChangeRequest(SessionRequest Session, string Target, IReadOnlyList<AdminAttributeEdit> Changes)
{
    public override string ToString() => $"{nameof(AdminOrganizationChangeRequest)} {{ Target = {Target}, Changes = [{string.Join(", ", Changes?.Select(change => change?.Name) ?? [])}] }}";
}

/// <summary>The rules for a new password for one user, and whether they can be told about a reset.</summary>
/// <param name="FineGrainedPolicy">The name of the fine-grained password policy (PSO) that applies, when one does and the admin can read it.</param>
/// <param name="FineGrainedPolicyUnreadable">A fine-grained policy applies but the admin can't read it: <see cref="Policy"/> is the domain's, and the domain controller decides.</param>
/// <param name="NotifyAddress">The user's recovery email, partly hidden (<c>j***@example.net</c>), when a reset notice can be sent there; null when it can't (no address, or mail isn't set up).</param>
/// <param name="FineGrainedPolicyId">The objectGUID of that policy (msDS-ResultantPSO), for a link to it, when one applies.</param>
public sealed record AdminPasswordRules(PasswordPolicy Policy, string? FineGrainedPolicy, bool FineGrainedPolicyUnreadable, string? NotifyAddress, Guid? FineGrainedPolicyId = null);
