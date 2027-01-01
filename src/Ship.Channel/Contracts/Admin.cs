namespace Ship.Channel;

/// <summary>
/// The directory admin console. Every operation takes the admin's <see cref="SessionRequest"/>; the broker checks that the
/// session belongs to a member of the configured admin group and then acts as that admin, so Active Directory's own
/// permissions decide what each admin can do.
/// </summary>
public static class AdminOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="AdminCapabilities"/>. Never fails for non-admins; it says so instead.</summary>
    public const string Capabilities = "admin.capabilities";

    /// <summary><see cref="AdminUserSearchRequest"/> → <see cref="AdminUserSearchResult"/>.</summary>
    public const string SearchUsers = "admin.users.search";

    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>.</summary>
    public const string GetUser = "admin.users.get";

    /// <summary><see cref="AdminPasswordResetRequest"/> → <see cref="AdminUserDetails"/>. Always needs a recent sign-in.</summary>
    public const string ResetPassword = "admin.users.resetPassword";

    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>.</summary>
    public const string Unlock = "admin.users.unlock";

    /// <summary><see cref="AdminSetEnabledRequest"/> → <see cref="AdminUserDetails"/>.</summary>
    public const string SetEnabled = "admin.users.setEnabled";

    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>: removes the user's security answers. Always needs a recent sign-in.</summary>
    public const string ClearQuestions = "admin.users.clearQuestions";

    /// <summary>
    /// <see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>: removes the user's authenticator app (and its recovery
    /// codes), for example after a lost phone. Always needs a recent sign-in.
    /// </summary>
    public const string ResetAuthenticator = "admin.users.resetAuthenticator";

    /// <summary>
    /// <see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>: removes every passkey of the user, for example after a
    /// lost phone or security key. Always needs a recent sign-in.
    /// </summary>
    public const string RemovePasskeys = "admin.users.removePasskeys";

    /// <summary>
    /// <see cref="AdminUserRequest"/> → <see cref="AdminUserDetails"/>: checks the admin may act on the user and records it; the
    /// portal then signs out every SHIP session of the account the answer names (its SID).
    /// </summary>
    public const string SignOutSessions = "admin.users.signOutSessions";

    /// <summary>
    /// <see cref="AdminPersonKindRequest"/> → <see cref="AdminUserDetails"/>: what the directory feed tells apps the account is,
    /// overriding SHIP's own rules (C24 1.1 kind). Audited; it never changes the account itself or anyone's access.
    /// </summary>
    public const string SetPersonKind = "admin.users.setPersonKind";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to the admin console. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class AdminErrorCodes
{
    /// <summary>No admin group is configured on the broker, so the console is switched off.</summary>
    public const string ConsoleDisabled = "admin_disabled";

    /// <summary>The signed-in user isn't a member of the admin group.</summary>
    public const string NotAdmin = "admin_not_allowed";

    /// <summary>The action needs a more recent sign-in. The portal sends the admin back through sign-in and returns them.</summary>
    public const string ReauthenticationRequired = "admin_reauth_required";

    /// <summary>No such user, or the admin can't see it.</summary>
    public const string NotFound = "admin_not_found";

    /// <summary>SHIP never acts on this account (krbtgt), or the broker policy turns off actions on protected accounts.</summary>
    public const string ProtectedAccount = "admin_protected_account";

    /// <summary>Active Directory refused the change because the admin lacks the permission.</summary>
    public const string AccessDenied = "admin_access_denied";

    /// <summary>The new password breaks the domain's length or complexity rules.</summary>
    public const string PasswordRejected = "admin_password_rejected";

    /// <summary>The password was reset, but the follow-up change (must change at next sign-in, unlock) wasn't applied.</summary>
    public const string PartiallyApplied = "admin_partially_applied";

    /// <summary>Admins can't disable their own account from the console.</summary>
    public const string SelfAction = "admin_self_action";

    /// <summary>
    /// A change to the admin's own account could lock them out (expiry in the past, no logon hours, "Log on to", smart card
    /// required). The message says why; the portal asks them to confirm and sends it again with the confirmation.
    /// </summary>
    public const string SelfLockoutUnconfirmed = "admin_self_lockout_unconfirmed";

    /// <summary>
    /// The request didn't come from one of the networks <c>Admin:AllowedNetworks</c> allows (or the portal couldn't tell where
    /// it came from), so the directory admin console and Settings refuse it.
    /// </summary>
    public const string OutsideAllowedNetworks = "admin_outside_allowed_networks";

    /// <summary>The change was saved, but SHIP couldn't read the object back afterwards. The page should reload rather than retry.</summary>
    public const string SavedButUnreadable = "admin_saved_unreadable";

    /// <summary>Something SHIP keeps in the broker's data folder for this change can't be read, so nothing was changed.</summary>
    public const string StateUnreadable = "admin_state_unreadable";

    /// <summary>"Must change at next sign-in" can't apply because the account's password is set never to expire.</summary>
    public const string MustChangeNotPossible = "admin_must_change_not_possible";

    /// <summary>The object isn't the kind the operation works on (for example adding members to something that isn't a group).</summary>
    public const string WrongKind = "admin_wrong_kind";

    /// <summary>The object changed since it was read (a value to remove is gone, or a single value was set meanwhile). Reload and try again.</summary>
    public const string ChangedMeanwhile = "admin_changed_meanwhile";

    /// <summary>Active Directory refused a value (it breaks a rule of the attribute or the object).</summary>
    public const string ValueRejected = "admin_value_rejected";

    /// <summary>A value doesn't fit the attribute (wrong type, too long, an unknown object). The message names the attribute.</summary>
    public const string InvalidValue = "admin_invalid_value";

    /// <summary>The attribute can't be changed here: SHIP never edits it, it's computed by Active Directory, or the broker policy makes it read-only.</summary>
    public const string NotEditable = "admin_not_editable";

    /// <summary>Editing attributes is turned off in the broker policy.</summary>
    public const string EditingDisabled = "admin_editing_disabled";

    /// <summary>Groups, computers, OUs, the tree and the attribute editor aren't available with this directory connection (direct LDAP mode).</summary>
    public const string ObjectsUnavailable = "admin_objects_unavailable";

    /// <summary>Account options that can't be used together (for example "must change password" and "cannot change password"). The message says which.</summary>
    public const string ConflictingOptions = "admin_conflicting_options";
}

/// <summary>What the signed-in user may do in the console. The broker still checks every call.</summary>
/// <param name="ConsoleEnabled">False when the broker has no admin group configured.</param>
/// <param name="RecentSignInUntil">
/// Until when this session counts as a recent sign-in for protected actions (password resets, actions on protected accounts).
/// </param>
/// <param name="FreshSignInNotAsked">
/// <c>Admin:ConfirmItsYou</c> is off, so <see cref="RecentSignInUntil"/> is the end of the session and changes that always
/// ask go by <see cref="StrictRecentSignInUntil"/>. A broker without the setting leaves this false.
/// </param>
/// <param name="StrictRecentSignInUntil">The same as <see cref="RecentSignInUntil"/> with fresh sign-ins asked for, whatever the setting says.</param>
/// <param name="DirectoryObjects">Whether groups, computers, OUs, the tree and the attribute editor are offered (not in direct LDAP mode).</param>
/// <param name="ObjectsLimited">
/// <see cref="DirectoryObjects"/> is false but the tree, groups, OUs and creating objects are offered (a broker that works through one
/// service account, such as the Linux broker). A broker that doesn't say offers no more than <see cref="DirectoryObjects"/> says.
/// </param>
/// <param name="OutsideAllowedNetworks">
/// The user is an admin, but the request came from outside <c>Admin:AllowedNetworks</c> (or from an address the portal
/// couldn't be sure of), so <see cref="IsAdmin"/> is false and the console and Settings say they're only available from the
/// allowed networks.
/// </param>
public sealed record AdminCapabilities(
    bool IsAdmin,
    bool ConsoleEnabled,
    DateTimeOffset? RecentSignInUntil,
    bool AllowProtectedAccounts,
    bool DirectoryObjects = true,
    bool OutsideAllowedNetworks = false,
    bool ObjectsLimited = false,
    bool MicrosoftSignInTimeMissing = false,
    bool FreshSignInNotAsked = false,
    DateTimeOffset? StrictRecentSignInUntil = null,
    bool FamilyAccountsOn = false,
    bool FamilyParentIsManager = true,
    bool RegistrationApprovalOn = false)
{
    /// <summary>
    /// The broker offers <see cref="AdminOperations.SetPersonKind"/> and has a directory feed to send it in. False from a broker
    /// that predates it, and in direct LDAP mode.
    /// </summary>
    public bool PersonKindsOffered { get; init; }

    /// <summary>The broker knows the "Confirm it's you" groups, so the two times below are its answer (null: never).</summary>
    public bool ByGroup { get; init; }

    /// <summary>Until when the session may change who SHIP trusts without confirming (the portal's own changes, such as unpairing).</summary>
    public DateTimeOffset? TrustRecentSignInUntil { get; init; }

    /// <summary>
    /// Until when the session has a new step-up for one change to which portals may show SHIP (Dock 1.6 §12.2): asked for
    /// each such change whatever the choices say. Null when there's none (see <see cref="NewStepUpOffered"/>).
    /// </summary>
    public DateTimeOffset? NewStepUpUntil { get; init; }

    /// <summary>The broker asks a new step-up for each change to which portals may show SHIP; false from one that predates it.</summary>
    public bool NewStepUpOffered { get; init; }

    /// <summary>Until when the session may set passwords without confirming.</summary>
    public DateTimeOffset? PasswordResetSignInUntil { get; init; }

    /// <summary>
    /// When the session signed in plus the protected-action age, whatever any "Confirm it's you" choice says: for the few
    /// steps that always need a fresh sign-in, such as approving a home portal. Null from a broker without it, or when the
    /// sign-in time isn't known; then those steps ask for a sign-in.
    /// </summary>
    public DateTimeOffset? ProofUntil { get; init; }

    /// <summary>
    /// Whether the broker sends <see cref="ProofUntil"/>, so a null one means this session's sign-in time isn't known rather
    /// than a broker too old to say.
    /// </summary>
    public bool ProofOffered { get; init; }
}

/// <summary>Payload of <see cref="AdminOperations.SearchUsers"/>. Pages are zero-based; at most <see cref="MaxPageSize"/> results each.</summary>
public sealed record AdminUserSearchRequest(SessionRequest Session, string? Query, int Page = 0, int PageSize = AdminUserSearchRequest.DefaultPageSize)
{
    public const int DefaultPageSize = 25;
    public const int MaxPageSize = 50;
    public const int MaxQueryLength = 128;
}

public sealed record AdminUserSearchResult(IReadOnlyList<AdminUserSummary> Users, int Page, int PageSize, bool HasMore);

/// <summary>
/// One user in a result list. <see cref="Id"/> (the objectGUID) is how the portal names this user in later requests; the
/// broker never acts on a distinguished name the portal sends.
/// </summary>
public sealed record AdminUserSummary(
    Guid Id,
    string Sid,
    string DisplayName,
    string SamAccountName,
    string UserPrincipalName,
    string? Mail,
    string OrganizationalUnit,
    bool Enabled,
    bool LockedOut,
    bool IsProtected);

/// <summary>Payload of <see cref="AdminOperations.GetUser"/> and <see cref="AdminOperations.Unlock"/>.</summary>
/// <param name="Target">The user's objectGUID or SID, as returned in an earlier result.</param>
public sealed record AdminUserRequest(SessionRequest Session, string Target);

public sealed record AdminSetEnabledRequest(SessionRequest Session, string Target, bool Enabled);

/// <summary>Payload of <see cref="AdminOperations.SetPersonKind"/>: <c>true</c> "This is a person", <c>false</c> "Not a person", null SHIP's own rules.</summary>
public sealed record AdminPersonKindRequest(SessionRequest Session, string Target, bool? Person);

/// <summary>Payload of <see cref="AdminOperations.ResetPassword"/>.</summary>
/// <param name="AcceptProblems">
/// After a <see cref="PasswordQualityErrorCodes.Warning"/>: the <see cref="PasswordProblem.Code"/>s the admin was shown and
/// chose to accept. The broker uses the password anyway only when everything it finds now is among them. Only counts when
/// the policy warns about admin resets rather than enforcing the rules.
/// </param>
/// <param name="Notify">Email the user's recovery address that their password was reset (never the password itself), when mail is set up.</param>
public sealed record AdminPasswordResetRequest(
    SessionRequest Session, string Target, string NewPassword, bool MustChangeAtNextSignIn, bool Unlock, IReadOnlyList<string>? AcceptProblems = null, bool Notify = false)
{
    public override string ToString() =>
        $"{nameof(AdminPasswordResetRequest)} {{ Target = {Target}, MustChangeAtNextSignIn = {MustChangeAtNextSignIn}, Unlock = {Unlock}, AcceptProblems = {string.Join(", ", AcceptProblems ?? [])}, Notify = {Notify} }}";
}

public sealed record AdminGroupMembership(string Name, string DistinguishedName);

/// <summary>A user's details as the admin can read them.</summary>
/// <param name="IsProtected">adminCount=1: a member (or former member) of a protected group such as Domain Admins.</param>
/// <param name="IsCritical">An account SHIP never changes (krbtgt).</param>
/// <param name="SecurityQuestionsSet">Whether the user has security answers stored; null when security questions are off.</param>
/// <param name="AuthenticatorSet">Whether the user has an authenticator app set up; null when authenticator apps are off.</param>
/// <param name="PasskeyCount">How many passkeys the user has (with passkeys on or off), -1 when they can't be read; null when not read.</param>
public sealed record AdminUserDetails(
    AdminUserSummary Summary,
    string DistinguishedName,
    string? GivenName,
    string? Surname,
    string? Initials,
    string? Description,
    string? Title,
    string? Department,
    string? Company,
    string? Office,
    string? TelephoneNumber,
    string? Mobile,
    IReadOnlyList<AdminGroupMembership> Groups,
    DateTimeOffset? PasswordLastSet,
    DateTimeOffset? PasswordExpires,
    bool PasswordNeverExpires,
    bool PasswordMustChange,
    DateTimeOffset? LockedOutSince,
    DateTimeOffset? LastLogon,
    DateTimeOffset? Created,
    bool IsCritical,
    bool? SecurityQuestionsSet = null,
    bool? AuthenticatorSet = null,
    int? PasskeyCount = null,
    bool? PersonOverride = null);
