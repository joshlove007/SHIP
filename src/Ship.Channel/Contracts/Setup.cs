namespace Ship.Channel;

/// <summary>
/// Finishing setup after the broker is paired: choosing the first admin group. Every operation takes the signed-in user's
/// <see cref="SessionRequest"/>. Only a domain administrator (a member of BUILTIN\Administrators, as their own token on the
/// DC shows) may choose it, only a group they're in, and only while policy.json names no admin group; after that only
/// Settings changes it.
/// </summary>
public static class SetupOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="SetupStatus"/>.</summary>
    public const string Status = "setup.status";

    /// <summary><see cref="SetupGroupSearchRequest"/> → <see cref="SettingsDirectorySearchResult"/>, run as the domain administrator.</summary>
    public const string SearchGroups = "setup.groups";

    /// <summary><see cref="SetupClaimAdminRequest"/> → <see cref="SetupClaimAdminResult"/>. Needs a recent sign-in.</summary>
    public const string ClaimAdmin = "setup.claim-admin";
}

/// <summary>
/// <see cref="BrokerResponse.ErrorCode"/> values specific to setup. Sessions, recent sign-ins and networks use the codes
/// of <see cref="BrokerErrorCodes"/>, <see cref="AdminErrorCodes"/> and <see cref="SettingsErrorCodes"/>.
/// </summary>
public static class SetupErrorCodes
{
    /// <summary>policy.json already names an admin group; it can only be changed in Settings now.</summary>
    public const string AdminGroupSet = "setup_admin_group_set";

    /// <summary>The signed-in account isn't a domain administrator (a member of BUILTIN\Administrators on the domain).</summary>
    public const string NotDomainAdministrator = "setup_not_domain_admin";

    /// <summary>The signed-in account isn't a member of the chosen group, so choosing it would lock them out.</summary>
    public const string NotInGroup = "setup_not_in_group";

    /// <summary>The group takes in everyone or every computer (Domain Users, Authenticated Users and the like), so it can't be the admin group.</summary>
    public const string BroadGroup = "setup_broad_group";

    /// <summary>The directory has no group by that name.</summary>
    public const string GroupNotFound = "setup_group_not_found";

    /// <summary>This directory can't show who is a domain administrator (direct LDAP mode), so the admin group is set by hand.</summary>
    public const string NotSupported = "setup_not_supported";

    /// <summary>The directory couldn't be asked, so nothing was changed.</summary>
    public const string CheckFailed = "setup_check_failed";
}

/// <summary>Where choosing the first admin group stands, for the signed-in user.</summary>
public enum SetupAdminState
{
    /// <summary>policy.json names an admin group; Settings changes it from now on.</summary>
    Set,

    /// <summary>No admin group yet, and this user (a domain administrator) may choose one.</summary>
    Claimable,

    /// <summary>No admin group yet, but this user isn't a domain administrator (or that couldn't be checked).</summary>
    NotDomainAdministrator,

    /// <summary>No admin group yet, and this directory can't show domain administrators (direct LDAP mode).</summary>
    NotSupported,

    /// <summary>policy.json can't be read as it is, so whether it names an admin group is unknown.</summary>
    PolicyProblem,
}

/// <summary>Payload of <see cref="SetupOperations.Status"/>' answer.</summary>
/// <param name="Problem">Why policy.json can't be read, for <see cref="SetupAdminState.PolicyProblem"/>.</param>
/// <param name="RecentSignInUntil">Until when this session may choose the admin group without signing in again.</param>
/// <param name="SuggestedGroup">
/// For <see cref="SetupAdminState.Claimable"/>: the name of the domain's Domain Admins group (RID 512), whatever the domain's
/// language calls it, to suggest as the admin group; null when it couldn't be found.
/// </param>
public sealed record SetupStatus(SetupAdminState AdminGroup, string? Problem = null, DateTimeOffset? RecentSignInUntil = null, string? SuggestedGroup = null);

/// <summary>Payload of <see cref="SetupOperations.SearchGroups"/>.</summary>
public sealed record SetupGroupSearchRequest(SessionRequest Session, string? Query)
{
    public const int MaxQueryLength = SettingsDirectorySearchRequest.MaxQueryLength;
}

/// <summary>Payload of <see cref="SetupOperations.ClaimAdmin"/>: the group (sAMAccountName or DN) whose members may use Settings.</summary>
public sealed record SetupClaimAdminRequest(SessionRequest Session, string Group)
{
    public const int MaxGroupLength = 256;
}

/// <summary>The admin group as written to policy.json.</summary>
public sealed record SetupClaimAdminResult(string Group);
