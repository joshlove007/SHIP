namespace Ship.Channel;

/// <summary>
/// Family accounts: kids' accounts in the OUs the <c>Family</c> settings name, linked to their parents through
/// <c>manager</c> (or the attribute the settings choose). Admins see every kid and set their schedules; parents (when the
/// settings let them) get My family in self-service for their own kids. Kids are named by objectGUID only, and every
/// request is checked again against the parent link, the OUs and the protected-account rules.
/// </summary>
public static class FamilyOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="FamilyCapabilities"/>: whether My family is offered. Never an error for people who aren't parents.</summary>
    public const string Capabilities = "family.capabilities";

    /// <summary><see cref="SessionRequest"/> → <see cref="FamilyView"/>: the signed-in parent's kids.</summary>
    public const string Mine = "family.mine";

    /// <summary><see cref="FamilyPasswordRequest"/> → <see cref="FamilyKid"/>: sets a kid's password, as the parent (or the admin).</summary>
    public const string ResetPassword = "family.resetPassword";

    /// <summary><see cref="FamilyPauseRequest"/> → <see cref="FamilyKid"/>: pauses (disables) a kid's account now, or unpauses it.</summary>
    public const string Pause = "family.pause";

    /// <summary><see cref="FamilyExtendRequest"/> → <see cref="FamilyKid"/>: more time today, put back automatically when it ends.</summary>
    public const string Extend = "family.extend";

    /// <summary><see cref="FamilyKidRequest"/> → <see cref="FamilyKid"/>: ends an extension now.</summary>
    public const string EndExtension = "family.endExtension";

    /// <summary><see cref="SessionRequest"/> → <see cref="FamilyAdminOverview"/>: every kid, for the admin console's Family page.</summary>
    public const string AdminOverview = "family.admin.overview";

    /// <summary><see cref="FamilyScheduleRequest"/> → <see cref="FamilyKid"/>: applies named schedules, custom hours or any time to a kid, as the admin.</summary>
    public const string SetSchedule = "family.admin.setSchedule";

    /// <summary><see cref="FamilyParentsRequest"/> → <see cref="FamilyKid"/>: sets who a kid's parents are, as the admin.</summary>
    public const string SetParents = "family.admin.setParents";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for family accounts.</summary>
public static class FamilyErrorCodes
{
    /// <summary>Family accounts are turned off (or parents may not manage their kids), or need the broker on a DC.</summary>
    public const string Disabled = "family_disabled";

    /// <summary>No such kid, or not one this parent may act on. The same answer for both.</summary>
    public const string NotFound = "family_not_found";

    /// <summary>The kid's account is protected, an admin's, or outside the kids' OUs, so SHIP won't change it this way.</summary>
    public const string Protected = "family_protected";

    /// <summary>The account was disabled by someone else, not paused here, so a parent can't unpause it.</summary>
    public const string NotPaused = "family_not_paused";

    /// <summary>A schedule named in the request isn't in the settings (anymore).</summary>
    public const string UnknownSchedule = "family_unknown_schedule";

    /// <summary>An extension needs a schedule (or custom hours) on the account, and fits within the most the settings allow.</summary>
    public const string ExtensionRefused = "family_extension_refused";
}

/// <param name="IsParent">The signed-in user has at least one kid they may manage.</param>
/// <param name="Enabled">Family accounts are on and parents may manage their kids.</param>
public sealed record FamilyCapabilities(bool IsParent, bool Enabled);

/// <summary>A schedule from the settings, as the pages show it.</summary>
/// <param name="Description">For example "Sun-Thu, 07:00 to 21:00".</param>
public sealed record FamilySchedule(string Name, string Description);

/// <summary>How a kid's sign-in hours are set.</summary>
public enum FamilyHoursMode
{
    /// <summary>SHIP doesn't manage them (any time, or whatever was set elsewhere).</summary>
    NotManaged,

    /// <summary>One or more named schedules from the settings.</summary>
    Schedule,

    /// <summary>Hours an admin set by hand (logonHours as chosen in the grid).</summary>
    Custom,
}

/// <summary>A kid as a parent or admin sees them.</summary>
/// <param name="LastSignIn">The replicated last sign-in (lastLogonTimestamp), up to two weeks behind; null when never.</param>
/// <param name="Paused">Paused from My family or the Family page (disabled until unpaused).</param>
/// <param name="AtBedtime">Disabled by the bedtime schedule right now; enabled again when their hours start.</param>
/// <param name="AllowedNow">Whether their hours allow signing in now; null when SHIP doesn't manage them.</param>
/// <param name="NextChange">When <paramref name="AllowedNow"/> next changes; null when it doesn't within a week or isn't managed.</param>
/// <param name="ExtensionUntil">The end of an extension a parent or admin granted; null when there's none.</param>
/// <param name="Parents">The parents' names (admins only; parents see none).</param>
/// <param name="LogonHours">The account's logonHours as hex (UTC), for the admin's custom hours editor; null for any time.</param>
/// <param name="Problem">Something SHIP couldn't do for this kid on its own, in plain words, for the admin.</param>
/// <param name="NextChangeText"><paramref name="NextChange"/> in the schedules' time zone, such as "21:00" today or "Mon 07:00".</param>
/// <param name="ExtensionUntilText"><paramref name="ExtensionUntil"/> the same way.</param>
/// <param name="PasswordRules">The rules a new password for this kid must meet (their fine-grained policy's or the domain's, and SHIP's), in My family.</param>
/// <param name="HoursSetElsewhere">SHIP doesn't manage the hours (<see cref="FamilyHoursMode.NotManaged"/>), but logonHours limits them anyway (set in ADUC, say), so it isn't "any time".</param>
public sealed record FamilyKid(
    Guid Id,
    string DisplayName,
    string SamAccountName,
    bool Enabled,
    bool LockedOut,
    DateTimeOffset? LastSignIn,
    bool Paused,
    bool AtBedtime,
    FamilyHoursMode Mode,
    IReadOnlyList<string> Schedules,
    bool Bedtime,
    bool? AllowedNow,
    DateTimeOffset? NextChange,
    DateTimeOffset? ExtensionUntil,
    IReadOnlyList<string> Parents,
    string? LogonHours = null,
    string? Problem = null,
    PasswordPolicy? PasswordRules = null,
    string? NextChangeText = null,
    string? ExtensionUntilText = null,
    bool HoursSetElsewhere = false);

/// <summary>A parent's kids.</summary>
/// <param name="MaxExtension">The longest extension a parent may grant at once.</param>
/// <param name="TimeZone">The time zone schedules are written in (its display name).</param>
/// <param name="PasswordPolicyFound">A kids' password policy (fine-grained) exists, so passphrases with simpler rules work.</param>
/// <param name="MaxSignInAge">Setting a password needs a sign-in at most this old.</param>
public sealed record FamilyView(
    IReadOnlyList<FamilyKid> Kids,
    IReadOnlyList<FamilySchedule> Schedules,
    TimeSpan MaxExtension,
    string TimeZone,
    bool PasswordPolicyFound,
    DateTimeOffset? RecentSignInUntil,
    bool Truncated = false);

/// <summary>Payload of <see cref="FamilyOperations.EndExtension"/>, and the base of the other kid requests.</summary>
/// <param name="Kid">The kid's objectGUID.</param>
/// <param name="AsAdmin">Sent from the admin console: the admin's rules apply (the admin group, Admin:AllowedNetworks), not the parent's.</param>
public sealed record FamilyKidRequest(SessionRequest Session, string Kid, bool AsAdmin = false);

/// <summary>Payload of <see cref="FamilyOperations.ResetPassword"/>.</summary>
public sealed record FamilyPasswordRequest(SessionRequest Session, string Kid, string NewPassword, bool AsAdmin = false)
{
    public override string ToString() => $"{nameof(FamilyPasswordRequest)} {{ Kid = {Kid}, AsAdmin = {AsAdmin} }}";
}

/// <summary>Payload of <see cref="FamilyOperations.Pause"/>: <paramref name="Paused"/> true pauses, false unpauses.</summary>
public sealed record FamilyPauseRequest(SessionRequest Session, string Kid, bool Paused, bool AsAdmin = false);

/// <summary>
/// Payload of <see cref="FamilyOperations.Extend"/>: either <paramref name="Minutes"/> more from now, or until
/// <paramref name="Until"/> (HH:mm, in the schedules' time zone, today; or tomorrow when that time has passed).
/// </summary>
public sealed record FamilyExtendRequest(SessionRequest Session, string Kid, int? Minutes = null, string? Until = null, bool AsAdmin = false);

/// <summary>Payload of <see cref="FamilyOperations.SetSchedule"/>.</summary>
/// <param name="Schedules">Names from the settings, for <see cref="FamilyHoursMode.Schedule"/>.</param>
/// <param name="LogonHours">For <see cref="FamilyHoursMode.Custom"/>: the hours (UTC hex, as the grid gives them); null for any time.</param>
/// <param name="Bedtime">Disable the account outside its hours and enable it when they start (needs Family:Bedtime).</param>
public sealed record FamilyScheduleRequest(
    SessionRequest Session, string Kid, FamilyHoursMode Mode, IReadOnlyList<string>? Schedules = null, string? LogonHours = null, bool Bedtime = false)
{
    /// <summary>As many as the Family settings can hold, so applying every schedule is never refused.</summary>
    public const int MaxSchedules = 20;
}

/// <summary>Payload of <see cref="FamilyOperations.SetParents"/>: the parents' objectGUIDs (an empty list unlinks them all).</summary>
public sealed record FamilyParentsRequest(SessionRequest Session, string Kid, IReadOnlyList<string> Parents)
{
    public const int MaxParents = 4;
}

/// <summary>The admin console's Family page.</summary>
/// <param name="KidOus">The kids' OUs as the broker found them (missing ones are left out and named in <paramref name="Notes"/>).</param>
/// <param name="Template">The object template the New kid wizard uses, by name; null when none is set.</param>
/// <param name="PasswordPolicyName">The kids' fine-grained password policy's name from the settings; null when none is set.</param>
/// <param name="PasswordPolicyId">That policy's objectGUID when it exists.</param>
/// <param name="ParentAttribute">The attribute that links a kid to their parents.</param>
/// <param name="UsernameScheme">How the wizard suggests usernames: <c>First</c>, <c>FirstLast</c> or <c>FirstDotLast</c>.</param>
public sealed record FamilyAdminOverview(
    IReadOnlyList<FamilyKid> Kids,
    IReadOnlyList<FamilySchedule> Schedules,
    IReadOnlyList<AdminObjectSummary> KidOus,
    string? Template,
    string? PasswordPolicyName,
    Guid? PasswordPolicyId,
    string ParentAttribute,
    string UsernameScheme,
    bool ParentsCanManage,
    bool BedtimeAllowed,
    TimeSpan MaxExtension,
    string TimeZone,
    IReadOnlyList<string> Notes,
    bool Truncated = false);
