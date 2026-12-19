namespace Ship.Channel;

/// <summary>
/// Stale account cleanup in the directory admin console: users and computers nobody signed in to for a long time, that never
/// signed in, or whose account expired. Listing runs as the admin (S4U), so each admin only sees what they can read; acting
/// on the list goes through the bulk actions (<see cref="AdminQueryOperations.BulkPreview"/>). Scheduled runs (the
/// <c>Cleanup</c> section of the broker policy) write a report each, which admins open here.
/// </summary>
public static class AdminHygieneOperations
{
    /// <summary><see cref="AdminStaleRequest"/> → <see cref="AdminStaleResult"/>: the stale accounts the admin can see.</summary>
    public const string Stale = "admin.hygiene.stale";

    /// <summary><see cref="SessionRequest"/> → <see cref="AdminCleanupRunList"/>: the reports of the latest scheduled runs.</summary>
    public const string Runs = "admin.hygiene.runs";

    /// <summary><see cref="AdminCleanupRunRequest"/> → <see cref="AdminCleanupRun"/>: one run's report, with only the accounts the admin can see.</summary>
    public const string Run = "admin.hygiene.run";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to stale account cleanup.</summary>
public static class AdminHygieneErrorCodes
{
    /// <summary>The broker policy hides an attribute the rules need (lastLogonTimestamp, whenCreated, accountExpires).</summary>
    public const string RulesUnavailable = "admin_hygiene_rules_unavailable";

    /// <summary>A group the cleanup policy excludes can't be found, so nothing is listed rather than listing its members.</summary>
    public const string ExclusionUnknown = "admin_hygiene_exclusion_unknown";

    /// <summary>No such report (it's older than the reports the broker keeps).</summary>
    public const string RunNotFound = "admin_cleanup_run_not_found";

    /// <summary>The reports of scheduled runs can't be read on the broker right now.</summary>
    public const string StoreUnavailable = "admin_cleanup_store_unavailable";
}

/// <summary>Why an account is stale.</summary>
public enum AdminStaleReason
{
    /// <summary>Nobody signed in to it for longer than the rule allows.</summary>
    Inactive,

    /// <summary>It never signed in, and was created longer ago than the grace period.</summary>
    NeverSignedIn,

    /// <summary>Its account expiry date has passed.</summary>
    Expired,
}

/// <summary>Where an account's last sign-in comes from.</summary>
public enum AdminSignInSource
{
    /// <summary>The newest lastLogon of every domain controller: exact.</summary>
    AllDomainControllers,

    /// <summary>lastLogonTimestamp, which Active Directory updates only every 9 to 14 days.</summary>
    Approximate,
}

/// <summary>
/// Payload of <see cref="AdminHygieneOperations.Stale"/>. Values left out take the cleanup policy's; the policy's exclusions
/// (groups and OUs) always apply.
/// </summary>
/// <param name="InactiveDays">No sign-in for at least this many days.</param>
/// <param name="NeverSignedInDays">Never signed in, and created at least this many days ago.</param>
/// <param name="IncludeExpired">Also list accounts whose expiry date has passed.</param>
/// <param name="IncludeDisabled">Also list accounts that are already disabled (to move or delete them).</param>
public sealed record AdminStaleRequest(
    SessionRequest Session,
    int? InactiveDays = null,
    int? NeverSignedInDays = null,
    bool? IncludeExpired = null,
    bool IncludeUsers = true,
    bool IncludeComputers = true,
    bool IncludeDisabled = false)
{
    public const int MinInactiveDays = 15;
    public const int MinNeverSignedInDays = 1;
    public const int MaxDays = 3650;
}

/// <param name="LastSignIn">The last sign-in SHIP found; null when it never signed in.</param>
/// <param name="Source">Where <paramref name="LastSignIn"/> comes from.</param>
/// <param name="Created">whenCreated, when readable.</param>
/// <param name="Expires">When the account expired, for <see cref="AdminStaleReason.Expired"/>.</param>
public sealed record AdminStaleAccount(
    AdminObjectSummary Item,
    IReadOnlyList<AdminStaleReason> Reasons,
    DateTimeOffset? LastSignIn,
    AdminSignInSource Source,
    DateTimeOffset? Created,
    DateTimeOffset? Expires);

/// <summary>What bulk actions the stale accounts page may offer for its results.</summary>
/// <param name="CanAddNote">"Add a note to the description" is available (bulk actions may set description).</param>
/// <param name="CanDelete">Deleting is allowed and the AD Recycle Bin is on, so a deleted account can be restored.</param>
/// <param name="DeleteUnavailable">Why deleting isn't offered, when it isn't.</param>
public sealed record AdminStaleActions(AdminBulkOptions Bulk, bool CanAddNote, bool CanDelete, string? DeleteUnavailable);

/// <param name="Excluded">Stale accounts left out because the cleanup policy excludes them (its groups and OUs).</param>
/// <param name="SignedInSince">Accounts lastLogonTimestamp called stale that, asked the other domain controllers, signed in since (on any that answered).</param>
/// <param name="Truncated">More objects matched than the broker looks at; the list stops there.</param>
/// <param name="Unreadable">Matches left out because their objectGUID couldn't be read.</param>
/// <param name="ExactNote">Why some (or all) sign-ins are approximate, when they are.</param>
public sealed record AdminStaleResult(
    IReadOnlyList<AdminStaleAccount> Accounts,
    int InactiveDays,
    int NeverSignedInDays,
    bool IncludeExpired,
    int Excluded,
    int SignedInSince,
    bool Truncated,
    int Unreadable,
    string? ExactNote,
    AdminStaleActions Actions);

/// <summary>What started a scheduled cleanup run.</summary>
public enum AdminCleanupTrigger
{
    Schedule,

    /// <summary>An admin pressed "Run now" in Settings.</summary>
    Settings,
}

/// <summary>What a scheduled run does. Scheduled runs never delete.</summary>
public enum AdminCleanupMode
{
    /// <summary>Only writes a report and emails the admins a link to review it.</summary>
    ReportOnly,
    Disable,
    Move,
}

/// <summary>What a scheduled run did with one account.</summary>
public enum AdminCleanupOutcome
{
    /// <summary>Report only: listed for an admin to review.</summary>
    Listed,

    /// <summary>The owner was emailed that the account will be disabled or moved after the warning period.</summary>
    Warned,

    /// <summary>Warned earlier; the warning period isn't over yet.</summary>
    WaitingForWarning,
    Disabled,
    Moved,

    /// <summary>Left alone, with the reason (protected, excluded, changed meanwhile, couldn't be warned...).</summary>
    Skipped,
    Failed,

    /// <summary>Over the most changes per run, or SHIP was busy with another directory change; it waits for the next run.</summary>
    Left,
}

/// <param name="Found">Stale accounts the run found (after exclusions).</param>
/// <param name="Changed">Accounts disabled or moved.</param>
/// <param name="Left">Accounts left for the next run (the most changes per run was reached, or SHIP was busy with another change).</param>
/// <param name="Truncated">More objects matched than a run looks at.</param>
/// <param name="Unlisted">Accounts the run found that its report doesn't list (a report keeps at most 1,000).</param>
public sealed record AdminCleanupRunSummary(
    Guid Id,
    DateTimeOffset Started,
    AdminCleanupTrigger Trigger,
    AdminCleanupMode Mode,
    int Found,
    int Warned,
    int Changed,
    int Skipped,
    int Failed,
    int Left,
    bool Truncated,
    int Unlisted = 0);

public sealed record AdminCleanupEntry(
    Guid Id,
    string Name,
    AdminObjectKind Kind,
    string Location,
    AdminStaleReason Reason,
    DateTimeOffset? LastSignIn,
    AdminCleanupOutcome Outcome,
    string? Detail);

/// <param name="Rules">The rules the run used, in words.</param>
/// <param name="Hidden">Accounts in the report the admin can't see, left out.</param>
/// <param name="Actions">What the admin may do with the accounts listed, as on the stale accounts page.</param>
public sealed record AdminCleanupRun(AdminCleanupRunSummary Summary, string Rules, IReadOnlyList<AdminCleanupEntry> Entries, int Hidden, AdminStaleActions Actions);

/// <param name="ScheduleEnabled">Whether scheduled runs are on.</param>
/// <param name="Mode">What they do.</param>
public sealed record AdminCleanupRunList(IReadOnlyList<AdminCleanupRunSummary> Runs, bool ScheduleEnabled, AdminCleanupMode Mode);

public sealed record AdminCleanupRunRequest(SessionRequest Session, Guid Id);
