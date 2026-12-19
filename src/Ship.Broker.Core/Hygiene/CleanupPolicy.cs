using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// The <c>Cleanup</c> section of the broker policy: what counts as a stale account (users and computers nobody signed in to
/// for a long time, that never signed in, or whose expiry date passed), who's never touched, and the optional scheduled run.
/// The stale accounts page in the admin console uses the same rules and exclusions, as the admin.
/// <para>
/// Scheduled runs have nobody signed in, so they can't act as an admin (S4U). By default they only report: they write a
/// report and email <see cref="ReportTo"/> a link to review it, and an admin acts on it with their own rights. Turned to
/// <see cref="AdminCleanupMode.Disable"/> or <see cref="AdminCleanupMode.Move"/>, they act with the broker's own rights, and
/// SHIP narrows those to exactly this: only accounts in <see cref="Ous"/>, only setting the disabled flag or moving into
/// <see cref="MoveTo"/>, at most <see cref="MaxChangesPerRun"/> a run, never protected (adminCount=1), critical or built-in
/// accounts, the admin group's members, domain controllers or anything excluded. They never delete.
/// </para>
/// </summary>
/// <example>
/// <code>
/// "Cleanup": {
///   "InactiveDays": 90,
///   "NeverSignedInDays": 30,
///   "IncludeExpired": true,
///   "ExcludeGroups": [ "Service Accounts" ],
///   "ExcludeOus": [ "OU=Break glass,DC=example,DC=com" ],
///   "ScheduleEnabled": true,
///   "ScheduledAction": "ReportOnly",
///   "RunTime": "03:00",
///   "EveryDays": 7,
///   "ReportTo": [ "it@example.com" ]
/// }
/// </code>
/// </example>
[SettingsSection("Stale account cleanup", Description = "Which users and computers count as stale on the Stale accounts page, who's never touched, and an optional scheduled run. Scheduled runs only report unless you choose otherwise, and never delete.", Order = 20)]
public sealed class CleanupPolicy : IValidatableObject
{
    public const string SectionName = "Cleanup";

    /// <summary>The fewest days of inactivity a rule may use: lastLogonTimestamp replicates only every 9 to 14 days.</summary>
    public const int MinInactiveDays = AdminStaleRequest.MinInactiveDays;

    /// <summary>The fewest days a scheduled run that changes accounts may use as the inactivity rule.</summary>
    public const int MinScheduledInactiveDays = 30;

    /// <summary>No sign-in for at least this many days makes a user or computer stale. Default: 90.</summary>
    [Display(Name = "No sign-in for (days)", Description = "Users and computers nobody signed in to for at least this many days. Active Directory updates the replicated sign-in time only every 9 to 14 days, so SHIP asks every domain controller where that's quick, and says which it used.", GroupName = "Rules", Order = 10)]
    [Range(MinInactiveDays, AdminStaleRequest.MaxDays)]
    public int InactiveDays { get; set; } = 90;

    /// <summary>Accounts that never signed in are stale once they're this many days old. Default: 30.</summary>
    [Display(Name = "Never signed in, created at least (days) ago", Description = "A grace period for new accounts: one that never signed in only counts once it's this old.", GroupName = "Rules", Order = 20)]
    [Range(AdminStaleRequest.MinNeverSignedInDays, AdminStaleRequest.MaxDays)]
    public int NeverSignedInDays { get; set; } = 30;

    /// <summary>Accounts whose expiry date has passed count as stale too. Default: on.</summary>
    [Display(Name = "Expired accounts", Description = "Users whose account expiry date has passed. They can't sign in anyway, but keep their group memberships.", GroupName = "Rules", Order = 30)]
    public bool IncludeExpired { get; set; } = true;

    /// <summary>Computers can be stale too, not only users. Default: on.</summary>
    [Display(Name = "Include computers", Description = "Computers that stopped signing in to the domain, usually retired or rebuilt machines. Domain controllers never count.", GroupName = "Rules", Order = 40)]
    public bool IncludeComputers { get; set; } = true;

    /// <summary>Groups (sAMAccountName or DN) whose members, nested ones included, are never stale. Default: none.</summary>
    [Display(Name = "Never touch members of these groups", Description = "Nested membership counts, and so does the primary group. Service accounts and break-glass accounts belong here. If a group can't be found, nothing is listed or changed until it's fixed.", GroupName = "Exclusions", Order = 50)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(20)]
    public IReadOnlyList<string> ExcludeGroups { get; set; } = [];

    /// <summary>OUs (sub-OUs included) whose accounts are never stale. Default: none.</summary>
    [Display(Name = "Never touch accounts in these OUs", Description = "Sub-OUs included.", GroupName = "Exclusions", Order = 60)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(20)]
    public IReadOnlyList<string> ExcludeOus { get; set; } = [];

    /// <summary>The most objects the stale accounts page and a scheduled run look at. Default: 5,000.</summary>
    [Display(Name = "Most objects looked at", Description = "When more match, the list stops there and says so.", GroupName = "Rules", Order = 45)]
    [Range(100, 20000)]
    public int MaxScanned { get; set; } = 5000;

    /// <summary>Runs the rules on a schedule and writes a report each time. Default: off.</summary>
    [Display(Name = "Run on a schedule", Description = "Every few days, find the stale accounts and write a report admins open from the Stale accounts page. The addresses in Email the report to get a link to it.", GroupName = "Schedule", Order = 100)]
    public bool ScheduleEnabled { get; set; }

    /// <summary>
    /// What a scheduled run does: only report (the default), or disable or move the stale accounts in <see cref="Ous"/> with the
    /// broker's own rights. Scheduled runs never delete.
    /// </summary>
    [Display(Name = "What a scheduled run does", Description = "Report only writes a report and emails a link to it; an admin then acts on it with their own permissions. Disable and Move act with the broker's own rights, only in the OUs below, never on protected or excluded accounts, and never delete.", GroupName = "Schedule", Order = 110)]
    public AdminCleanupMode ScheduledAction { get; set; } = AdminCleanupMode.ReportOnly;

    /// <summary>When the run starts, hours:minutes in the DC's time zone. Default: 03:00.</summary>
    [Display(Name = "Time of day", Description = "As hours:minutes in the domain controller's time zone (24-hour clock).", GroupName = "Schedule", Order = 120)]
    [Required]
    [RegularExpression(@"^([01][0-9]|2[0-3]):[0-5][0-9]$", ErrorMessage = "Use hours:minutes on a 24-hour clock, for example 03:00.")]
    public string RunTime { get; set; } = "03:00";

    /// <summary>Days between runs. Default: 7.</summary>
    [Display(Name = "Every (days)", GroupName = "Schedule", Order = 130)]
    [Range(1, 90)]
    public int EveryDays { get; set; } = 7;

    /// <summary>Addresses that get a link to each run's report. Default: none.</summary>
    [Display(Name = "Email the report to", Description = "Admins' email addresses. Each gets a summary and a link to the report (the link needs Notifications' portal address). The email names no accounts.", GroupName = "Schedule", Order = 140)]
    [MaxLength(20)]
    public IReadOnlyList<string> ReportTo { get; set; } = [];

    /// <summary>
    /// The only OUs (sub-OUs included) a scheduled run that disables or moves acts in. Needed for those; a report-only run
    /// looks here too, or at the whole domain when it's empty. Default: none.
    /// </summary>
    [Display(Name = "Only act in these OUs", Description = "Sub-OUs included. A scheduled run that disables or moves accounts only ever acts here, so list exactly the OUs it may change. A report-only run looks here too, or at the whole domain when it's empty.", GroupName = "Schedule", Order = 150)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(20)]
    public IReadOnlyList<string> Ous { get; set; } = [];

    /// <summary>The OU stale accounts are moved to when <see cref="ScheduledAction"/> is <see cref="AdminCleanupMode.Move"/>. Default: none.</summary>
    [Display(Name = "Move them to", Description = "The OU a scheduled run moves stale accounts to. Accounts already there are left alone.", GroupName = "Schedule", Order = 160)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    public string? MoveTo { get; set; }

    /// <summary>
    /// Days between warning a user by email and disabling or moving their account; 0 acts without warning. Users who can't
    /// be warned (no address, or mail isn't set up) are left alone. Computers aren't warned. Default: 14.
    /// </summary>
    [Display(Name = "Warn first (days)", Description = "Before a scheduled run disables or moves a user, it emails them (Notifications says to which address) and waits this many days; signing in meanwhile keeps the account. Users who can't be warned are left alone. 0 acts without warning. Computers aren't warned.", GroupName = "Schedule", Order = 170)]
    [Range(0, 90)]
    public int WarnDays { get; set; } = 14;

    /// <summary>The most accounts one scheduled run disables or moves; the rest wait for the next run. Default: 50.</summary>
    [Display(Name = "Most changes per run", Description = "The longest unused go first; the rest wait for the next run.", GroupName = "Schedule", Order = 180)]
    [Range(1, 500)]
    public int MaxChangesPerRun { get; set; } = 50;

    /// <summary>The run time as a time of day, or null when it isn't one.</summary>
    public TimeOnly? StartTime => TimeOnly.TryParseExact(RunTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time) ? time : null;

    /// <summary><see cref="ExcludeGroups"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> ExcludedGroups => Clean(ExcludeGroups);

    /// <summary><see cref="ExcludeOus"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> ExcludedOus => Clean(ExcludeOus);

    /// <summary><see cref="Ous"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> ActOus => Clean(Ous);

    /// <summary>Whether scheduled runs change accounts (rather than only report).</summary>
    public bool Acts => ScheduledAction is AdminCleanupMode.Disable or AdminCleanupMode.Move;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var (name, values) in new[] { (nameof(ExcludeOus), ExcludeOus), (nameof(Ous), Ous) })
        {
            if (values.FirstOrDefault(value => !LooksLikeDn(value)) is { } wrong)
            {
                yield return new ValidationResult($"\"{wrong}\" isn't a distinguished name, such as OU=Staff,DC=example,DC=com.", [name]);
            }
        }

        if (ExcludeGroups.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(ExcludeGroups)]);
        }

        if (ReportTo.FirstOrDefault(address => Notifications.NotificationAddresses.Usable(address) is null) is { } address)
        {
            yield return new ValidationResult($"\"{address}\" isn't an email address.", [nameof(ReportTo)]);
        }

        if (!string.IsNullOrWhiteSpace(MoveTo) && !LooksLikeDn(MoveTo))
        {
            yield return new ValidationResult("Enter the OU's distinguished name, such as OU=Stale,DC=example,DC=com.", [nameof(MoveTo)]);
        }

        if (!ScheduleEnabled || !Acts)
        {
            yield break;
        }

        // A run that changes accounts with the broker's rights needs its limits spelled out: never the whole domain by default.
        if (ActOus.Count == 0)
        {
            yield return new ValidationResult("List the OUs a scheduled run may disable or move accounts in.", [nameof(Ous)]);
        }

        if (InactiveDays < MinScheduledInactiveDays)
        {
            yield return new ValidationResult($"A scheduled run that changes accounts needs at least {MinScheduledInactiveDays} days without a sign-in.", [nameof(InactiveDays)]);
        }

        if (ScheduledAction == AdminCleanupMode.Move)
        {
            if (string.IsNullOrWhiteSpace(MoveTo))
            {
                yield return new ValidationResult("Choose the OU stale accounts are moved to.", [nameof(MoveTo)]);
            }
            else if (!MoveTo.Trim().StartsWith("OU=", StringComparison.OrdinalIgnoreCase))
            {
                yield return new ValidationResult("Accounts can only be moved to an OU.", [nameof(MoveTo)]);
            }
        }
    }

    private static bool LooksLikeDn(string? value) =>
        value is not null && value.Trim() is { Length: > 3 and <= 1024 } dn && dn.Contains('=', StringComparison.Ordinal) && !dn.Any(char.IsControl) &&
        dn.Contains("DC=", StringComparison.OrdinalIgnoreCase);

    private static IReadOnlyList<string> Clean(IReadOnlyList<string> values) =>
        [.. values.Where(value => !string.IsNullOrWhiteSpace(value)).Select(value => value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];
}
