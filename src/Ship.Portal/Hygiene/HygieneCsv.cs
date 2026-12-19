using System.Globalization;
using System.Text;
using Ship.Channel;
using Ship.Portal.Queries;

namespace Ship.Portal.Hygiene;

/// <summary>
/// Stale accounts, cleanup reports and the Reports page as CSV: every cell quoted and formula-safe (<see cref="QueryCsv.Escape"/>),
/// so a name or description starting with =, +, - or @ never runs in a spreadsheet.
/// </summary>
internal static class HygieneCsv
{
    public static string Stale(AdminStaleResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var text = new StringBuilder();
        Line(text, ["Name", "Type", "Username", "Location", "Distinguished name", "Enabled", "Protected", "Why", "Last sign-in (UTC)", "Last sign-in from", "Created (UTC)", "Expired (UTC)"]);
        foreach (var account in result.Accounts)
        {
            var item = account.Item;
            Line(text,
            [
                item.Name, Kind(item.Kind), item.SamAccountName, item.Location, item.DistinguishedName,
                item.Enabled is { } enabled ? (enabled ? "Yes" : "No") : null, item.IsProtected ? "Yes" : "No",
                string.Join("; ", account.Reasons.Select(Reason)), Time(account.LastSignIn), Source(account),
                Time(account.Created), Time(account.Expires),
            ]);
        }

        return text.ToString();
    }

    public static string Run(AdminCleanupRun run)
    {
        ArgumentNullException.ThrowIfNull(run);
        var text = new StringBuilder();
        Line(text, ["Name", "Type", "Location", "Why", "Last sign-in (UTC)", "What happened", "Details"]);
        foreach (var entry in run.Entries)
        {
            Line(text, [entry.Name, Kind(entry.Kind), entry.Location, Reason(entry.Reason), Time(entry.LastSignIn), Outcome(entry.Outcome), entry.Detail]);
        }

        return text.ToString();
    }

    public static string Enrollment(AdminEnrollmentReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var text = new StringBuilder();
        Line(text, ["OU", "Users", "Recovery email", "Authenticator app", "Security questions", "Push channel", "At least one way to recover"]);
        foreach (var row in report.ByOu.Prepend(report.Total))
        {
            Line(text, [row.Location, .. new[] { row.Users, row.RecoveryEmail, row.Authenticator, row.SecurityQuestions, row.PushChannel, row.AnyMethod }.Select(Number)]);
        }

        return text.ToString();
    }

    public static string Usage(AdminUsageReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var text = new StringBuilder();
        Line(text, ["Day (UTC)", "Sign-ins", "Refused sign-ins", "Passwords reset with Forgot password", "Accounts created", "Methods set up"]);
        foreach (var row in report.Rows)
        {
            Line(text, [row.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), .. new[] { row.SignIns, row.FailedSignIns, row.Recoveries, row.Registrations, row.MethodsSetUp }.Select(Number)]);
        }

        return text.ToString();
    }

    public static string Reason(AdminStaleReason reason) => reason switch
    {
        AdminStaleReason.Inactive => "No sign-in for a long time",
        AdminStaleReason.NeverSignedIn => "Never signed in",
        _ => "Expired",
    };

    public static string Outcome(AdminCleanupOutcome outcome) => outcome switch
    {
        AdminCleanupOutcome.Listed => "Listed for review",
        AdminCleanupOutcome.Warned => "Owner warned",
        AdminCleanupOutcome.WaitingForWarning => "Waiting after the warning",
        AdminCleanupOutcome.Disabled => "Disabled",
        AdminCleanupOutcome.Moved => "Moved",
        AdminCleanupOutcome.Skipped => "Left alone",
        AdminCleanupOutcome.Failed => "Failed",
        _ => "Left for the next run",
    };

    private static string Source(AdminStaleAccount account) =>
        account.LastSignIn is null ? string.Empty : account.Source == AdminSignInSource.AllDomainControllers ? "Every domain controller" : "Approximate (lastLogonTimestamp)";

    private static string? Time(DateTimeOffset? time) => time?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Kind(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => "User",
        AdminObjectKind.Computer => "Computer",
        _ => kind.ToString(),
    };

    private static void Line(StringBuilder text, IEnumerable<string?> cells) => text.AppendJoin(',', cells.Select(QueryCsv.Escape)).Append("\r\n");
}
