namespace Ship.Channel;

/// <summary>
/// Read-only reports in the directory admin console: who has set up which recovery and sign-in methods, how SHIP was used
/// lately, and (through the queries and stale accounts) passwords about to expire and stale accounts. Admins only, and only
/// over objects they can read.
/// </summary>
public static class AdminReportOperations
{
    /// <summary><see cref="AdminEnrollmentRequest"/> → <see cref="AdminEnrollmentReport"/>.</summary>
    public const string Enrollment = "admin.reports.enrollment";

    /// <summary><see cref="AdminUsageRequest"/> → <see cref="AdminUsageReport"/>.</summary>
    public const string Usage = "admin.reports.usage";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to reports.</summary>
public static class AdminReportErrorCodes
{
    /// <summary>Reports are turned off in the broker policy.</summary>
    public const string ReportsDisabled = "admin_reports_disabled";

    /// <summary>The usage report needs SHIP's activity log, which is off or not available here.</summary>
    public const string UsageUnavailable = "admin_reports_usage_unavailable";

    /// <summary>The scope (an OU or a group) doesn't exist, or the admin can't see it.</summary>
    public const string ScopeNotFound = "admin_reports_scope_not_found";
}

/// <summary>Payload of <see cref="AdminReportOperations.Enrollment"/>.</summary>
/// <param name="Scope">An OU, container or group's objectGUID to report on; null for the whole domain.</param>
public sealed record AdminEnrollmentRequest(SessionRequest Session, string? Scope = null);

/// <summary>How many users (in one OU, or in all) have each method set up.</summary>
/// <param name="AnyMethod">Users with at least one way to recover a forgotten password.</param>
public sealed record AdminEnrollmentRow(string Location, int Users, int RecoveryEmail, int Authenticator, int SecurityQuestions, int PushChannel, int AnyMethod);

/// <param name="ScopeName">What the report covers: the domain, an OU or a group.</param>
/// <param name="ByOu">One row per OU or container the users are in, most users first.</param>
/// <param name="Truncated">More users matched than the report looks at; the counts are of the first ones.</param>
/// <param name="NotInUse">Methods turned off here, so never counted (their columns say so).</param>
/// <param name="Unreadable">Users whose methods couldn't all be read; counted as not set up.</param>
public sealed record AdminEnrollmentReport(
    string ScopeName,
    AdminEnrollmentRow Total,
    IReadOnlyList<AdminEnrollmentRow> ByOu,
    bool Truncated,
    IReadOnlyList<string> NotInUse,
    int Unreadable,
    int MaxUsers);

/// <summary>Payload of <see cref="AdminReportOperations.Usage"/>.</summary>
public sealed record AdminUsageRequest(SessionRequest Session, int Days = AdminUsageRequest.DefaultDays)
{
    public const int DefaultDays = 30;
    public const int MaxDays = 90;
}

/// <summary>What happened in SHIP on one day (UTC).</summary>
/// <param name="MethodsSetUp">Authenticator apps, security questions, recovery emails and push channels set up.</param>
public sealed record AdminUsageDay(DateOnly Day, int SignIns, int FailedSignIns, int Recoveries, int Registrations, int MethodsSetUp);

/// <param name="Truncated">More events matched than the report reads; the oldest days are incomplete.</param>
public sealed record AdminUsageReport(int Days, IReadOnlyList<AdminUsageDay> Rows, AdminUsageDay Total, bool Truncated);
