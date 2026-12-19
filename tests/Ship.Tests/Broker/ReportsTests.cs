using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Reports;
using Ship.Channel;

namespace Ship.Tests.Broker;

public sealed class ReportsTests : IDisposable
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeAuditLog _audit;
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    public ReportsTests() => _audit = new FakeAuditLog(_time);

    public void Dispose() => _audit.Dispose();

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, services: _audit.Register);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await Broker.SendAsync(_time, operation, payload);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<T>()!;
    }

    [Fact]
    public void Enrollment_adds_up_each_method_in_total_and_per_OU()
    {
        var (total, byOu) = EnrollmentTally.Count(
        [
            new EnrolledUser("example.test/Staff", true, true, false, false),
            new EnrolledUser("example.test/Staff", false, false, false, false),
            new EnrolledUser("example.test/Staff", false, false, true, true),
            new EnrolledUser("example.test/Sales", true, false, false, false),
        ]);

        Assert.Equal(new AdminEnrollmentRow(EnrollmentTally.AllLocations, 4, 2, 1, 1, 1, 3), total);
        Assert.Equal(new AdminEnrollmentRow("example.test/Staff", 3, 1, 1, 1, 1, 2), byOu[0]);
        Assert.Equal(new AdminEnrollmentRow("example.test/Sales", 1, 1, 0, 0, 0, 1), byOu[1]);
    }

    [Fact]
    public void Usage_counts_each_kind_of_event_per_UTC_day_with_a_row_for_every_day()
    {
        var first = new DateOnly(2026, 12, 15);
        var day = new DateTimeOffset(2026, 12, 16, 23, 59, 0, TimeSpan.Zero);
        var report = UsageTally.Count(
        [
            (day, 1001), (day, 1201), (day, 1002), (day, 6006), (day.AddMinutes(2), 4001), (day.AddMinutes(2), 6104), (day.AddMinutes(2), 1211),
            (day.AddDays(-5), 1001), (day, 7001),
        ], first, 3, truncated: false);

        Assert.Equal([new DateOnly(2026, 12, 17), new DateOnly(2026, 12, 16), new DateOnly(2026, 12, 15)], report.Rows.Select(row => row.Day));
        Assert.Equal(new AdminUsageDay(new DateOnly(2026, 12, 16), 2, 1, 1, 0, 0), report.Rows[1]);
        // Setting up an authenticator while signing in finishes the sign-in too.
        Assert.Equal(new AdminUsageDay(new DateOnly(2026, 12, 17), 1, 0, 0, 1, 2), report.Rows[0]);
        Assert.Equal(new AdminUsageDay(first, 3, 1, 1, 1, 2), report.Total);
    }

    [Fact]
    public async Task The_enrollment_report_counts_the_users_the_admin_can_see_in_the_scope_they_chose()
    {
        _directory.Object(FakeDirectory.Ann.Summary.Id).Values["otherMailbox"] = ["ann@personal.example"];
        var session = await Broker.SignInAsync(_time);

        var domain = await OkAsync<AdminEnrollmentReport>(AdminReportOperations.Enrollment, new AdminEnrollmentRequest(session));
        var staff = await OkAsync<AdminEnrollmentReport>(AdminReportOperations.Enrollment, new AdminEnrollmentRequest(session, FakeDirectory.StaffGroupId.ToString("D")));

        Assert.Equal(1, domain.Total.RecoveryEmail);
        Assert.Contains("Authenticator app", domain.NotInUse);
        Assert.Equal(3, staff.Total.Users);
        Assert.Equal("Members of Staff", staff.ScopeName);
        // Everyone is in Domain Users through their primary group, which memberOf leaves out.
        var everyone = await OkAsync<AdminEnrollmentReport>(AdminReportOperations.Enrollment, new AdminEnrollmentRequest(session, FakeDirectory.DomainUsersGroupId.ToString("D")));
        Assert.Equal(domain.Total.Users, everyone.Total.Users);
        Assert.Equal(AdminReportErrorCodes.ScopeNotFound,
            (await Broker.SendAsync(_time, AdminReportOperations.Enrollment, new AdminEnrollmentRequest(session, FakeDirectory.Ann.Summary.Id.ToString("D")))).ErrorCode);
    }

    [Fact]
    public async Task The_usage_report_reads_SHIPs_own_events_and_follows_the_activity_log_switch()
    {
        _audit.Add(1001, AuditLogLevel.Information, "Sign-in succeeded for ann.", _time.GetUtcNow().AddHours(-1));
        _audit.Add(6006, AuditLogLevel.Information, "Password reset.", _time.GetUtcNow().AddDays(-2));
        _audit.Add(1001, AuditLogLevel.Information, "Too old.", _time.GetUtcNow().AddDays(-40));
        var session = await Broker.SignInAsync(_time);

        var report = await OkAsync<AdminUsageReport>(AdminReportOperations.Usage, new AdminUsageRequest(session));

        Assert.Equal(30, report.Rows.Count);
        Assert.Equal(1, report.Total.Recoveries);
        // The sign-in above, and the one this test just made.
        Assert.Equal(2, report.Total.SignIns);

        _policy["History:Activity"] = "false";
        _broker = null;
        session = await Broker.SignInAsync(_time);
        Assert.Equal(AdminReportErrorCodes.UsageUnavailable, (await Broker.SendAsync(_time, AdminReportOperations.Usage, new AdminUsageRequest(session))).ErrorCode);
    }

    [Fact]
    public async Task Reports_are_for_admins_only()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(AdminErrorCodes.NotAdmin, (await Broker.SendAsync(_time, AdminReportOperations.Enrollment, new AdminEnrollmentRequest(session))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await Broker.SendAsync(_time, AdminReportOperations.Usage, new AdminUsageRequest(session))).ErrorCode);
        Assert.Empty(_directory.QuerySearches);
    }
}
