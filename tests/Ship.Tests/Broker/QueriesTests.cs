using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Queries;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class QueriesTests
{
    private static readonly DirectoryAccount Kim = new(
        "S-1-5-21-100-200-300-1300", "kim.admin", "kim.admin@example.test", "Kim Admin", "CN=Kim Admin,CN=Users,DC=example,DC=test", true);

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private InMemorySavedQueryStore? _store;
    private int? _exportPartChars;
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services =>
        {
            if (_store is not null)
            {
                services.AddSingleton<ISavedQueryStore>(_store);
            }

            if (_exportPartChars is { } chars)
            {
                services.AddSingleton(new QueryExports(_time, chars));
            }
        });

    private static Guid Ann => FakeDirectory.Ann.Summary.Id;

    private static Guid Bob => FakeDirectory.LockedBob.Summary.Id;

    private static Guid Dana => FakeDirectory.ProtectedDana.Summary.Id;

    private static Guid Jordan => FakeDirectory.JordanAsTarget.Summary.Id;

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync(string username = "jordan.langley") => Broker.SignInAsync(_time, username);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<T>()!;
    }

    private Task<AdminQueryResult> RunAsync(SessionRequest session, string query, params (string Name, string Value)[] parameters) =>
        OkAsync<AdminQueryResult>(AdminQueryOperations.Run, new AdminQueryRunRequest(session, query, parameters.ToDictionary(pair => pair.Name, pair => pair.Value)));

    private Task<BrokerResponse> RunCustomAsync(SessionRequest session, AdminCustomQuery query, int page = 0, int pageSize = AdminQueryRunRequest.DefaultPageSize, bool all = false) =>
        SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, null, null, query, page, pageSize, all));

    private Task<BrokerResponse> PreviewAsync(SessionRequest session, AdminBulkAction action, IEnumerable<Guid> targets, Guid? group = null, Guid? container = null,
        string? attribute = null, string? value = null) =>
        SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, action, [.. targets.Select(id => id.ToString("D"))],
            group?.ToString("D"), container?.ToString("D"), attribute, value));

    private async Task<AdminBulkPlan> PlanAsync(SessionRequest session, AdminBulkAction action, IEnumerable<Guid> targets, Guid? group = null, Guid? container = null,
        string? attribute = null, string? value = null)
    {
        var response = await PreviewAsync(session, action, targets, group, container, attribute, value);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<AdminBulkPlan>()!;
    }

    private Task<BrokerResponse> ApplyAsync(SessionRequest session, AdminBulkPlan plan, params Guid[] targets) =>
        SendAsync(AdminQueryOperations.BulkApply, new AdminBulkApplyRequest(session, plan.PlanId ?? Guid.Empty, targets));

    [Theory]
    [InlineData("protected account")]
    [InlineData("protected group")]
    [InlineData("own account")]
    [InlineData("admin group")]
    [InlineData("SHIP admin")]
    public async Task With_fresh_sign_ins_off_bulk_actions_still_need_one_for_protected_objects_and_the_admins_own(string what)
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await SignInAsync();
        if (what == "protected group")
        {
            _directory.Object(FakeDirectory.AllStaffListId).Values["adminCount"] = ["1"];
        }

        if (what == "SHIP admin")
        {
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(_directory.Object(Bob).DistinguishedName);
        }

        _time.Advance(TimeSpan.FromHours(2));
        Task<BrokerResponse> Preview(SessionRequest from) => what switch
        {
            "SHIP admin" => PreviewAsync(from, AdminBulkAction.Disable, [Bob]),
            "protected account" => PreviewAsync(from, AdminBulkAction.Disable, [Bob, Dana]),
            "protected group" => PreviewAsync(from, AdminBulkAction.AddToGroup, [Ann], group: FakeDirectory.AllStaffListId),
            "admin group" => PreviewAsync(from, AdminBulkAction.AddToGroup, [Ann], group: FakeDirectory.ShipAdminsGroupId),
            _ => PreviewAsync(from, AdminBulkAction.AddToGroup, [Jordan], group: FakeDirectory.AllStaffListId),
        };

        var stale = await Preview(session);
        var ordinary = await PreviewAsync(session, AdminBulkAction.Disable, [Ann]);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(ordinary.Success, ordinary.ErrorMessage);
        Assert.Empty(Modifies());
        Assert.True((await Preview(await SignInAsync())).Success);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_an_object_protected_after_the_preview_is_left_alone()
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));
        var plan = await PlanAsync(session, AdminBulkAction.Disable, [Ann]);
        _directory.Object(Ann).Values["adminCount"] = ["1"];

        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        var outcome = Assert.Single(applied.Items);
        Assert.Equal(AdminBulkOutcomeState.Skipped, outcome.State);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, outcome.ErrorCode);
        Assert.Empty(Modifies());
    }

    private static AdminCustomQuery Users(params AdminQueryCondition[] conditions) =>
        new(AdminQueryObjectKind.Users, AdminQueryMatch.All, [new AdminQueryGroup(AdminQueryMatch.All, conditions)]);

    private static string FileTime(DateTimeOffset time) => time.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture);

    private static List<string> Names(AdminQueryResult result) => [.. result.Rows.Select(row => row.Item.Name)];

    private static AdminBulkItem Item(AdminBulkPlan plan, Guid id) => plan.Items.Single(item => item.Id == id);

    private List<string> Modifies() => [.. _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal) || call.StartsWith("move", StringComparison.Ordinal))];

    private List<string> Values(Guid id, string attribute) => _directory.Object(id).Values.GetValueOrDefault(attribute) ?? [];

    private async Task<SessionRequest> SignInKimAsync()
    {
        _directory.Replace(Kim);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(Kim.Sid);
        return await SignInAsync(Kim.SamAccountName);
    }

    [Fact]
    public void A_plan_checks_its_targets_are_waiting_in_the_same_step_that_starts_applying_them()
    {
        var (first, second) = (Guid.NewGuid(), Guid.NewGuid());
        var plan = new BulkPlan(Guid.NewGuid(), Kim.Sid, Kim.SamAccountName, new BulkRequest(AdminBulkAction.Disable, null, null, null, null), "disable",
            new Dictionary<Guid, string> { [first] = "First", [second] = "Second" }, 0, 0, _time.GetUtcNow(), _time.GetUtcNow().AddMinutes(30));

        Assert.Equal(BulkPlan.Start.Started, plan.TryBeginApply([first]));
        Assert.Equal(BulkPlan.Start.Busy, plan.TryBeginApply([second]));
        plan.Record(first, AdminBulkOutcomeState.Done);
        plan.EndApply();

        // A request that checked before the first one finished would apply it again.
        Assert.Equal(BulkPlan.Start.NotPending, plan.TryBeginApply([first]));
        Assert.True(plan.Close());
        Assert.False(plan.Close());
        Assert.Equal(BulkPlan.Start.Closed, plan.TryBeginApply([second]));
        Assert.Equal(1, plan.Remaining);
    }

    [Theory]
    [InlineData(3, false, "spn0, spn1, spn2")]
    [InlineData(3, true, "spn0, spn1, spn2 and more")]
    [InlineData(8, false, "spn0, spn1, spn2, spn3, spn4 and 3 more")]
    [InlineData(8, true, "spn0, spn1, spn2, spn3, spn4 and at least 3 more")]
    public void A_list_cell_says_when_the_directory_sent_only_part_of_the_values(int count, bool partial, string expected)
    {
        var values = new AdminEntryValues([.. Enumerable.Range(0, count).Select(i => System.Text.Encoding.UTF8.GetBytes($"spn{i}"))], partial);
        var entry = new AdminEntry("CN=Svc,DC=example,DC=test", [new KeyValuePair<string, AdminEntryValues>("servicePrincipalName", values)]);

        Assert.Equal(expected, QueryText.ListCell(entry, "servicePrincipalName"));
    }

    [Fact]
    public void A_plan_being_applied_is_never_closed_by_expiry_or_a_newer_preview()
    {
        var target = Guid.NewGuid();
        var plan = new BulkPlan(Guid.NewGuid(), Kim.Sid, Kim.SamAccountName, new BulkRequest(AdminBulkAction.Disable, null, null, null, null), "disable",
            new Dictionary<Guid, string> { [target] = "Target" }, 0, 0, _time.GetUtcNow(), _time.GetUtcNow().AddMinutes(30));

        Assert.Equal(BulkPlan.Start.Started, plan.TryBeginApply([target]));
        Assert.False(plan.TryCloseIfIdle());
        plan.EndApply();
        Assert.True(plan.TryCloseIfIdle());
        Assert.False(plan.TryCloseIfIdle());
    }

    [Fact]
    public async Task Nothing_is_searched_or_changed_for_someone_outside_the_admin_group()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminQueryOperations.Catalog, session)).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "disabled-users"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminQueryOperations.Export, new AdminQueryRunRequest(session, "disabled-users"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await PreviewAsync(session, AdminBulkAction.Disable, [Ann])).ErrorCode);
        Assert.Empty(_directory.QuerySearches);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task A_bulk_add_to_the_app_readers_group_skips_people_and_yourself()
    {
        var (ou, readers, app) = _directory.AddAppReaders();
        _policy["AppAccounts:Ou"] = ou.ToString("D");
        _policy["AppAccounts:Group"] = readers.ToString("D");
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.AddToGroup, [FakeDirectory.JordanAsTarget.Summary.Id, Ann, app], group: readers);

        Assert.Equal((AdminBulkItemState.Skip, AppAccounts.SelfJoinMessage), State(plan, FakeDirectory.JordanAsTarget.Summary.Id));
        Assert.Equal((AdminBulkItemState.Skip, AppAccounts.OutsideJoinMessage), State(plan, Ann));
        Assert.Equal(AdminBulkItemState.Change, State(plan, app).Item1);

        static (AdminBulkItemState, string) State(AdminBulkPlan plan, Guid id)
        {
            var item = plan.Items.Single(candidate => candidate.Id == id);
            return (item.State, item.Detail);
        }
    }

    [Fact]
    public async Task The_built_in_queries_find_what_they_say()
    {
        var now = _time.GetUtcNow();
        _directory.Object(Bob).Values["lockoutTime"] = [FileTime(now.AddMinutes(-5))];
        _directory.Object(Bob).Values["msDS-User-Account-Control-Computed"] = ["16"];
        _directory.AddQueryUser(1, "Lockout Over", "lockout.over", values: [("lockoutTime", FileTime(now.AddHours(-5))), ("msDS-User-Account-Control-Computed", "0")]);
        _directory.AddQueryUser(2, "Long Gone", "long.gone", values: [("lastLogonTimestamp", FileTime(now.AddDays(-200)))]);
        _directory.AddQueryUser(3, "Recent Visitor", "recent.visitor", values: [("lastLogonTimestamp", FileTime(now.AddDays(-20)))]);
        _directory.AddQueryUser(4, "Sql Service", "svc.sql", values: [("servicePrincipalName", "MSSQLSvc/sql01.example.test:1433")]);
        _directory.Object(FakeDirectory.Krbtgt.Summary.Id).Values["servicePrincipalName"] = ["kadmin/changepw"];
        _directory.AddQueryUser(5, "Delegating Account", "delegating", userAccountControl: 0x80200);
        _directory.AddQueryUser(6, "Never Expires", "never.expires", userAccountControl: 0x10200);
        _directory.Object(Ann).Values["msDS-UserPasswordExpiryTimeComputed"] = [FileTime(now.AddDays(5))];
        _directory.Object(Bob).Values["msDS-UserPasswordExpiryTimeComputed"] = [FileTime(now.AddDays(30))];
        // Without the computed expiry, pwdLastSet plus the domain's 42-day maximum age: 30 days ago expires in 12 days.
        _directory.AddQueryUser(7, "Domain Policy", "domain.policy", values: [("pwdLastSet", FileTime(now.AddDays(-30)))]);
        _directory.Object(FakeDirectory.WorkstationId).Values["operatingSystem"] = ["Windows 7 Professional"];
        var session = await SignInAsync();

        Assert.Equal(["Bob Locked"], Names(await RunAsync(session, "locked-out-users")));
        Assert.Contains("krbtgt", Names(await RunAsync(session, "disabled-users")));
        Assert.Equal(["Long Gone"], Names(await RunAsync(session, "stale-users")));
        Assert.Equal(["Long Gone", "Recent Visitor"], Names(await RunAsync(session, "stale-users", ("days", "15"))));
        Assert.Equal(["Sql Service"], Names(await RunAsync(session, "kerberoastable")));
        Assert.Equal(["Delegating Account"], Names(await RunAsync(session, "unconstrained-delegation")));
        Assert.Contains("Never Expires", Names(await RunAsync(session, "password-never-expires")));
        var expiring = await RunAsync(session, "password-expiring");
        Assert.Equal(["Ann Example", "Domain Policy"], Names(expiring));
        Assert.Equal(now.AddDays(5), DateTimeOffset.Parse(expiring.Rows[0].Cells[0]!, CultureInfo.InvariantCulture), TimeSpan.FromSeconds(1));
        Assert.Equal(["Ann Example"], Names(await RunAsync(session, "password-expiring", ("days", "7"))));
        Assert.Equal(["WS-ANN"], Names(await RunAsync(session, "unsupported-os")));
        Assert.Equal(["Dana Admin", "Domain Admins", "krbtgt"], Names(await RunAsync(session, "admin-count")));
        Assert.Equal(["All Staff", FakeDirectory.AdminGroup], Names(await RunAsync(session, "groups-without-owner")));
        Assert.Empty((await RunAsync(session, "empty-groups")).Rows);

        _directory.Object(FakeDirectory.WorkstationId).Values["operatingSystem"] = ["Windows 10 Enterprise LTSC"];
        Assert.Empty((await RunAsync(session, "unsupported-os")).Rows);
    }

    [Fact]
    public async Task Parameters_are_checked_and_only_known_queries_run()
    {
        var session = await SignInAsync();

        foreach (var parameters in new Dictionary<string, string>[] { new() { ["days"] = "14" }, new() { ["days"] = "abc" }, new() { ["days"] = "4000" }, new() { ["other"] = "1" } })
        {
            var refused = await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "stale-users", parameters));
            Assert.Equal(AdminQueryErrorCodes.InvalidQuery, refused.ErrorCode);
        }

        Assert.Equal(AdminQueryErrorCodes.UnknownQuery, (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "everything"))).ErrorCode);
        Assert.Equal(AdminQueryErrorCodes.UnknownQuery, (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, Guid.NewGuid().ToString("D")))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, null))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "(objectClass=*)"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest,
            (await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "disabled-users", Custom: Users(new AdminQueryCondition("title", AdminQueryOperator.Present))))).ErrorCode);
        Assert.Empty(_directory.QuerySearches);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7352 && record.Message.Contains("jordan.langley", StringComparison.Ordinal));

        var escaped = await RunAsync(session, "computers-by-os", ("os", "*)(objectClass=*"));
        Assert.Empty(escaped.Rows);
        Assert.Contains(@"(operatingSystem=*\2a\29\28objectClass=\2a*)", _directory.QuerySearches[^1].LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Queries_never_use_or_read_attributes_the_policy_hides()
    {
        _policy["Admin:HiddenAttributes:0"] = "operatingSystem";
        var session = await SignInAsync();

        var catalog = await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, session);
        var refused = await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, "unsupported-os"));
        var custom = await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(session, null, Custom:
            new AdminCustomQuery(AdminQueryObjectKind.Computers, AdminQueryMatch.All, [new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("operatingSystem", AdminQueryOperator.Contains, "Windows")])])));
        Assert.Empty(_directory.QuerySearches);
        var stale = await RunAsync(session, "stale-computers");

        Assert.NotNull(catalog.BuiltIn.Single(query => query.Id == "unsupported-os").Unavailable);
        Assert.Null(catalog.BuiltIn.Single(query => query.Id == "stale-users").Unavailable);
        Assert.DoesNotContain(catalog.Attributes, field => field.Name == "operatingSystem");
        Assert.Equal(AdminQueryErrorCodes.InvalidQuery, refused.ErrorCode);
        Assert.Equal(AdminQueryErrorCodes.InvalidQuery, custom.ErrorCode);
        Assert.DoesNotContain("operatingSystem", _directory.QuerySearches.Single().Attributes, StringComparer.OrdinalIgnoreCase);
        Assert.All(stale.Rows, row => Assert.Null(row.Cells[1]));
    }

    [Fact]
    public async Task Custom_queries_are_built_from_the_allow_list_with_every_value_escaped()
    {
        _directory.Object(Ann).Values["department"] = ["IT*)(x"];
        var session = await SignInAsync();
        var query = new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.Any,
        [
            new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("department", AdminQueryOperator.Is, "IT*)(x"), new AdminQueryCondition("accountFlags", AdminQueryOperator.FlagNotSet, "Disabled")]),
            new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("memberOf", AdminQueryOperator.MemberOfNested, FakeDirectory.AllStaffListId.ToString("D"))]),
        ]);

        var response = await RunCustomAsync(session, query);
        Assert.True(response.Success, response.ErrorMessage);
        var result = response.PayloadAs<AdminQueryResult>()!;

        Assert.Equal(["Ann Example", "Bob Locked", "Jordan Langley"], Names(result));
        Assert.Equal("Department", Assert.Single(result.Columns).Label);
        Assert.Equal(
            @"(&(&(objectCategory=person)(objectClass=user))(|(&(department=IT\2a\29\28x)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" +
            "(memberOf:1.2.840.113556.1.4.1941:=CN=All Staff,OU=Groups,DC=example,DC=test)))",
            _directory.QuerySearches.Single().LdapFilter);

        AdminCustomQuery[] refused =
        [
            Users(new AdminQueryCondition("unicodePwd", AdminQueryOperator.Present)),
            Users(new AdminQueryCondition("operatingSystem", AdminQueryOperator.Present)),
            Users(new AdminQueryCondition("title", AdminQueryOperator.OlderThanDays, "5")),
            Users(new AdminQueryCondition("title", AdminQueryOperator.Is, "a\nb")),
            Users(new AdminQueryCondition("title", AdminQueryOperator.Present, "x")),
            Users(new AdminQueryCondition("whenCreated", AdminQueryOperator.OlderThanDays, "-1")),
            Users(new AdminQueryCondition("accountFlags", AdminQueryOperator.FlagSet, "2")),
            Users(new AdminQueryCondition("memberOf", AdminQueryOperator.MemberOf, Ann.ToString("D"))),
            new(AdminQueryObjectKind.Users, AdminQueryMatch.All, [.. Enumerable.Range(0, 11).Select(_ => new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("title", AdminQueryOperator.Present)]))]),
        ];
        foreach (var invalid in refused)
        {
            Assert.Equal(AdminQueryErrorCodes.InvalidQuery, (await RunCustomAsync(session, invalid)).ErrorCode);
        }

        Assert.Single(_directory.QuerySearches);
    }

    [Fact]
    public async Task Results_are_counted_after_filtering_and_stop_at_the_most_a_query_looks_at()
    {
        _policy["Queries:MaxResults"] = "120";
        _directory.AddBigGroup(150);
        var session = await SignInAsync();
        var members = Users(new AdminQueryCondition("name", AdminQueryOperator.StartsWith, "Member"));

        var first = (await RunCustomAsync(session, members, page: 1)).PayloadAs<AdminQueryResult>()!;
        var last = (await RunCustomAsync(session, members, page: 2)).PayloadAs<AdminQueryResult>()!;
        var all = (await RunCustomAsync(session, members, all: true)).PayloadAs<AdminQueryResult>()!;
        var beyond = await RunCustomAsync(session, members, page: 3);
        var overflow = await RunCustomAsync(session, members, page: int.MaxValue);

        Assert.True(first.Truncated);
        Assert.Equal(120, first.Total);
        Assert.Equal(50, first.Rows.Count);
        Assert.Equal(20, last.Rows.Count);
        Assert.Equal(120, all.Rows.Count);
        Assert.Equal(120, _directory.QuerySearches[0].MaxEntries);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, beyond.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, overflow.ErrorCode);
        Assert.Equal(3, _directory.QuerySearches.Count);
    }

    [Fact]
    public async Task Exports_return_every_result_and_are_audited()
    {
        var session = await SignInAsync();

        var export = await OkAsync<AdminQueryExportPage>(AdminQueryOperations.Export, new AdminQueryRunRequest(session, "admin-count", PageSize: 1));

        Assert.Equal(3, export.Rows.Count);
        Assert.Null(export.Next);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7351 && record.Message.Contains("admin-count", StringComparison.Ordinal) && record.Message.Contains("3 rows", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Large_exports_come_in_parts_for_the_admin_who_started_them_and_select_all_stays_small()
    {
        _exportPartChars = 2_000;
        _policy["Queries:MaxBulkObjects"] = "100";
        _directory.AddBigGroup(150);
        var session = await SignInAsync();
        var members = Users(new AdminQueryCondition("name", AdminQueryOperator.StartsWith, "Member"));
        var run = new AdminQueryRunRequest(session, null, null, members);

        var first = await OkAsync<AdminQueryExportPage>(AdminQueryOperations.Export, run);
        var rows = first.Rows.ToList();
        var kim = await SignInKimAsync();
        Assert.Equal(AdminQueryErrorCodes.ExportExpired,
            (await SendAsync(AdminQueryOperations.ExportNext, new AdminQueryExportNextRequest(kim, first.Next!.Value))).ErrorCode);
        var parts = 1;
        for (var next = first.Next; next is { } id; parts++)
        {
            var part = await OkAsync<AdminQueryExportPage>(AdminQueryOperations.ExportNext, new AdminQueryExportNextRequest(session, id));
            rows.AddRange(part.Rows);
            next = part.Next;
        }

        var all = await OkAsync<AdminQueryResult>(AdminQueryOperations.Run, run with { All = true });

        Assert.True(parts > 2, $"{parts} parts");
        Assert.Equal(150, first.Total);
        Assert.Equal(150, rows.Count);
        Assert.Equal(150, rows.Select(row => row.Item.Id).Distinct().Count());
        Assert.Equal(AdminQueryErrorCodes.ExportExpired,
            (await SendAsync(AdminQueryOperations.ExportNext, new AdminQueryExportNextRequest(session, first.Next.Value))).ErrorCode);
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7351);
        Assert.Equal(150, all.Total);
        Assert.Equal(100, all.Rows.Count);
        Assert.All(all.Rows, row => Assert.Empty(row.Cells));
    }

    [Fact]
    public async Task Matches_whose_id_cant_be_read_are_counted_so_results_and_exports_say_they_are_incomplete()
    {
        _directory.AddQueryUser(1, "Readable", "svc.readable", values: [("servicePrincipalName", "http/one")]);
        Assert.True(_directory.AddQueryUser(2, "Unreadable", "svc.unreadable", values: [("servicePrincipalName", "http/two")]).Values.Remove("objectGUID"));
        var session = await SignInAsync();

        var run = await RunAsync(session, "kerberoastable");
        var export = await OkAsync<AdminQueryExportPage>(AdminQueryOperations.Export, new AdminQueryRunRequest(session, "kerberoastable"));

        Assert.Equal(1, run.Unreadable);
        Assert.Equal(1, export.Unreadable);
        Assert.DoesNotContain(run.Rows, row => row.Item.Name == "Unreadable");
    }

    [Fact]
    public async Task The_rest_of_an_export_is_gone_after_a_few_minutes()
    {
        _exportPartChars = 2_000;
        _directory.AddBigGroup(50);
        var session = await SignInAsync();
        var first = await OkAsync<AdminQueryExportPage>(AdminQueryOperations.Export,
            new AdminQueryRunRequest(session, null, null, Users(new AdminQueryCondition("name", AdminQueryOperator.StartsWith, "Member"))));

        _time.Advance(QueryExports.Lifetime);

        Assert.Equal(AdminQueryErrorCodes.ExportExpired,
            (await SendAsync(AdminQueryOperations.ExportNext, new AdminQueryExportNextRequest(session, first.Next!.Value))).ErrorCode);
    }

    [Fact]
    public async Task The_catalog_lists_saved_queries_without_definitions_and_the_editor_gets_one_at_a_time()
    {
        var jordan = await SignInAsync();
        var kim = await SignInKimAsync();
        // The largest definition the builder allows: 10 groups of 10 conditions with 256-character values.
        var largest = new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.All,
            [.. Enumerable.Range(0, AdminCustomQuery.MaxGroups).Select(group => new AdminQueryGroup(AdminQueryMatch.All,
                [.. Enumerable.Range(0, AdminCustomQuery.MaxConditions).Select(i => new AdminQueryCondition("description", AdminQueryOperator.IsNot, new string('é', AdminCustomQuery.MaxValueLength)))]))]);
        var mine = await OkAsync<AdminSavedQuery>(AdminQueryOperations.Save, new AdminQuerySaveRequest(jordan, null, "Mine", null, false, largest));

        var catalog = await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, jordan);
        var full = await OkAsync<AdminSavedQuery>(AdminQueryOperations.Get, new AdminQueryGetRequest(jordan, mine.Id));
        var kims = await SendAsync(AdminQueryOperations.Get, new AdminQueryGetRequest(kim, mine.Id));

        Assert.Null(Assert.Single(catalog.Saved).Definition);
        Assert.Equal(AdminCustomQuery.MaxGroups * AdminCustomQuery.MaxConditions, full.Definition!.Groups.Sum(group => group.Conditions.Count));
        Assert.Equal(AdminQueryErrorCodes.UnknownQuery, kims.ErrorCode);
    }

    [Fact]
    public async Task Saved_queries_are_personal_or_shared_and_only_the_owner_makes_a_shared_one_personal()
    {
        var jordan = await SignInAsync();
        var kim = await SignInKimAsync();
        var titles = Users(new AdminQueryCondition("title", AdminQueryOperator.Present));

        var personal = await OkAsync<AdminSavedQuery>(AdminQueryOperations.Save, new AdminQuerySaveRequest(jordan, null, "Mine", null, false, titles));
        var shared = await OkAsync<AdminSavedQuery>(AdminQueryOperations.Save, new AdminQuerySaveRequest(jordan, null, " Team view ", "For everyone", true, titles));
        var kimsCatalog = await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, kim);
        var unshare = await SendAsync(AdminQueryOperations.Save, new AdminQuerySaveRequest(kim, shared.Id, "Team view", null, false, titles));
        var renamed = await OkAsync<AdminSavedQuery>(AdminQueryOperations.Save, new AdminQuerySaveRequest(kim, shared.Id, "Team view 2", null, true, titles));
        var notKims = await SendAsync(AdminQueryOperations.Run, new AdminQueryRunRequest(kim, personal.Id.ToString("D")));
        var ran = await OkAsync<AdminQueryResult>(AdminQueryOperations.Run, new AdminQueryRunRequest(jordan, personal.Id.ToString("D")));
        var badGroup = await SendAsync(AdminQueryOperations.Save, new AdminQuerySaveRequest(jordan, null, "Broken", null, false,
            Users(new AdminQueryCondition("memberOf", AdminQueryOperator.MemberOf, Guid.NewGuid().ToString("D")))));
        var deleted = await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Delete, new AdminQueryDeleteRequest(kim, shared.Id));

        Assert.Equal("Team view", shared.Name);
        Assert.Equal([shared.Id], kimsCatalog.Saved.Select(query => query.Id));
        Assert.False(kimsCatalog.Saved[0].IsMine);
        Assert.Equal("jordan.langley", kimsCatalog.Saved[0].Owner);
        Assert.Equal(AdminQueryErrorCodes.InvalidQuery, unshare.ErrorCode);
        Assert.Equal("jordan.langley", renamed.Owner);
        Assert.Equal(AdminQueryErrorCodes.UnknownQuery, notKims.ErrorCode);
        Assert.Equal("Mine", ran.Title);
        Assert.Equal(AdminQueryErrorCodes.InvalidQuery, badGroup.ErrorCode);
        Assert.Empty(deleted.Saved);
        Assert.Equal(AdminQueryErrorCodes.UnknownQuery, (await SendAsync(AdminQueryOperations.Delete, new AdminQueryDeleteRequest(kim, personal.Id))).ErrorCode);
        Assert.Single((await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, jordan)).Saved);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7353 && record.Message.Contains("Team view", StringComparison.Ordinal)));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7354 && record.Message.Contains("kim.admin", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Saved_queries_that_cant_be_read_are_never_written_over()
    {
        _store = new InMemorySavedQueryStore();
        await _store.WriteAsync("{ \"Queries\": [ { \"Id\": \"not a guid\" } ] }", TestContext.Current.CancellationToken);
        var session = await SignInAsync();

        var catalog = await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, session);
        var save = await SendAsync(AdminQueryOperations.Save, new AdminQuerySaveRequest(session, null, "New", null, false, Users(new AdminQueryCondition("title", AdminQueryOperator.Present))));

        Assert.NotNull(catalog.SavedError);
        Assert.NotEmpty(catalog.BuiltIn);
        Assert.Equal(AdminQueryErrorCodes.StoreUnavailable, save.ErrorCode);
        Assert.Contains("not a guid", await _store.ReadAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7355);
    }

    [Fact]
    public async Task The_saved_queries_file_is_replaced_in_one_step_and_read_back()
    {
        using var folder = new TempDirectory();
        var file = new SavedQueryFile(Path.Combine(folder.Path, "data", "queries.json"));
        var ct = TestContext.Current.CancellationToken;

        var missing = await file.ReadAsync(ct);
        await file.WriteAsync("{ \"Queries\": [] }", ct);
        await file.WriteAsync("{ \"Queries\": [ ] }", ct);

        Assert.Null(missing);
        Assert.Equal("{ \"Queries\": [ ] }", await file.ReadAsync(ct));
        Assert.Equal(["queries.json"], Directory.GetFiles(Path.Combine(folder.Path, "data")).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Bulk_actions_need_a_recent_sign_in_and_can_be_turned_off()
    {
        _policy["Queries:AllowBulkActions"] = "false";
        var session = await SignInAsync();
        var off = await PreviewAsync(session, AdminBulkAction.Disable, [Ann]);
        _broker = null;
        _policy.Remove("Queries:AllowBulkActions");
        session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var stale = await PreviewAsync(session, AdminBulkAction.Disable, [Ann]);
        var catalog = await SendAsync(AdminQueryOperations.Catalog, session);

        Assert.Equal(AdminQueryErrorCodes.BulkDisabled, off.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(catalog.Success);
        Assert.Empty(Modifies());
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7365));
    }

    [Fact]
    public async Task A_bulk_preview_shows_what_changes_and_what_is_skipped_and_why_without_changing_anything()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var disabled = _directory.AddQueryUser(1, "Already Off", "already.off", userAccountControl: 0x202);
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.Disable,
            [Ann, FakeDirectory.WorkstationId, disabled.Id, FakeDirectory.Krbtgt.Summary.Id, Dana, Jordan, FakeDirectory.StaffGroupId, Ann, FakeDirectory.DomainControllerId]);

        Assert.NotNull(plan.PlanId);
        Assert.Equal(8, plan.Items.Count);
        Assert.Equal(AdminBulkItemState.Change, Item(plan, Ann).State);
        Assert.Equal(AdminBulkItemState.Change, Item(plan, FakeDirectory.WorkstationId).State);
        Assert.Equal(AdminBulkItemState.NoChange, Item(plan, disabled.Id).State);
        Assert.Contains("critical", Item(plan, FakeDirectory.Krbtgt.Summary.Id).Detail, StringComparison.Ordinal);
        Assert.Contains("critical", Item(plan, FakeDirectory.DomainControllerId).Detail, StringComparison.Ordinal);
        Assert.Contains("protected", Item(plan, Dana).Detail, StringComparison.Ordinal);
        Assert.Contains("your own account", Item(plan, Jordan).Detail, StringComparison.Ordinal);
        Assert.Contains("doesn't apply to groups", Item(plan, FakeDirectory.StaffGroupId).Detail, StringComparison.Ordinal);
        Assert.Empty(Modifies());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7360 && record.Message.Contains("2 to change, 1 already that way, 5 skipped", StringComparison.Ordinal));

        var applied = (await ApplyAsync(session, plan, Ann, FakeDirectory.WorkstationId)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.All(applied.Items, item => Assert.Equal(AdminBulkOutcomeState.Done, item.State));
        Assert.Equal(new AdminBulkSummary(2, 1, 5, 0, 0), applied.Summary);
        Assert.Equal(["514"], Values(Ann, "userAccountControl"));
        Assert.Equal(["4098"], Values(FakeDirectory.WorkstationId, "userAccountControl"));
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7361));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7364 && record.Message.Contains("2 changed", StringComparison.Ordinal));
        Assert.Equal(AdminQueryErrorCodes.PlanExpired, (await ApplyAsync(session, plan, Ann)).ErrorCode);
    }

    [Fact]
    public async Task Only_the_admin_who_previewed_can_apply_and_only_what_the_preview_would_change()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminBulkAction.Disable, [Ann, FakeDirectory.Krbtgt.Summary.Id]);
        var kim = await SignInKimAsync();

        Assert.Equal(AdminQueryErrorCodes.PlanExpired, (await ApplyAsync(kim, plan, Ann)).ErrorCode);
        Assert.Equal(AdminQueryErrorCodes.PlanExpired, (await ApplyAsync(session, plan with { PlanId = Guid.NewGuid() }, Ann)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await ApplyAsync(session, plan, FakeDirectory.Krbtgt.Summary.Id)).ErrorCode);
        Assert.Empty(Modifies());
        _time.Advance(BulkPlans.Lifetime);
        Assert.Equal(AdminQueryErrorCodes.PlanExpired, (await SendAsync(AdminQueryOperations.BulkFinish, new AdminBulkFinishRequest(session, plan.PlanId!.Value))).ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7364 && record.Message.Contains("expired before it was applied", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Every_object_is_checked_again_when_it_is_applied()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminBulkAction.Disable, [Ann]);
        _directory.Object(Ann).Values["adminCount"] = ["1"];

        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal(AdminBulkOutcomeState.Skipped, Assert.Single(applied.Items).State);
        Assert.Equal(new AdminBulkSummary(0, 0, 1, 0, 0), applied.Summary);
        Assert.Empty(Modifies());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7362 && record.Message.Contains("Ann Example", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Bulk_group_changes_skip_members_already_there_and_never_remove_the_admin_from_the_admin_group()
    {
        var session = await SignInAsync();

        var add = await PlanAsync(session, AdminBulkAction.AddToGroup, [Ann, FakeDirectory.WorkstationId, FakeDirectory.StaffGroupId], group: FakeDirectory.StaffGroupId);
        var primary = await PlanAsync(session, AdminBulkAction.AddToGroup, [Ann], group: FakeDirectory.DomainUsersGroupId);
        var leave = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [Jordan], group: FakeDirectory.ShipAdminsGroupId);
        var applied = (await ApplyAsync(session, add, FakeDirectory.WorkstationId)).PayloadAs<AdminBulkApplyResult>()!;
        _directory.Object(FakeDirectory.AllStaffListId).DenyWrite.Add("member");
        var denied = await PreviewAsync(session, AdminBulkAction.AddToGroup, [Ann], group: FakeDirectory.AllStaffListId);
        var notGroup = await PreviewAsync(session, AdminBulkAction.AddToGroup, [Ann], group: FakeDirectory.StaffOuId);

        Assert.Equal(AdminBulkItemState.NoChange, Item(add, Ann).State);
        Assert.Equal(AdminBulkItemState.Change, Item(add, FakeDirectory.WorkstationId).State);
        Assert.Equal(AdminBulkItemState.Skip, Item(add, FakeDirectory.StaffGroupId).State);
        Assert.Contains("primary group", Item(primary, Ann).Detail, StringComparison.Ordinal);
        Assert.Null(primary.PlanId);
        Assert.Equal(AdminBulkItemState.Skip, Item(leave, Jordan).State);
        Assert.Equal(AdminBulkOutcomeState.Done, Assert.Single(applied.Items).State);
        Assert.Contains("CN=WS-ANN,OU=Computers,DC=example,DC=test", Values(FakeDirectory.StaffGroupId, "member"));
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, notGroup.ErrorCode);
    }

    [Fact]
    public async Task Bulk_removals_never_cut_your_only_route_into_the_admin_group()
    {
        // Jordan is in SHIP Admins only through IT.
        var jordan = FakeDirectory.JordanAsTarget;
        var it = _directory.AddGroup(4977, "IT", jordan.DistinguishedName);
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Remove(jordan.DistinguishedName);
        admins.Add(_directory.Object(it).DistinguishedName);
        var session = await SignInAsync();

        var leave = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [Jordan], group: it);
        var nested = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [it], group: FakeDirectory.ShipAdminsGroupId);

        Assert.Contains("directory admin console", Item(leave, Jordan).Detail, StringComparison.Ordinal);
        Assert.Equal(AdminBulkItemState.Skip, Item(nested, it).State);
        Assert.Contains("directory admin console", Item(nested, it).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_bulk_removal_still_removes_a_member_whose_groups_are_more_than_SHIP_reads()
    {
        // Ann is in Staff, but her memberOf stops before it.
        _directory.ValueLimits["memberOf"] = 0;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [Ann], group: FakeDirectory.StaffGroupId);
        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal(AdminBulkItemState.Change, Item(plan, Ann).State);
        Assert.Contains("more groups than SHIP reads", Item(plan, Ann).Detail, StringComparison.Ordinal);
        Assert.Equal(AdminBulkOutcomeState.Done, Assert.Single(applied.Items).State);
        Assert.DoesNotContain(Values(FakeDirectory.StaffGroupId, "member"), member => member.StartsWith("CN=Ann Example,", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_bulk_removal_that_would_take_the_admin_out_of_the_admin_group_is_put_back()
    {
        var staffDn = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(staffDn);
        _directory.AdminAccessThrough = (FakeDirectory.ShipAdminsGroupId, staffDn);
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [FakeDirectory.StaffGroupId], group: FakeDirectory.ShipAdminsGroupId);
        var applied = (await ApplyAsync(session, plan, FakeDirectory.StaffGroupId)).PayloadAs<AdminBulkApplyResult>()!;

        var outcome = Assert.Single(applied.Items);
        Assert.Equal((AdminBulkOutcomeState.Failed, false), (outcome.State, outcome.PartlyDone));
        Assert.Equal(AdminErrorCodes.SelfAction, outcome.ErrorCode);
        Assert.Contains(staffDn, Values(FakeDirectory.ShipAdminsGroupId, "member"));
        Assert.Contains(FakeDirectory.Jordan.Sid, _directory.GroupMembers[FakeDirectory.AdminGroup]);
    }

    [Fact]
    public async Task A_bulk_removal_SHIP_couldnt_confirm_is_skipped_or_says_it_wasnt_a_member()
    {
        var staffDn = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(staffDn);
        _directory.AdminAccessThrough = (FakeDirectory.ShipAdminsGroupId, staffDn);
        // Neither Staff's nor Ann's memberOf shows the admin group.
        _directory.ValueLimits["memberOf"] = 0;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [FakeDirectory.StaffGroupId, Ann], group: FakeDirectory.ShipAdminsGroupId);
        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        // Staff could be Jordan's route into the admin group and SHIP can't follow it, so the preview already leaves it.
        Assert.Equal(AdminBulkItemState.Skip, Item(plan, FakeDirectory.StaffGroupId).State);
        Assert.Contains("directory admin console", Item(plan, FakeDirectory.StaffGroupId).Detail, StringComparison.Ordinal);
        var ann = Assert.Single(applied.Items);
        Assert.Contains(staffDn, Values(FakeDirectory.ShipAdminsGroupId, "member"));
        Assert.Equal(AdminBulkOutcomeState.NoChange, ann.State);
        Assert.DoesNotContain(Values(FakeDirectory.ShipAdminsGroupId, "member"), member => member.StartsWith("CN=Ann Example,", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_bulk_add_takes_a_user_who_must_change_their_password_out_of_a_group_that_denies_it_again()
    {
        var carl = _directory.AddObjectUser($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.GroupDeniesChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.AddToGroup, [carl], group: FakeDirectory.StaffGroupId);
        var outcome = Assert.Single((await ApplyAsync(session, plan, carl)).PayloadAs<AdminBulkApplyResult>()!.Items);

        Assert.Equal((AdminBulkOutcomeState.Failed, false, AdminErrorCodes.MustChangeNotPossible), (outcome.State, outcome.PartlyDone, outcome.ErrorCode));
        Assert.DoesNotContain($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", Values(FakeDirectory.StaffGroupId, "member"));
    }

    [Fact]
    public async Task A_bulk_add_that_couldnt_be_taken_out_again_says_the_group_changed()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.GroupDeniesChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.AddToGroup, [carl], group: FakeDirectory.StaffGroupId);
        _directory.BeforeNextModify = () => _directory.BeforeNextModify = () => throw new InvalidOperationException("The admin's token couldn't be made.");
        var outcome = Assert.Single((await ApplyAsync(session, plan, carl)).PayloadAs<AdminBulkApplyResult>()!.Items);

        // Still failed, but the results shown must be read again: Carl is in the group now.
        Assert.Equal((AdminBulkOutcomeState.Failed, true, AdminErrorCodes.MustChangeNotPossible), (outcome.State, outcome.PartlyDone, outcome.ErrorCode));
        Assert.Contains(carlDn, Values(FakeDirectory.StaffGroupId, "member"));
    }

    [Fact]
    public async Task A_bulk_removal_puts_back_a_user_who_must_change_their_password_when_the_group_was_their_only_allow()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(FakeDirectory.StaffGroupId).Values["member"].Add(carlDn);
        _directory.GroupAllowsChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [carl], group: FakeDirectory.StaffGroupId);
        var outcome = Assert.Single((await ApplyAsync(session, plan, carl)).PayloadAs<AdminBulkApplyResult>()!.Items);

        Assert.Equal((AdminBulkOutcomeState.Failed, false, AdminErrorCodes.MustChangeNotPossible), (outcome.State, outcome.PartlyDone, outcome.ErrorCode));
        Assert.Contains(carlDn, Values(FakeDirectory.StaffGroupId, "member"));
    }

    [Fact]
    public async Task A_bulk_put_back_that_throws_still_says_what_to_do()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(FakeDirectory.StaffGroupId).Values["member"].Add(carlDn);
        _directory.GroupAllowsChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [carl], group: FakeDirectory.StaffGroupId);
        _directory.BeforeNextModify = () => _directory.BeforeNextModify = () => throw new InvalidOperationException("The admin's token couldn't be made.");
        var outcome = Assert.Single((await ApplyAsync(session, plan, carl)).PayloadAs<AdminBulkApplyResult>()!.Items);

        Assert.Equal((AdminBulkOutcomeState.Failed, true, AdminErrorCodes.MustChangeNotPossible), (outcome.State, outcome.PartlyDone, outcome.ErrorCode));
        Assert.Contains("couldn't put them back", outcome.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(carlDn, Values(FakeDirectory.StaffGroupId, "member"));
    }

    [Fact]
    public async Task A_bulk_removal_still_removes_a_member_whose_groups_the_admin_cant_read()
    {
        // Ann is in Staff, but the admin can't read her memberOf.
        _directory.AttributesUnreadable.Add("memberOf");
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.RemoveFromGroup, [Ann], group: FakeDirectory.StaffGroupId);
        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal(AdminBulkItemState.Change, Item(plan, Ann).State);
        Assert.Equal(AdminBulkOutcomeState.Done, Assert.Single(applied.Items).State);
        Assert.DoesNotContain(Values(FakeDirectory.StaffGroupId, "member"), member => member.StartsWith("CN=Ann Example,", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Bulk_moves_follow_the_consoles_move_rules_and_limit()
    {
        _policy["AdminLifecycle:MaxBulkMove"] = "1";
        var session = await SignInAsync();

        var system = await PreviewAsync(session, AdminBulkAction.Move, [Ann], container: FakeDirectory.DomainControllersOuId);
        var tooMany = await PreviewAsync(session, AdminBulkAction.Move, [Ann, Bob], container: FakeDirectory.GroupsOuId);
        _directory.Object(Bob).ProtectedFromDeletion = true;
        var plan = await PlanAsync(session, AdminBulkAction.Move, [Ann, Bob, Jordan, FakeDirectory.StaffGroupId], container: FakeDirectory.GroupsOuId);
        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal(AdminErrorCodes.WrongKind, system.ErrorCode);
        Assert.Equal(AdminQueryErrorCodes.TooManyObjects, tooMany.ErrorCode);
        Assert.Equal(AdminBulkItemState.Change, Item(plan, Ann).State);
        Assert.Contains("protected from accidental deletion", Item(plan, Bob).Detail, StringComparison.Ordinal);
        Assert.Contains("your own account", Item(plan, Jordan).Detail, StringComparison.Ordinal);
        Assert.Equal(AdminBulkItemState.NoChange, Item(plan, FakeDirectory.StaffGroupId).State);
        Assert.Equal(AdminBulkOutcomeState.Done, Assert.Single(applied.Items).State);
        Assert.Equal("CN=Ann Example,OU=Groups,DC=example,DC=test", _directory.Object(Ann).DistinguishedName);
        Assert.Equal([$"move {Ann} to CN=Ann Example,OU=Groups,DC=example,DC=test by jordan.langley"], _directory.LifecycleCalls);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7201 && record.Message.Contains("moved to OU=Groups", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_bulk_move_reads_the_destination_again_for_each_object()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminBulkAction.Move, [Ann, Bob], container: FakeDirectory.GroupsOuId);
        // Once Ann has moved, someone renames the destination.
        _directory.AfterNextMove = () => _ = _directory.MoveAsync(FakeDirectory.Jordan, FakeDirectory.GroupsOuId, "OU=Teams", null, CancellationToken.None);

        var applied = (await ApplyAsync(session, plan, Ann, Bob)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.All(applied.Items, item => Assert.Equal(AdminBulkOutcomeState.Done, item.State));
        Assert.Equal($"move {Bob} to CN=Bob Locked,OU=Teams,DC=example,DC=test by jordan.langley", _directory.LifecycleCalls[^1]);
    }

    [Fact]
    public async Task A_bulk_move_onto_a_name_already_there_says_so()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminBulkAction.Move, [Ann], container: FakeDirectory.GroupsOuId);
        _directory.NextLifecycleOutcome = AdminChangeOutcome.NameTaken;

        var outcome = Assert.Single((await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!.Items);

        Assert.Equal((AdminBulkOutcomeState.Failed, AdminLifecycleErrorCodes.NameTaken), (outcome.State, outcome.ErrorCode));
        Assert.Contains("same name", outcome.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bulk_attribute_changes_only_set_allowed_attributes_and_never_log_values()
    {
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.SetAttribute, [Ann, FakeDirectory.WorkstationId], attribute: "Description", value: "  Moved to the new office  ");
        var applied = (await ApplyAsync(session, plan, Ann, FakeDirectory.WorkstationId)).PayloadAs<AdminBulkApplyResult>()!;
        var notAllowed = await PreviewAsync(session, AdminBulkAction.SetAttribute, [Ann], attribute: "mobile", value: "1");

        Assert.Contains("\"Test account\" will become \"Moved to the new office\"", Item(plan, Ann).Detail, StringComparison.Ordinal);
        Assert.Contains("will be set", Item(plan, FakeDirectory.WorkstationId).Detail, StringComparison.Ordinal);
        Assert.All(applied.Items, item => Assert.Equal(AdminBulkOutcomeState.Done, item.State));
        Assert.Equal(["Moved to the new office"], Values(Ann, "description"));
        Assert.Equal(["Moved to the new office"], Values(FakeDirectory.WorkstationId, "description"));
        Assert.Equal(AdminErrorCodes.NotEditable, notAllowed.ErrorCode);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains("new office", StringComparison.Ordinal) || record.Message.Contains("Test account", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_bulk_attribute_change_leaves_values_changed_since_the_preview_and_values_it_couldnt_show()
    {
        _directory.Object(FakeDirectory.WorkstationId).Values["description"] = ["First", "Second"];
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.SetAttribute, [Ann, FakeDirectory.WorkstationId], attribute: "description", value: "Finance");
        // Another admin changes Ann's description after the preview.
        _directory.Object(Ann).Values["description"] = ["Legal"];
        var applied = (await ApplyAsync(session, plan, Ann)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal(AdminBulkItemState.Skip, Item(plan, FakeDirectory.WorkstationId).State);
        Assert.Equal(AdminBulkOutcomeState.Skipped, Assert.Single(applied.Items).State);
        Assert.Contains("changed since the preview", applied.Items[0].Message, StringComparison.Ordinal);
        Assert.Equal(["Legal"], Values(Ann, "description"));
        Assert.Equal(["First", "Second"], Values(FakeDirectory.WorkstationId, "description"));
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Read_only_attributes_and_settings_that_would_let_bulk_actions_change_sign_in_are_refused()
    {
        _policy["Admin:ReadOnlyAttributes:0"] = "description";
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.NotEditable, (await PreviewAsync(session, AdminBulkAction.SetAttribute, [Ann], attribute: "description", value: "x")).ErrorCode);

        foreach (var attribute in new[] { "userAccountControl", "userPrincipalName", "otherMailbox", "showInAdvancedViewOnly", "primaryGroupID" })
        {
            _broker = null;
            _policy["Queries:BulkAttributes:0"] = attribute;
            await TestBroker.RefusedForBrokenRulesAsync(async () => await PreviewAsync(await SignInAsync(), AdminBulkAction.Disable, [Ann]));
        }
    }

    [Fact]
    public async Task The_object_limit_counts_each_object_once()
    {
        _policy["Queries:MaxBulkObjects"] = "2";
        var session = await SignInAsync();

        var tooMany = await PreviewAsync(session, AdminBulkAction.Disable, [Ann, Bob, FakeDirectory.WorkstationId]);
        var duplicates = await PreviewAsync(session, AdminBulkAction.Disable, [Ann, Ann, Bob]);

        Assert.Equal(AdminQueryErrorCodes.TooManyObjects, tooMany.ErrorCode);
        Assert.True(duplicates.Success);
    }

    [Fact]
    public async Task One_object_failing_does_not_stop_the_rest_and_stopping_leaves_the_rest_alone()
    {
        var first = _directory.AddQueryUser(1, "First Off", "first.off", userAccountControl: 0x202);
        var second = _directory.AddQueryUser(2, "Second Off", "second.off", userAccountControl: 0x202);
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminBulkAction.Enable, [first.Id, second.Id]);
        _directory.NextModifyOutcome = AdminChangeOutcome.AccessDenied;

        var applied = (await ApplyAsync(session, plan, first.Id, second.Id)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.Equal([AdminBulkOutcomeState.Failed, AdminBulkOutcomeState.Done], applied.Items.Select(item => item.State));
        Assert.Equal(AdminErrorCodes.AccessDenied, applied.Items[0].ErrorCode);
        Assert.Equal(new AdminBulkSummary(1, 0, 0, 1, 0), applied.Summary);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7363 && record.Message.Contains("First Off", StringComparison.Ordinal));

        var stop = await PlanAsync(session, AdminBulkAction.Disable, [Ann, FakeDirectory.WorkstationId]);
        await ApplyAsync(session, stop, Ann);
        var summary = await OkAsync<AdminBulkSummary>(AdminQueryOperations.BulkFinish, new AdminBulkFinishRequest(session, stop.PlanId!.Value));

        Assert.Equal(new AdminBulkSummary(1, 0, 0, 0, 1), summary);
        Assert.Equal(AdminQueryErrorCodes.PlanExpired, (await ApplyAsync(session, stop, FakeDirectory.WorkstationId)).ErrorCode);
        Assert.Equal(["4096"], Values(FakeDirectory.WorkstationId, "userAccountControl"));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7364 && record.Message.Contains("was stopped", StringComparison.Ordinal) && record.Message.Contains("1 not applied", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Bulk_unlock_only_unlocks_accounts_that_are_locked_out()
    {
        _directory.Object(Bob).Values["lockoutTime"] = [FileTime(_time.GetUtcNow().AddMinutes(-5))];
        _directory.Object(Bob).Values["msDS-User-Account-Control-Computed"] = ["16"];
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminBulkAction.Unlock, [Bob, Ann]);
        await ApplyAsync(session, plan, Bob);

        Assert.Equal(AdminBulkItemState.Change, Item(plan, Bob).State);
        Assert.Equal(AdminBulkItemState.NoChange, Item(plan, Ann).State);
        Assert.Contains($"unlock {Bob} by jordan.langley", _directory.AdminCalls);
    }

    [Fact]
    public async Task Malformed_bulk_requests_are_refused()
    {
        var session = await SignInAsync();

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await PreviewAsync(session, AdminBulkAction.AddToGroup, [Ann])).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await PreviewAsync(session, AdminBulkAction.Enable, [Ann], value: "x")).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await PreviewAsync(session, AdminBulkAction.Enable, [Ann], container: FakeDirectory.GroupsOuId)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest,
            (await SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, AdminBulkAction.Enable, [FakeDirectory.JordanAsTarget.Summary.Sid]))).ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Bulk_expire_laps_uses_the_laps_tabs_expire_now_on_computers_laps_manages()
    {
        var computer = FakeDirectory.WorkstationId;
        var session = await SignInAsync();

        var unmanaged = await PlanAsync(session, AdminBulkAction.ExpireLapsPassword, [computer, FakeDirectory.DomainControllerId, Ann]);
        _directory.SetWindowsLaps(computer, "Administrator", "Laps-Secret-1", _time.GetUtcNow().AddDays(-1), _time.GetUtcNow().AddDays(20));
        var plan = await PlanAsync(session, AdminBulkAction.ExpireLapsPassword, [computer, FakeDirectory.DomainControllerId]);
        var applied = (await ApplyAsync(session, plan, computer)).PayloadAs<AdminBulkApplyResult>()!;

        Assert.True((await OkAsync<AdminQueryCatalog>(AdminQueryOperations.Catalog, session)).Bulk.LapsAvailable);
        Assert.Equal(AdminBulkItemState.Skip, Item(unmanaged, computer).State);
        Assert.Contains("LAPS doesn't manage", Item(unmanaged, computer).Detail, StringComparison.Ordinal);
        Assert.Contains("critical", Item(unmanaged, FakeDirectory.DomainControllerId).Detail, StringComparison.Ordinal);
        Assert.Equal(AdminBulkItemState.Skip, Item(unmanaged, Ann).State);
        Assert.Equal(AdminBulkItemState.Change, Item(plan, computer).State);
        Assert.Equal(AdminBulkOutcomeState.Done, Assert.Single(applied.Items).State);
        Assert.Equal([FileTime(_time.GetUtcNow())], Values(computer, AdminSecretText.WindowsLapsExpiry));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7302 && record.Message.Contains("jordan.langley", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7361);
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name is AdminSecretText.WindowsLapsPassword or AdminSecretText.WindowsLapsEncryptedPassword);
    }
}
