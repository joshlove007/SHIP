using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.ImportExport;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class ImportExportTests
{
    private const string StaffDn = "OU=Staff," + FakeDirectory.DomainDn;
    private const string FilePassword = "File-Pass-Word-91";

    private static readonly DirectoryAccount Kim = new(
        "S-1-5-21-100-200-300-1300", "kim.admin", "kim.admin@example.test", "Kim Admin", "CN=Kim Admin,CN=Users,DC=example,DC=test", true);

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private int? _partChars;
    private long? _previewBytes;
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
        services: services =>
        {
            if (_partChars is { } chars)
            {
                services.AddSingleton(new ExportParts(_time, chars));
            }

            if (_previewBytes is { } bytes)
            {
                services.AddSingleton(new ImportPreviewLimit(bytes));
            }
        });

    private static Guid Ann => FakeDirectory.Ann.Summary.Id;

    private static Guid Bob => FakeDirectory.LockedBob.Summary.Id;

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync(string username = "jordan.langley") => Broker.SignInAsync(_time, username);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<T>()!;
    }

    private static AdminImportRow Row(int line, string? key, params (string Name, string Value)[] values) =>
        new(line, key, values.ToDictionary(pair => pair.Name, pair => pair.Value, StringComparer.OrdinalIgnoreCase));

    private Task<BrokerResponse> PreviewAsync(SessionRequest session, AdminImportMode mode, IReadOnlyList<AdminImportRow> rows, Guid? parent = null, string? template = null,
        bool passwords = false, AdminImportMatch match = AdminImportMatch.SamAccountName, bool clear = false) =>
        SendAsync(AdminImportExportOperations.Preview, new AdminImportPreviewRequest(session, mode, rows, match, parent?.ToString("D"), template, passwords, clear));

    private async Task<AdminImportPlan> PlanAsync(SessionRequest session, AdminImportMode mode, IReadOnlyList<AdminImportRow> rows, Guid? parent = null, string? template = null,
        bool passwords = false, AdminImportMatch match = AdminImportMatch.SamAccountName)
    {
        var response = await PreviewAsync(session, mode, rows, parent, template, passwords, match);
        Assert.True(response.Success, $"{response.ErrorCode}: {response.ErrorMessage}");
        return response.PayloadAs<AdminImportPlan>()!;
    }

    private Task<BrokerResponse> ApplyAsync(SessionRequest session, AdminImportPlan plan, params AdminImportApplyRow[] rows) =>
        SendAsync(AdminImportExportOperations.Apply, new AdminImportApplyRequest(session, plan.PlanId ?? Guid.Empty,
            rows.Length > 0 ? rows : [.. plan.Rows.Where(row => row.Action is AdminImportRowAction.Create or AdminImportRowAction.Update).Select(row => new AdminImportApplyRow(row.Line))]));

    private static AdminImportPreviewRow Line(AdminImportPlan plan, int line) => plan.Rows.Single(row => row.Line == line);

    private List<string> Modifies() => [.. _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal))];

    private List<FakeLogRecord> Logs(int id) => [.. _logs.GetSnapshot().Where(record => record.Id.Id == id)];

    private Task<BrokerResponse> ExportAsync(SessionRequest session, IReadOnlyList<string> attributes, AdminObjectFilter? list = AdminObjectFilter.User, string? search = null,
        AdminCustomQuery? custom = null, AdminExportFormat format = AdminExportFormat.Csv) =>
        SendAsync(AdminImportExportOperations.Export, new AdminExportRequest(session, attributes, format, custom is null ? list : null, search, Custom: custom));

    [Fact]
    public async Task Exports_hold_the_chosen_attributes_of_a_list_or_query_as_the_admin_reads_them()
    {
        var session = await SignInAsync();

        var page = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export,
            new AdminExportRequest(session, ["sAMAccountName", "title", "objectGUID", "objectSid", "manager"], AdminExportFormat.Ldif, AdminObjectFilter.User, "bob"));
        var bob = Assert.Single(page.Rows);
        var custom = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export, new AdminExportRequest(session, ["mail"], AdminExportFormat.Csv,
            Custom: new AdminCustomQuery(AdminQueryObjectKind.Users, AdminQueryMatch.All, [new AdminQueryGroup(AdminQueryMatch.All, [new AdminQueryCondition("sAMAccountName", AdminQueryOperator.Is, "ann.example")])])));

        Assert.Equal(["sAMAccountName", "title", "objectGUID", "objectSid", "manager"], page.Attributes);
        Assert.Equal(Bob, bob.Id);
        Assert.Equal(["bob.locked"], bob.Values[0].Text);
        Assert.Equal(["Support Engineer"], bob.Values[1].Text);
        Assert.Equal([Bob.ToString("D")], bob.Values[2].Text);
        Assert.Equal([Convert.ToBase64String(Bob.ToByteArray())], bob.Values[2].Base64);
        Assert.Equal([FakeDirectory.LockedBob.Summary.Sid], bob.Values[3].Text);
        Assert.Equal([FakeDirectory.Ann.DistinguishedName], bob.Values[4].Text);
        Assert.Equal(Ann, Assert.Single(custom.Rows).Id);
        Assert.Contains("sAMAccountName, title, objectGUID, objectSid, manager", Logs(7680)[0].Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("unicodePwd")]
    [InlineData("msLAPS-Password")]
    [InlineData("ms-Mcs-AdmPwd")]
    [InlineData("msLAPS-EncryptedPassword")]
    [InlineData("msFVE-RecoveryPassword")]
    [InlineData("pwmResponseSet")]
    [InlineData("pwmOtpSecret")]
    [InlineData("nTSecurityDescriptor")]
    [InlineData("telephoneNumber")]
    public async Task Secrets_and_hidden_attributes_are_never_exported(string attribute)
    {
        _policy["Admin:HiddenAttributes:0"] = "telephoneNumber";
        var session = await SignInAsync();

        var response = await ExportAsync(session, ["sAMAccountName", attribute]);

        Assert.Equal(AdminImportExportErrorCodes.AttributeRefused, response.ErrorCode);
        Assert.Empty(_directory.QuerySearches);
        Assert.DoesNotContain(_directory.RequestedAttributes, name => string.Equals(name, attribute, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Exports_follow_the_kinds_the_policy_allows_and_come_in_parts_for_their_admin_only()
    {
        _policy["ImportExport:AllowedObjectTypes:0"] = "User";
        _partChars = 300;
        var session = await SignInAsync();

        var groups = await ExportAsync(session, ["sAMAccountName"], AdminObjectFilter.Group);
        var first = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export, new AdminExportRequest(session, ["sAMAccountName", "description"], AdminExportFormat.Csv, AdminObjectFilter.User));
        var kimSession = await SignInKimAsync();
        var stolen = await SendAsync(AdminImportExportOperations.ExportNext, new AdminExportNextRequest(kimSession, first.Next!.Value));
        var rows = new List<AdminExportRow>(first.Rows);
        for (var next = first.Next; next is { } id;)
        {
            var part = await OkAsync<AdminExportPage>(AdminImportExportOperations.ExportNext, new AdminExportNextRequest(session, id));
            rows.AddRange(part.Rows);
            next = part.Next;
        }

        Assert.Equal(AdminImportExportErrorCodes.KindNotAllowed, groups.ErrorCode);
        Assert.True(first.Rows.Count < first.Total);
        Assert.Equal(AdminImportExportErrorCodes.ExportExpired, stolen.ErrorCode);
        Assert.Equal(first.Total, rows.Count);
        Assert.Equal(rows.Count, rows.Select(row => row.Id).Distinct().Count());
    }

    [Fact]
    public async Task The_users_list_export_finds_what_the_list_finds_but_never_by_a_hidden_attribute()
    {
        _directory.AddQueryUser(1, "Pat Doe", "pdoe").Values["userPrincipalName"] = ["patricia.alias@example.test"];
        var session = await SignInAsync();

        var page = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export, new AdminExportRequest(session, ["sAMAccountName"], AdminExportFormat.Csv, AdminObjectFilter.User, "patricia"));

        Assert.Equal(["pdoe"], Assert.Single(page.Rows).Values[0].Text);

        _policy["Admin:HiddenAttributes:0"] = "userPrincipalName";
        _broker = null;
        var hidden = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export,
            new AdminExportRequest(await SignInAsync(), ["sAMAccountName"], AdminExportFormat.Csv, AdminObjectFilter.User, "patricia"));

        Assert.Empty(hidden.Rows);
    }

    [Fact]
    public async Task An_object_too_large_for_one_part_loses_values_until_it_fits_and_says_so()
    {
        _partChars = 2000;
        _directory.AddQueryUser(1, "Big Values", "big.values").Values["otherTelephone"] = [.. Enumerable.Range(0, 10).Select(i => i + new string('5', 499))];
        var session = await SignInAsync();

        var page = await OkAsync<AdminExportPage>(AdminImportExportOperations.Export,
            new AdminExportRequest(session, ["sAMAccountName", "otherTelephone"], AdminExportFormat.Csv, AdminObjectFilter.User, "big.values"));

        var row = Assert.Single(page.Rows);
        Assert.True(page.Partial);
        Assert.Null(page.Next);
        Assert.Equal(["big.values"], row.Values[0].Text);
        Assert.False(row.Values[0].Partial);
        Assert.True(row.Values[1].Partial);
        Assert.InRange(row.Values[1].Text.Count, 1, 3);
        Assert.Equal(row.Values[1].Text, Enumerable.Range(0, row.Values[1].Text.Count).Select(i => i + new string('5', 499)));
    }

    [Fact]
    public async Task Import_and_export_are_refused_when_turned_off_and_options_say_so()
    {
        _policy["ImportExport:Enabled"] = "false";
        var session = await SignInAsync();

        var options = await OkAsync<AdminImportExportOptions>(AdminImportExportOperations.Options, session);
        var export = await ExportAsync(session, ["sAMAccountName"]);
        var preview = await PreviewAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "x"))]);

        Assert.False(options.Enabled);
        Assert.Equal(AdminImportExportErrorCodes.Disabled, export.ErrorCode);
        Assert.Equal(AdminImportExportErrorCodes.Disabled, preview.ErrorCode);
    }

    [Fact]
    public async Task An_update_preview_shows_each_row_and_changes_nothing_and_applying_changes_what_it_showed()
    {
        _directory.AddQueryUser(1, "Former Contractor", "former.contractor");
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.Update,
        [
            Row(2, "ann.example", ("title", "Engineer"), ("department", "R&D")),
            Row(3, "bob.locked", ("title", "Support Engineer")),
            Row(4, "nobody.here", ("title", "x")),
            Row(5, "ANN.EXAMPLE", ("title", "Twice")),
            Row(6, "former.contractor", ("title", "Gone")),
        ]);
        var callsAfterPreview = Modifies();
        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply,
            new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2), new AdminImportApplyRow(6)]));

        Assert.Equal(AdminImportRowAction.Update, Line(plan, 2).Action);
        Assert.Contains("title: set to \"Engineer\"", Line(plan, 2).Changes);
        Assert.Equal(AdminImportRowAction.NoChange, Line(plan, 3).Action);
        Assert.Equal(AdminImportRowAction.Skip, Line(plan, 4).Action);
        Assert.Equal(AdminErrorCodes.NotFound, Line(plan, 4).Code);
        Assert.Equal(AdminImportRowAction.Skip, Line(plan, 5).Action);
        Assert.Contains("Line 2", Line(plan, 5).Problem, StringComparison.Ordinal);
        Assert.Empty(callsAfterPreview);
        Assert.All(applied.Rows, row => Assert.Equal(AdminImportOutcomeState.Done, row.State));
        Assert.Equal("Engineer", _directory.Object(Ann).Text("title"));
        Assert.Equal("R&D", _directory.Object(Ann).Text("department"));
        Assert.Equal(0, applied.Remaining);
        Assert.Equal(new AdminImportSummary(2, 1, 2, 0, 0), applied.Summary);
        Assert.Single(Logs(7685));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains("Engineer", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_row_that_changed_since_the_preview_is_left_alone()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminImportMode.Update, [Row(2, "bob.locked", ("title", "Lead"))]);

        // Someone else changes Bob's title after the admin saw the preview: the admin approved replacing what they saw.
        _directory.Object(Bob).Values["title"] = ["Manager"];
        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply, new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2)]));

        var row = Assert.Single(applied.Rows);
        Assert.Equal(AdminImportOutcomeState.Skipped, row.State);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, row.Code);
        Assert.Equal("Manager", _directory.Object(Bob).Text("title"));
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Imports_never_change_the_admins_own_account_critical_objects_or_protected_ones_when_that_is_off()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.Update,
        [
            Row(2, "jordan.langley", ("title", "Boss")),
            Row(3, "krbtgt", ("description", "x")),
            Row(4, "dana.admin", ("title", "x")),
            Row(5, "DC01$", ("description", "x")),
        ]);

        Assert.Equal(AdminErrorCodes.SelfAction, Line(plan, 2).Code);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, Line(plan, 3).Code);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, Line(plan, 4).Code);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, Line(plan, 5).Code);
        Assert.Null(plan.PlanId);
    }

    [Theory]
    [InlineData("protected account")]
    [InlineData("protected group")]
    [InlineData("admin group")]
    [InlineData("SHIP admin")]
    public async Task With_fresh_sign_ins_off_imports_still_need_one_to_change_protected_objects(string what)
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        var session = await SignInAsync();
        if (what == "protected group")
        {
            _directory.Object(FakeDirectory.AllStaffListId).Values["adminCount"] = ["1"];
        }

        if (what == "SHIP admin")
        {
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(_directory.Object(FakeDirectory.LockedBob.Summary.Id).DistinguishedName);
        }

        _time.Advance(TimeSpan.FromHours(2));
        AdminImportRow[] rows = what == "SHIP admin"
            ? [Row(2, "bob.locked", ("title", "x"))]
            : what == "protected account"
            ? [Row(2, "dana.admin", ("title", "x"))]
            : [Row(2, "bob.locked") with { AddToGroups = [what == "admin group" ? FakeDirectory.AdminGroup : "All Staff"] }];

        var stale = await PreviewAsync(session, AdminImportMode.Update, rows);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Empty(Modifies());
        Assert.True((await PreviewAsync(await SignInAsync(), AdminImportMode.Update, rows)).Success);
    }

    [Theory]
    [InlineData("title", "Admin:ReadOnlyAttributes:0", "title")]
    [InlineData("title", "ImportExport:Attributes:0", "department")]
    [InlineData("userPrincipalName", null, null)]
    [InlineData("otherMailbox", null, null)]
    [InlineData("pwmResponseSet", null, null)]
    [InlineData("manager", null, null)]
    public async Task Columns_imports_may_not_set_refuse_the_whole_preview(string column, string? setting, string? value)
    {
        if (setting is not null)
        {
            _policy[setting] = value;
        }

        var session = await SignInAsync();

        var response = await PreviewAsync(session, AdminImportMode.Update, [Row(2, "ann.example", (column, "x@example.test"))]);

        Assert.Equal(AdminImportExportErrorCodes.AttributeRefused, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Values_are_checked_against_their_syntax_and_rows_against_the_most_allowed()
    {
        _policy["ImportExport:MaxRows"] = "2";
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", new string('x', 200))), Row(3, "bob.locked", ("title", "ok\u0007"))]);
        var tooMany = await PreviewAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "a")), Row(3, "bob.locked", ("title", "b")), Row(4, "dana.admin", ("title", "c"))]);

        Assert.All(plan.Rows, row => Assert.Equal(AdminErrorCodes.InvalidValue, row.Code));
        Assert.Contains("at most 128", Line(plan, 2).Problem, StringComparison.Ordinal);
        Assert.Equal(AdminImportExportErrorCodes.TooManyRows, tooMany.ErrorCode);
    }

    [Fact]
    public async Task A_preview_too_large_to_send_is_refused_and_keeps_no_plan()
    {
        _previewBytes = 400;
        var session = await SignInAsync();

        var response = await PreviewAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "Engineer")), Row(3, "bob.locked", ("title", "Lead"))]);

        Assert.Equal(AdminImportExportErrorCodes.TooManyRows, response.ErrorCode);
        Assert.Contains("Split the file", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(Logs(7682));
        Assert.Empty(Logs(7685));
    }

    [Fact]
    public async Task Update_rows_read_only_the_mapped_attributes()
    {
        var session = await SignInAsync();
        _directory.RequestedAttributes.Clear();

        var plan = await PlanAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "Engineer"))]);

        Assert.Equal(AdminImportRowAction.Update, Line(plan, 2).Action);
        Assert.Contains("title", _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("department", _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("otherTelephone", _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Group_columns_join_and_leave_groups_through_the_members_rules()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        _directory.AddQueryUser(1, "Former Contractor", "former.contractor");
        _directory.AddQueryUser(2, "Second Person", "second.person");
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.Update,
        [
            new AdminImportRow(2, "ann.example", new Dictionary<string, string>(), AddToGroups: ["All Staff", "Staff"]),
            new AdminImportRow(3, "bob.locked", new Dictionary<string, string>(), RemoveFromGroups: ["Staff"]),
            new AdminImportRow(4, "former.contractor", new Dictionary<string, string>(), AddToGroups: ["Domain Admins"]),
            new AdminImportRow(5, "second.person", new Dictionary<string, string>(), AddToGroups: ["No Such Group"]),
        ]);
        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply,
            new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2), new AdminImportApplyRow(3)]));

        Assert.Equal(["Joins All Staff"], Line(plan, 2).Changes);
        Assert.Equal(["Leaves Staff"], Line(plan, 3).Changes);
        Assert.Equal(AdminErrorCodes.NotFound, Line(plan, 4).Code);
        Assert.Contains("protected groups such as Domain Admins", Line(plan, 4).Problem, StringComparison.Ordinal);
        Assert.Contains("No Such Group", Line(plan, 5).Problem, StringComparison.Ordinal);
        Assert.All(applied.Rows, row => Assert.Equal(AdminImportOutcomeState.Done, row.State));
        Assert.Contains(FakeDirectory.Ann.DistinguishedName, _directory.Object(FakeDirectory.AllStaffListId).Values["member"]);
        Assert.DoesNotContain(FakeDirectory.LockedBob.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
    }

    [Fact]
    public async Task New_users_are_created_like_the_wizard_creates_them_with_a_generated_password_sent_once()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminImportMode.CreateUsers,
        [
            new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Nora", ["sn"] = "Quinn", ["title"] = "Analyst" }, AddToGroups: ["Staff"]),
            new AdminImportRow(3, null, new Dictionary<string, string> { ["givenName"] = "Nora", ["sn"] = "Quinn" }),
            new AdminImportRow(4, null, new Dictionary<string, string> { ["givenName"] = "Ann", ["sn"] = "Other", ["sAMAccountName"] = "ann.example" }),
            new AdminImportRow(5, null, new Dictionary<string, string> { ["description"] = "No names" }),
        ], parent: FakeDirectory.StaffOuId);
        var createdBefore = _directory.CreateCalls.Count;

        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply, new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2)]));

        Assert.Equal(AdminImportRowAction.Create, Line(plan, 2).Action);
        Assert.Contains("New user Nora Quinn (nora.quinn, nora.quinn@corp.example.test) in example.test/Staff", Line(plan, 2).Changes);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, Line(plan, 3).Code);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, Line(plan, 4).Code);
        Assert.Equal(AdminCreateErrorCodes.InvalidFields, Line(plan, 5).Code);
        Assert.Equal(0, createdBefore);
        var row = Assert.Single(applied.Rows);
        Assert.Equal(AdminImportOutcomeState.Done, row.State);
        Assert.NotNull(row.NewPassword);
        Assert.Equal(row.NewPassword, _directory.ResetPasswords[row.TargetId!.Value]);
        Assert.Equal("Analyst", _directory.Object(row.TargetId.Value).Text("title"));
        Assert.Equal("0", _directory.Object(row.TargetId.Value).Text("pwdLastSet"));
        Assert.Contains("CN=Nora Quinn," + StaffDn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        Assert.DoesNotContain(row.NewPassword, row.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(row.NewPassword, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_new_user_with_one_name_and_a_sign_in_name_takes_its_pre_windows_2000_name_from_it()
    {
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.CreateUsers,
        [
            new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Lee", ["displayName"] = "Lee Long", ["userPrincipalName"] = "lee.with.a.very.long.name" }),
            new AdminImportRow(3, null, new Dictionary<string, string> { ["givenName"] = "Ann", ["displayName"] = "Ann Again", ["userPrincipalName"] = "ann.example@corp.example.test" }),
            new AdminImportRow(4, null, new Dictionary<string, string> { ["displayName"] = "No Names", ["userPrincipalName"] = "no.names" }),
        ], parent: FakeDirectory.StaffOuId);

        Assert.Null(Line(plan, 2).Problem);
        Assert.Equal(AdminImportRowAction.Create, Line(plan, 2).Action);
        Assert.Contains("New user Lee Long (lee.with.a.very.long, lee.with.a.very.long.name@corp.example.test) in example.test/Staff", Line(plan, 2).Changes);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, Line(plan, 3).Code);
        Assert.Equal(AdminCreateErrorCodes.InvalidFields, Line(plan, 4).Code);
        Assert.Contains("first or last name", Line(plan, 4).Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_template_gives_new_users_its_place_values_and_groups()
    {
        _policy["AdminTemplates:Templates:0:Name"] = "Staff";
        _policy["AdminTemplates:Templates:0:Kind"] = "User";
        _policy["AdminTemplates:Templates:0:DefaultOu"] = StaffDn;
        _policy["AdminTemplates:Templates:0:Attributes:0:Attribute"] = "department";
        _policy["AdminTemplates:Templates:0:Attributes:0:Value"] = "Sales";
        _policy["AdminTemplates:Templates:0:Groups:0"] = "Staff";
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.CreateUsers,
            [new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Tom", ["sn"] = "Reed", ["department"] = "Support" })], template: "Staff");
        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply, new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2)]));

        var id = Assert.Single(applied.Rows).TargetId!.Value;
        Assert.Equal(AdminImportOutcomeState.Done, applied.Rows[0].State);
        Assert.Equal("Support", _directory.Object(id).Text("department"));
        Assert.Contains("CN=Tom Reed," + StaffDn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
    }

    [Fact]
    public async Task Passwords_from_the_file_need_the_setting_and_must_be_the_ones_the_preview_checked_and_are_never_echoed()
    {
        AdminImportRow[] rows = [new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Pia", ["sn"] = "Lund" }, Password: FilePassword)];
        var session = await SignInAsync();
        var refused = await PreviewAsync(session, AdminImportMode.CreateUsers, rows, FakeDirectory.StaffOuId, passwords: true);
        Assert.Equal(AdminImportExportErrorCodes.InvalidOptions, refused.ErrorCode);

        _policy["ImportExport:AllowPasswordColumn"] = "true";
        _broker = null;
        session = await SignInAsync();
        var plan = await PlanAsync(session, AdminImportMode.CreateUsers, rows, FakeDirectory.StaffOuId, passwords: true);
        var wrong = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply,
            new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2, "Another-Pass-Word-7")]));
        plan = await PlanAsync(session, AdminImportMode.CreateUsers, rows, FakeDirectory.StaffOuId, passwords: true);
        var right = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply,
            new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2, FilePassword)]));

        Assert.Equal(AdminImportOutcomeState.Skipped, Assert.Single(wrong.Rows).State);
        var created = Assert.Single(right.Rows);
        Assert.Equal(AdminImportOutcomeState.Done, created.State);
        Assert.Null(created.NewPassword);
        Assert.Equal(FilePassword, _directory.ResetPasswords[created.TargetId!.Value]);
        Assert.DoesNotContain(FilePassword, rows[0].ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(FilePassword, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Only_the_admin_who_previewed_applies_and_only_with_a_recent_sign_in()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "Engineer"))]);
        var kim = await SignInKimAsync();

        var byKim = await ApplyAsync(kim, plan);
        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await ApplyAsync(session, plan);

        Assert.Equal(AdminImportExportErrorCodes.PlanExpired, byKim.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public void A_plan_never_keeps_a_password_and_starts_each_row_once()
    {
        var row = new AdminImportRow(2, null, new Dictionary<string, string>(), Password: FilePassword);
        var work = new ImportWork(2, AdminImportRowAction.Create, "Pia Lund", null, []);
        var plan = new ImportPlan(Guid.NewGuid(), Kim.Sid, Kim.SamAccountName, new ImportOptions(AdminImportMode.CreateUsers, AdminImportMatch.SamAccountName, null, null, true, false, []),
            [(work, row)], 0, 0, _time.GetUtcNow(), _time.GetUtcNow().AddMinutes(30));

        var planned = plan.Pending(2)!;

        Assert.Null(planned.Row.Password);
        Assert.True(plan.SamePassword(planned, FilePassword));
        Assert.False(plan.SamePassword(planned, FilePassword + "x"));
        Assert.False(plan.SamePassword(planned, null));
        Assert.Equal(ImportPlan.Start.Started, plan.TryBeginApply([2]));
        Assert.Equal(ImportPlan.Start.Busy, plan.TryBeginApply([2]));
        plan.Record(2, AdminImportOutcomeState.Done);
        plan.EndApply();
        Assert.Equal(ImportPlan.Start.NotPending, plan.TryBeginApply([2]));
    }

    [Fact]
    public async Task A_new_users_names_follow_the_hidden_and_read_only_attributes_too()
    {
        _policy["Admin:ReadOnlyAttributes:0"] = "mail";
        var session = await SignInAsync();

        var response = await PreviewAsync(session, AdminImportMode.CreateUsers,
            [new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Nora", ["sn"] = "Quinn", ["mail"] = "nora@example.test" })], FakeDirectory.StaffOuId);

        Assert.Equal(AdminImportExportErrorCodes.AttributeRefused, response.ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task A_group_leaving_the_group_that_is_your_only_route_into_the_console_is_skipped_in_the_preview()
    {
        // Jordan is in SHIP Admins only through IT.
        var jordan = FakeDirectory.JordanAsTarget;
        var it = _directory.AddGroup(4977, "IT", jordan.DistinguishedName);
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Remove(jordan.DistinguishedName);
        admins.Add(_directory.Object(it).DistinguishedName);
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.Update,
            [new AdminImportRow(2, "IT", new Dictionary<string, string> { ["description"] = "Changed" }, RemoveFromGroups: [FakeDirectory.AdminGroup])]);

        Assert.Equal(AdminErrorCodes.SelfAction, Line(plan, 2).Code);
        Assert.Null(plan.PlanId);
    }

    [Fact]
    public async Task New_users_only_get_attributes_users_have_and_a_row_never_has_more_columns_than_one_change_carries()
    {
        _policy["ImportExport:Attributes:0"] = "operatingSystem";
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.CreateUsers,
            [new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Nora", ["sn"] = "Quinn", ["operatingSystem"] = "Windows" })], FakeDirectory.StaffOuId);
        var wide = await PreviewAsync(session, AdminImportMode.Update,
            [new AdminImportRow(2, "ann.example", Enumerable.Range(1, AdminAttributeChangeRequest.MaxChanges + 1).ToDictionary(i => $"attribute{i}", _ => "x"))]);

        Assert.Equal(AdminErrorCodes.NotEditable, Line(plan, 2).Code);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, wide.ErrorCode);
    }

    [Fact]
    public async Task A_row_that_cant_be_read_again_fails_alone_and_the_rows_done_are_still_reported()
    {
        var session = await SignInAsync();
        var plan = await PlanAsync(session, AdminImportMode.Update, [Row(2, "ann.example", ("title", "Engineer")), Row(3, "bob.locked", ("title", "Lead"))]);
        _directory.AdminReadThrows.Add(Bob);

        var applied = await OkAsync<AdminImportApplyResult>(AdminImportExportOperations.Apply,
            new AdminImportApplyRequest(session, plan.PlanId!.Value, [new AdminImportApplyRow(2), new AdminImportApplyRow(3)]));

        Assert.Equal(AdminImportOutcomeState.Done, applied.Rows.Single(row => row.Line == 2).State);
        Assert.Equal(AdminImportOutcomeState.Failed, applied.Rows.Single(row => row.Line == 3).State);
        Assert.Equal("Engineer", _directory.Object(Ann).Text("title"));
        Assert.Single(Logs(7687));
    }

    [Fact]
    public async Task A_templates_groups_get_the_same_checks_as_the_rows_own()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        _policy["AdminTemplates:Templates:0:Name"] = "Admins";
        _policy["AdminTemplates:Templates:0:Kind"] = "User";
        _policy["AdminTemplates:Templates:0:DefaultOu"] = StaffDn;
        _policy["AdminTemplates:Templates:0:Groups:0"] = "Domain Admins";
        var session = await SignInAsync();

        var plan = await PlanAsync(session, AdminImportMode.CreateUsers,
            [new AdminImportRow(2, null, new Dictionary<string, string> { ["givenName"] = "Nora", ["sn"] = "Quinn" })], template: "Admins");

        Assert.Equal(AdminImportRowAction.Skip, Line(plan, 2).Action);
        Assert.Contains("Domain Admins", Line(plan, 2).Problem, StringComparison.Ordinal);
        Assert.Null(plan.PlanId);
    }

    [Fact]
    public void What_a_template_writes_is_part_of_what_the_preview_approved()
    {
        var work = new ImportWork(2, AdminImportRowAction.Create, "Pia Lund", null, []) { Template = "department=Sales" };

        Assert.NotEqual(work.Fingerprint, (work with { Template = "department=Support" }).Fingerprint);
        Assert.Equal(work.Fingerprint, (work with { Changes = ["other text"] }).Fingerprint);
    }

    private async Task<SessionRequest> SignInKimAsync()
    {
        _directory.Replace(Kim);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(Kim.Sid);
        return await SignInAsync(Kim.SamAccountName);
    }
}
