using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminCreateTests
{
    private const string NewPassword = "Brand-New-Pass-7";
    private const string StaffDn = "OU=Staff," + FakeDirectory.DomainDn;

    private static readonly string[] StaffGroup = ["Staff"];
    private static readonly string[] MissingGroup = ["No Such Group"];

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private static string Id(Guid id) => id.ToString("D");

    private static AdminNewUser NewUser(
        string sam = "new.person", string upn = "new.person", string suffix = "example.test", string password = NewPassword,
        bool mustChange = true, bool neverExpires = false, bool disabled = false, string? mail = null) =>
        new("New", null, "Person", "New Person", upn, suffix, sam, mail, password, mustChange, neverExpires, disabled);

    [Fact]
    public async Task A_new_person_isnt_put_in_the_app_readers_group()
    {
        var (ou, readers, _) = _directory.AddAppReaders();
        _policy["AppAccounts:Ou"] = Id(ou);
        _policy["AppAccounts:Group"] = Id(readers);
        var session = await SignInAsync();

        var user = await CreateAsync(User(session, memberOf: [Id(readers)]));

        var outcome = Assert.Single(user.Groups);
        Assert.Equal((false, AppAccounts.OutsideJoinMessage), (outcome.Done, outcome.ErrorMessage));
        Assert.Empty(_directory.Object(readers).Values.GetValueOrDefault("member") ?? []);
    }

    private static AdminCreateRequest User(SessionRequest session, AdminNewUser? user = null, Guid? parent = null, string name = "New Person", string? template = null, IReadOnlyList<string>? memberOf = null) =>
        new(session, AdminNewObjectKind.User, Id(parent ?? FakeDirectory.StaffOuId), name, template, User: user ?? NewUser(), MemberOf: memberOf);

    private async Task<AdminCreateResult> CreateAsync(AdminCreateRequest request)
    {
        var response = await SendAsync(AdminCreateOperations.Create, request);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<AdminCreateResult>()!;
    }

    private async Task<AdminCreateOptions> OptionsAsync(SessionRequest session, AdminNewObjectKind kind, Guid? parent = null)
    {
        var response = await SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, kind, parent is { } id ? Id(id) : null));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<AdminCreateOptions>()!;
    }

    private string? Value(Guid id, string name) => _directory.Object(id).Text(name);

    private static IReadOnlyList<string>? Added(AdminNewEntry? entry, string name) => entry?.Attributes.FirstOrDefault(pair => pair.Key == name).Value;

    private List<FakeLogRecord> Logs(int id) => [.. _logs.GetSnapshot().Where(record => record.Id.Id == id)];

    private void StaffTemplate(string prefix = "AdminTemplates:Templates:0")
    {
        _policy[$"{prefix}:Name"] = "Staff";
        _policy[$"{prefix}:Kind"] = "User";
        _policy[$"{prefix}:DefaultOu"] = StaffDn;
        _policy[$"{prefix}:UpnSuffix"] = "example.test";
        _policy[$"{prefix}:Attributes:0:Attribute"] = "company";
        _policy[$"{prefix}:Attributes:0:Value"] = "Example Ltd";
        _policy[$"{prefix}:Attributes:1:Attribute"] = "department";
        _policy[$"{prefix}:Attributes:1:Value"] = "Sales";
        _policy[$"{prefix}:Groups:0"] = "Staff";
    }

    [Fact]
    public async Task Nothing_is_offered_or_created_for_someone_outside_the_admin_group()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.User))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminCreateOperations.CheckNames, new AdminNameCheckRequest(session, AdminNewObjectKind.User, Name: "x"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminCreateOperations.Create, User(session))).ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task A_new_user_is_created_disabled_as_the_admin_then_gets_its_password_and_flags_and_joins_groups()
    {
        var session = await SignInAsync();
        var request = User(session, memberOf: [Id(FakeDirectory.StaffGroupId)]);

        var result = await CreateAsync(request);

        var id = result.Created.Id;
        var dn = "CN=New Person," + StaffDn;
        Assert.Equal([$"add {dn} by jordan.langley", $"password {id} by jordan.langley", $"finish {id} by jordan.langley"], _directory.CreateCalls);
        Assert.Equal("user", _directory.LastAdded!.ObjectClass);
        Assert.Equal(["514"], Added(_directory.LastAdded, "userAccountControl"));
        Assert.Equal(["new.person@example.test"], Added(_directory.LastAdded, "userPrincipalName"));
        Assert.Equal(["New Person"], Added(_directory.LastAdded, "displayName"));
        Assert.Equal("512", Value(id, "userAccountControl"));
        Assert.Equal("0", Value(id, "pwdLastSet"));
        Assert.Equal(NewPassword, _directory.ResetPasswords[id]);
        Assert.Equal(AdminObjectKind.User, result.Created.Kind);
        Assert.True(Assert.Single(result.Groups).Done);
        Assert.Contains(dn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        Assert.Contains("New Person", Assert.Single(Logs(7250)).Message, StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(NewPassword, StringComparison.Ordinal));
        Assert.DoesNotContain(NewPassword, request.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_group_that_fails_with_an_error_after_the_user_exists_is_reported_and_the_user_still_returned()
    {
        var session = await SignInAsync();
        // Adding to the group throws (an S4U failure, say): the user exists by then, so that must not fail the creation.
        _directory.BeforeNextModify = () => throw new InvalidOperationException("The admin's logon token couldn't be made.");

        var created = await CreateAsync(User(session, memberOf: [Id(FakeDirectory.StaffGroupId)]));

        var group = Assert.Single(created.Groups);
        Assert.False(group.Done);
        Assert.Equal(BrokerErrorCodes.BrokerError, group.ErrorCode);
        Assert.Equal("New Person", created.Created.Name);
        Assert.Equal("512", _directory.Object(created.Created.Id).Text("userAccountControl"));
    }

    [Theory]
    [InlineData(false, true, false, 0x10200)]
    [InlineData(false, false, true, 0x202)]
    public async Task Account_options_are_applied_after_the_password(bool mustChange, bool neverExpires, bool disabled, int flags)
    {
        var session = await SignInAsync();

        var result = await CreateAsync(User(session, NewUser(mustChange: mustChange, neverExpires: neverExpires, disabled: disabled)));

        Assert.Equal(flags.ToString(CultureInfo.InvariantCulture), Value(result.Created.Id, "userAccountControl"));
        Assert.Null(Value(result.Created.Id, "pwdLastSet"));
    }

    [Fact]
    public async Task Must_change_with_a_password_that_never_expires_is_refused_since_windows_ignores_it()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(mustChange: true, neverExpires: true)));

        Assert.Equal(AdminCreateErrorCodes.InvalidFields, response.ErrorCode);
        Assert.Contains("Password options", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task A_new_user_that_would_have_to_change_a_password_it_may_not_change_is_removed_again()
    {
        // The OU passes down a deny of changing the password to whatever is created in it.
        _directory.NewUsersCannotChangePassword = true;
        var session = await SignInAsync();

        var refused = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(mustChange: true)));
        var plain = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(mustChange: false, sam: "new.person2", upn: "new.person2"), name: "New Person 2"));

        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, refused.ErrorCode);
        Assert.DoesNotContain(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("CN=New Person,", StringComparison.Ordinal));
        Assert.True(plain.Success, plain.ErrorMessage);
    }

    [Fact]
    public async Task A_new_user_that_a_chosen_group_denies_changing_its_password_is_removed_again()
    {
        _directory.GroupDeniesChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var refused = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(mustChange: true), memberOf: [Id(FakeDirectory.StaffGroupId)]));

        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, refused.ErrorCode);
        Assert.DoesNotContain(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("CN=New Person,", StringComparison.Ordinal));
        Assert.Empty(Logs(7250));
    }

    [Fact]
    public async Task A_password_the_domain_refuses_removes_the_new_user_again()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(password: "short")));

        Assert.Equal(AdminErrorCodes.PasswordRejected, response.ErrorCode);
        Assert.StartsWith("delete ", _directory.CreateCalls[^1], StringComparison.Ordinal);
        Assert.DoesNotContain(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("CN=New Person,", StringComparison.Ordinal));
        Assert.Single(Logs(7253));
        Assert.Empty(Logs(7250));
    }

    [Fact]
    public async Task A_step_that_fails_after_the_add_removes_the_object_or_says_plainly_that_it_could_not()
    {
        var session = await SignInAsync();
        _directory.FailSteps["finish"] = AdminChangeOutcome.Failed;

        var undone = await SendAsync(AdminCreateOperations.Create, User(session));
        _directory.FailSteps["finish"] = new InvalidOperationException("connection lost");
        _directory.DeleteOutcome = AdminChangeOutcome.AccessDenied;
        var left = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(sam: "new.person2", upn: "new.person2"), name: "New Person 2"));

        Assert.Equal(BrokerErrorCodes.BrokerError, undone.ErrorCode);
        Assert.DoesNotContain(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("CN=New Person,", StringComparison.Ordinal));
        Assert.Equal(AdminCreateErrorCodes.LeftBehind, left.ErrorCode);
        Assert.Contains("CN=New Person 2,OU=Staff", left.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(LogLevel.Critical, Assert.Single(Logs(7255)).Level);
        Assert.Equal(2, Logs(7254).Count);
    }

    [Fact]
    public async Task Names_in_use_are_found_before_anything_is_created_including_implicit_sign_in_names()
    {
        var session = await SignInAsync();
        // Someone whose UPN prefix differs from their sAMAccountName, so "carol" is taken as a sign-in name only.
        _directory.Object(FakeDirectory.LockedBob.Summary.Id).Values["userPrincipalName"] = ["carol@example.test"];
        _directory.Object(FakeDirectory.Ann.Summary.Id).Values["proxyAddresses"] = ["SMTP:ann@mail.example.test"];

        async Task<string[]> ClashesAsync(string? name = null, string? sam = null, string? upn = null, string? mail = null)
        {
            var response = await SendAsync(AdminCreateOperations.CheckNames,
                new AdminNameCheckRequest(session, AdminNewObjectKind.User, Id(FakeDirectory.StaffOuId), name, sam, upn, mail));
            Assert.True(response.Success, response.ErrorMessage);
            return [.. response.PayloadAs<AdminNameCheck>()!.Clashes.Select(clash => clash.Field)];
        }

        Assert.Equal(["name"], await ClashesAsync(name: "Ann Example"));
        Assert.Empty(await ClashesAsync(name: "Ann Example 2"));
        Assert.Equal(["samAccountName"], await ClashesAsync(sam: "ann.example"));
        Assert.Equal(["samAccountName"], await ClashesAsync(sam: "carol"));
        Assert.Equal(["userPrincipalName"], await ClashesAsync(upn: "ann.example@corp.example.test"));
        Assert.Empty(await ClashesAsync(upn: "ann.example@elsewhere.example"));
        Assert.Equal(["mail"], await ClashesAsync(mail: "ann@mail.example.test"));
        Assert.Equal(["mail"], await ClashesAsync(mail: "all-staff@example.test"));
        Assert.Equal(["samAccountName"], await ClashesAsync(sam: "bad[name]"));

        // Names are unique among siblings whatever the naming attribute: a group can't be called Staff next to OU=Staff.
        var group = await SendAsync(AdminCreateOperations.CheckNames, new AdminNameCheckRequest(session, AdminNewObjectKind.Group, Id(FakeDirectory.DomainId), "Staff"));
        Assert.Equal("name", Assert.Single(group.PayloadAs<AdminNameCheck>()!.Clashes).Field);

        var taken = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(sam: "carol")));
        Assert.Equal(AdminCreateErrorCodes.NameTaken, taken.ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task Users_get_a_upn_suffix_of_the_forest_and_need_a_recent_sign_in()
    {
        var session = await SignInAsync();

        var options = await OptionsAsync(session, AdminNewObjectKind.User, FakeDirectory.StaffOuId);
        var foreign = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(suffix: "evil.example")));
        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await SendAsync(AdminCreateOperations.Create, User(session));
        var group = await SendAsync(AdminCreateOperations.Create,
            new AdminCreateRequest(session, AdminNewObjectKind.Group, Id(FakeDirectory.GroupsOuId), "Late Group", Group: new AdminNewGroup("Late Group", AdminNewGroupScope.Global, true)));

        Assert.Equal(FakeDirectory.UpnSuffixes, options.UpnSuffixes);
        Assert.Equal(FakeDirectory.StaffOuId, options.Parent!.Id);
        Assert.Equal(AdminCreateErrorCodes.InvalidFields, foreign.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(group.Success, group.ErrorMessage);
        Assert.Equal([$"add CN=Late Group,OU=Groups,{FakeDirectory.DomainDn} by jordan.langley"], _directory.CreateCalls);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_users_are_created_from_an_old_session_but_protected_groups_still_ask()
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(3));

        var created = await SendAsync(AdminCreateOperations.Create, User(session));
        var join = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Contact, Id(FakeDirectory.StaffOuId), "Someone",
            Contact: new AdminNewContact(null, null, null, null, null), MemberOf: [Id(FakeDirectory.DomainAdminsGroupId)]));

        Assert.True(created.Success, created.ErrorMessage);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, join.ErrorCode);
    }

    [Fact]
    public async Task Objects_only_go_in_OUs_and_ordinary_containers()
    {
        var session = await SignInAsync();

        var system = await OptionsAsync(session, AdminNewObjectKind.User, FakeDirectory.SystemContainerId);
        var ouInContainer = await OptionsAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.UsersContainerId);
        var inGroup = await OptionsAsync(session, AdminNewObjectKind.Contact, FakeDirectory.StaffGroupId);
        var users = await OptionsAsync(session, AdminNewObjectKind.User, FakeDirectory.UsersContainerId);
        var refused = await SendAsync(AdminCreateOperations.Create,
            new AdminCreateRequest(session, AdminNewObjectKind.OrganizationalUnit, Id(FakeDirectory.UsersContainerId), "Inside", Ou: new AdminNewOu()));

        Assert.Contains("system containers", system.ParentProblem, StringComparison.Ordinal);
        Assert.Null(system.Parent);
        Assert.Contains("not in a container", ouInContainer.ParentProblem, StringComparison.Ordinal);
        Assert.NotNull(inGroup.ParentProblem);
        Assert.Null(users.ParentProblem);
        Assert.Equal(AdminCreateErrorCodes.WrongContainer, refused.ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Theory]
    [InlineData(AdminNewGroupScope.Global, true, -2147483646)]
    [InlineData(AdminNewGroupScope.DomainLocal, true, -2147483644)]
    [InlineData(AdminNewGroupScope.Universal, false, 8)]
    public async Task A_group_gets_its_group_type_first_members_and_manager_in_one_add(AdminNewGroupScope scope, bool security, int groupType)
    {
        var session = await SignInAsync();

        var result = await CreateAsync(new AdminCreateRequest(session, AdminNewObjectKind.Group, Id(FakeDirectory.GroupsOuId), "Project X",
            Description: "The project team", ManagedBy: Id(FakeDirectory.JordanAsTarget.Summary.Id),
            Group: new AdminNewGroup("ProjectX", scope, security, "project-x@example.test"), Members: [Id(FakeDirectory.Ann.Summary.Id)]));

        Assert.Equal(groupType.ToString(CultureInfo.InvariantCulture), Value(result.Created.Id, "groupType"));
        Assert.Equal([FakeDirectory.Ann.DistinguishedName], Added(_directory.LastAdded, "member"));
        Assert.Equal([FakeDirectory.JordanAsTarget.DistinguishedName], Added(_directory.LastAdded, "managedBy"));
        Assert.Equal("ProjectX", Value(result.Created.Id, "sAMAccountName"));
        Assert.Single(_directory.CreateCalls);
    }

    [Fact]
    public async Task Protected_members_and_groups_follow_the_console_rules()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var member = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Group, Id(FakeDirectory.GroupsOuId), "Admins Too",
            Group: new AdminNewGroup("AdminsToo", AdminNewGroupScope.Global, true), Members: [Id(FakeDirectory.ProtectedDana.Summary.Id)]));
        var join = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Contact, Id(FakeDirectory.StaffOuId), "Someone",
            Contact: new AdminNewContact(null, null, null, null, null), MemberOf: [Id(FakeDirectory.DomainAdminsGroupId)]));
        var notAGroup = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Contact, Id(FakeDirectory.StaffOuId), "Someone",
            Contact: new AdminNewContact(null, null, null, null, null), MemberOf: [Id(FakeDirectory.Ann.Summary.Id)]));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, member.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, join.ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, notAGroup.ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task An_OU_is_protected_from_accidental_deletion_unless_that_is_unticked_and_removed_when_protecting_fails()
    {
        var session = await SignInAsync();
        AdminCreateRequest Ou(string name, bool protect, Guid? parent = null) =>
            new(session, AdminNewObjectKind.OrganizationalUnit, Id(parent ?? FakeDirectory.DomainId), name, Description: "Branch", Ou: new AdminNewOu(protect));

        var guarded = await CreateAsync(Ou("Branch", protect: true));
        var open = await CreateAsync(Ou("Open", protect: false));
        _directory.FailSteps["protect"] = AdminChangeOutcome.AccessDenied;
        var failed = await SendAsync(AdminCreateOperations.Create, Ou("Unlucky", protect: true));

        Assert.True(_directory.Object(guarded.Created.Id).ProtectedFromDeletion);
        Assert.Equal("OU=Branch," + FakeDirectory.DomainDn, guarded.Created.DistinguishedName);
        Assert.Equal(AdminObjectKind.OrganizationalUnit, guarded.Created.Kind);
        Assert.False(_directory.Object(open.Created.Id).ProtectedFromDeletion);
        Assert.Equal(AdminErrorCodes.AccessDenied, failed.ErrorCode);
        Assert.DoesNotContain(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("OU=Unlucky,", StringComparison.Ordinal));
        Assert.Contains("protected from accidental deletion", Logs(7250)[0].Message, StringComparison.Ordinal);
        // The domain itself is never changed, so its children aren't protected through it, and the admin is told.
        Assert.DoesNotContain(_directory.CreateCalls, call => call.StartsWith("protect-parent", StringComparison.Ordinal));
        Assert.Contains("never changes example.test itself", Assert.Single(guarded.Notes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Like_ADUC_a_protected_OU_also_denies_deleting_children_of_its_parent_and_says_when_it_cannot()
    {
        var session = await SignInAsync();
        AdminCreateRequest Ou(string name) => new(session, AdminNewObjectKind.OrganizationalUnit, Id(FakeDirectory.StaffOuId), name, Ou: new AdminNewOu());

        var inStaff = await CreateAsync(Ou("Team A"));
        _directory.FailSteps["protect-parent"] = AdminChangeOutcome.AccessDenied;
        var partly = await CreateAsync(Ou("Team B"));

        Assert.Contains($"protect-parent {FakeDirectory.StaffOuId} by jordan.langley", _directory.CreateCalls);
        Assert.Equal(["Everyone"], _directory.Object(FakeDirectory.StaffOuId).Values["denyDeleteChild"]);
        Assert.Empty(inStaff.Notes);
        Assert.True(_directory.Object(partly.Created.Id).ProtectedFromDeletion);
        Assert.Contains("couldn't also deny deleting children in Staff", Assert.Single(partly.Notes), StringComparison.Ordinal);
        Assert.Single(Logs(7258));
    }

    [Fact]
    public async Task Protection_written_but_not_read_back_keeps_the_OU_and_says_it_wasnt_checked()
    {
        var session = await SignInAsync();
        _directory.FailSteps["protect"] = AdminChangeOutcome.Unverified;
        _directory.FailSteps["protect-parent"] = AdminChangeOutcome.Unverified;

        var created = await CreateAsync(new(session, AdminNewObjectKind.OrganizationalUnit, Id(FakeDirectory.StaffOuId), "Team C", Ou: new AdminNewOu()));

        Assert.Contains(_directory.ObjectDistinguishedNames(), dn => dn.StartsWith("OU=Team C,", StringComparison.Ordinal));
        Assert.Equal(2, created.Notes.Count(note => note.Contains("couldn't read its permissions back", StringComparison.Ordinal)));
        Assert.Contains("written, not checked", Logs(7250)[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task What_decides_where_objects_may_go_cannot_be_hidden_by_the_policy()
    {
        _policy["Admin:HiddenAttributes:0"] = "showInAdvancedViewOnly";
        var session = await SignInAsync();

        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.User, Id(FakeDirectory.SystemContainerId))));
    }

    [Fact]
    public async Task Computers_are_pre_staged_and_contacts_get_their_names_the_ADUC_way()
    {
        var session = await SignInAsync();

        var computer = await CreateAsync(new AdminCreateRequest(session, AdminNewObjectKind.Computer, Id(FakeDirectory.ComputersOuId), "ws-new",
            Computer: new AdminNewComputer("ws-new"), MemberOf: [Id(FakeDirectory.StaffGroupId)]));
        var contact = await CreateAsync(new AdminCreateRequest(session, AdminNewObjectKind.Contact, Id(FakeDirectory.StaffOuId), "Pat Partner",
            Contact: new AdminNewContact("Pat", null, "Partner", null, "pat@partner.example")));
        var badName = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Computer, Id(FakeDirectory.ComputersOuId), "far-too-long-a-name",
            Computer: new AdminNewComputer("far-too-long-a-name")));

        Assert.Equal("WS-NEW$", Value(computer.Created.Id, "sAMAccountName"));
        Assert.Equal("4128", Value(computer.Created.Id, "userAccountControl"));
        Assert.True(Assert.Single(computer.Groups).Done);
        Assert.Equal("Pat Partner", Value(contact.Created.Id, "displayName"));
        Assert.Equal("pat@partner.example", Value(contact.Created.Id, "mail"));
        Assert.Equal(AdminCreateErrorCodes.InvalidFields, badName.ErrorCode);
    }

    [Fact]
    public async Task Templates_fill_in_values_and_groups_and_are_checked_again_whenever_they_are_used()
    {
        StaffTemplate();
        var session = await SignInAsync();

        var options = await OptionsAsync(session, AdminNewObjectKind.User);
        var made = await CreateAsync(User(session, template: "staff"));
        _directory.Object(FakeDirectory.StaffGroupId).Values["sAMAccountName"] = ["Renamed Staff"];
        var later = await OptionsAsync(session, AdminNewObjectKind.User);
        var refused = await SendAsync(AdminCreateOperations.Create, User(session, NewUser(sam: "second", upn: "second"), name: "Second", template: "Staff"));

        var template = Assert.Single(options.Templates);
        Assert.Null(template.Problem);
        Assert.Equal(FakeDirectory.StaffOuId, template.DefaultContainer!.Id);
        Assert.Equal(FakeDirectory.StaffGroupId, Assert.Single(template.Groups).Id);
        Assert.Equal(["company", "department"], template.Attributes.Select(value => value.Attribute));
        Assert.Equal("example.test", template.UpnSuffix);
        Assert.Equal("Example Ltd", Value(made.Created.Id, "company"));
        Assert.Equal("Sales", Value(made.Created.Id, "department"));
        Assert.Equal(FakeDirectory.StaffGroupId, Assert.Single(made.Groups).Group);
        Assert.Contains("The group Staff wasn't found", Assert.Single(later.Templates).Problem, StringComparison.Ordinal);
        Assert.Equal(AdminCreateErrorCodes.TemplateUnusable, refused.ErrorCode);
        Assert.Single(_directory.CreateCalls, call => call.StartsWith("add", StringComparison.Ordinal));
        Assert.NotEmpty(Logs(7256));
    }

    [Theory]
    [InlineData("title", "A title that is far longer than the hundred and twenty eight characters the schema allows for a job title, which is plenty for anyone really", "doesn't fit")]
    [InlineData("employeeType", "Contractor", "isn't an attribute this kind of object has")]
    public async Task Template_values_must_fit_the_schema_when_used(string attribute, string value, string problem)
    {
        _policy["AdminTemplates:Templates:0:Name"] = "Odd";
        _policy["AdminTemplates:Templates:0:Attributes:0:Attribute"] = attribute;
        _policy["AdminTemplates:Templates:0:Attributes:0:Value"] = value;
        var session = await SignInAsync();

        var options = await OptionsAsync(session, AdminNewObjectKind.User);
        var refused = await SendAsync(AdminCreateOperations.Create, User(session, template: "Odd"));

        Assert.Contains(problem, Assert.Single(options.Templates).Problem, StringComparison.Ordinal);
        Assert.Equal(AdminCreateErrorCodes.TemplateUnusable, refused.ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task A_templates_section_that_breaks_its_rules_only_takes_templates_away()
    {
        StaffTemplate();
        _policy["AdminTemplates:Templates:0:Attributes:0:Attribute"] = "sAMAccountName";
        var session = await SignInAsync();

        var options = await OptionsAsync(session, AdminNewObjectKind.User);
        var withTemplate = await SendAsync(AdminCreateOperations.Create, User(session, template: "Staff"));
        var without = await SendAsync(AdminCreateOperations.Create, User(session));

        Assert.True(options.TemplatesUnavailable);
        Assert.Empty(options.Templates);
        Assert.Equal(AdminCreateErrorCodes.TemplateUnusable, withTemplate.ErrorCode);
        Assert.True(without.Success, without.ErrorMessage);
    }

    [Fact]
    public async Task Templates_are_checked_against_their_rules_and_the_directory_when_saved_in_settings()
    {
        var file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        var broker = TestBroker.Create(_directory, _time, policyFile: file);
        var session = await broker.SignInAsync(_time);
        async Task<IReadOnlyList<SettingFieldError>> SaveAsync(params object[] templates)
        {
            var section = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, AdminTemplatesPolicy.SectionName))).PayloadAs<SettingsOverview>()!.Details.Single();
            var response = await broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, AdminTemplatesPolicy.SectionName, section.Version,
                JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["Templates"] = templates })));
            Assert.True(response.Success, response.ErrorMessage);
            return response.PayloadAs<SettingsUpdateResult>()!.Errors;
        }

        var rules = await SaveAsync(
            new { Name = "One", Kind = "User", Attributes = new[] { new { Attribute = "scriptPath", Value = "logon.bat" } } },
            new { Name = "Two", Kind = "OrganizationalUnit", Groups = StaffGroup },
            new { Name = "Three", Kind = "Group", UpnSuffix = "example.test" });
        var directory = await SaveAsync(new { Name = "Staff", Kind = "User", DefaultOu = "OU=Nowhere," + FakeDirectory.DomainDn, Groups = MissingGroup, UpnSuffix = "evil.example" });
        var good = await SaveAsync(new { Name = "Staff", Kind = "User", DefaultOu = StaffDn, Groups = StaffGroup, Attributes = new[] { new { Attribute = "company", Value = "Example Ltd" } } });

        Assert.Equal(["Templates[0].Attributes", "Templates[1].Groups", "Templates[2].UpnSuffix"], rules.Select(error => error.Field));
        Assert.Equal(["Templates[0].DefaultOu", "Templates[0].Groups", "Templates[0].UpnSuffix"], directory.Select(error => error.Field));
        Assert.Empty(good);
        Assert.Contains("\"company\"", file.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Where_objects_are_not_offered_nothing_is_created()
    {
        _directory.ObjectsAvailable = false;
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, (await SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.User))).ErrorCode);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, (await SendAsync(AdminCreateOperations.Create, User(session))).ErrorCode);
        Assert.Empty(_directory.CreateCalls);
    }
}
