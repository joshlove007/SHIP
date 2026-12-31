using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Tests.Broker;

public class AdminObjectTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime" };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private static string Id(Guid id) => id.ToString("D");

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private Task<BrokerResponse> MembershipAsync(SessionRequest session, Guid group, Guid member, bool add) =>
        SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [Id(group)], [Id(member)], add));

    private Task<BrokerResponse> EditAsync(SessionRequest session, Guid target, params AdminAttributeEdit[] edits) =>
        SendAsync(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, Id(target), edits));

    private async Task<AdminAttributeSheet> SheetAsync(SessionRequest session, Guid target) =>
        await OkAsync<AdminAttributeSheet>(AdminObjectOperations.Attributes, new AdminObjectRequest(session, Id(target)));

    private List<string> Modifies() => [.. _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal))];

    private static List<string> Values(FakeDirectory.FakeObject item, string name) => item.Values.GetValueOrDefault(name) ?? [];

    [Fact]
    public async Task Only_the_app_accounts_can_be_added_to_the_app_readers_group_and_never_yourself()
    {
        var (ou, readers, app) = _directory.AddAppReaders();
        _policy["AppAccounts:Ou"] = Id(ou);
        _policy["AppAccounts:Group"] = Id(readers);
        var lookAlike = _directory.AddGroup(970, "SHIP App Readers");
        var session = await SignInAsync();

        var self = await MembershipAsync(session, readers, FakeDirectory.JordanAsTarget.Summary.Id, add: true);
        var person = await MembershipAsync(session, readers, FakeDirectory.Ann.Summary.Id, add: true);
        var account = await MembershipAsync(session, readers, app, add: true);

        Assert.Equal((AdminErrorCodes.SelfAction, AppAccounts.SelfJoinMessage), (self.ErrorCode, self.ErrorMessage));
        Assert.Equal((AdminErrorCodes.WrongKind, AppAccounts.OutsideJoinMessage), (person.ErrorCode, person.ErrorMessage));
        Assert.True(account.Success, account.ErrorMessage);
        Assert.Equal([_directory.Object(app).DistinguishedName], Values(_directory.Object(readers), "member"));
        // A group of the same name elsewhere is an ordinary group.
        Assert.True((await MembershipAsync(session, lookAlike, FakeDirectory.Ann.Summary.Id, add: true)).Success);
    }

    [Fact]
    public async Task The_admin_groups_name_isnt_changed_in_the_attribute_editor_while_the_policy_finds_it_by_that_name()
    {
        var session = await SignInAsync();

        var response = await EditAsync(session, FakeDirectory.ShipAdminsGroupId, new AdminAttributeEdit("sAMAccountName", [FakeDirectory.AdminGroup], ["SHIP Admins Old"]));

        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.Equal([FakeDirectory.AdminGroup], _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["sAMAccountName"]);
    }

    [Fact]
    public async Task Removing_the_group_an_admin_is_in_the_admin_group_through_is_put_back()
    {
        var staffDn = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(staffDn);
        _directory.AdminAccessThrough = (FakeDirectory.ShipAdminsGroupId, staffDn);
        var session = await SignInAsync();

        // Ann isn't in the admin group: putting the members back mustn't add her.
        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.ShipAdminsGroupId)], [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.Ann.Summary.Id)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.False(outcome.Done);
        Assert.Equal(AdminErrorCodes.SelfAction, outcome.ErrorCode);
        Assert.Contains(staffDn, _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"]);
        Assert.Contains(FakeDirectory.Jordan.Sid, _directory.GroupMembers[FakeDirectory.AdminGroup]);
        Assert.DoesNotContain(_directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"],
            member => member.StartsWith("CN=Ann Example,", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_removal_the_member_list_cant_show_is_still_put_back_when_it_takes_the_admin_out()
    {
        var staffDn = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(staffDn);
        _directory.AdminAccessThrough = (FakeDirectory.ShipAdminsGroupId, staffDn);
        // The admin group's member list stops before Staff.
        _directory.ValueLimits["member"] = 0;
        var session = await SignInAsync();

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.ShipAdminsGroupId)], [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.Ann.Summary.Id)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, AdminErrorCodes.SelfAction), (outcome.Done, outcome.ErrorCode));
        Assert.Equal(AdminConsoleAccess.PutBackMessage, outcome.ErrorMessage);
        Assert.Contains(staffDn, _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"]);
        Assert.DoesNotContain(_directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"],
            member => member.StartsWith("CN=Ann Example,", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_member_someone_else_removed_meanwhile_is_not_put_back()
    {
        var staffDn = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Add(staffDn);
        admins.Add(FakeDirectory.Ann.DistinguishedName);
        _directory.AdminAccessThrough = (FakeDirectory.ShipAdminsGroupId, staffDn);
        var session = await SignInAsync();
        _directory.BeforeNextModify = () => admins.Remove(FakeDirectory.Ann.DistinguishedName);

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.ShipAdminsGroupId)], [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.Ann.Summary.Id)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.False(outcome.Done);
        Assert.NotEqual(AdminErrorCodes.SelfAction, outcome.ErrorCode);
        Assert.Contains(staffDn, admins);
        Assert.DoesNotContain(FakeDirectory.Ann.DistinguishedName, admins);
    }

    [Fact]
    public async Task The_admin_groups_type_isnt_changed_in_the_attribute_editor_or_in_bulk()
    {
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId);
        // Named by DN, so only the type is guarded.
        _policy["Admin:Group"] = admins.DistinguishedName;
        _directory.GroupMembers[admins.DistinguishedName] = [FakeDirectory.Jordan.Sid];
        var before = admins.Text("groupType")!;
        var staffType = _directory.Object(FakeDirectory.StaffGroupId).Text("groupType")!;
        var session = await SignInAsync();

        var edit = await EditAsync(session, FakeDirectory.ShipAdminsGroupId, new AdminAttributeEdit("groupType", [before], ["2"]));
        var preview = await SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, AdminBulkAction.SetAttribute,
            [Id(FakeDirectory.ShipAdminsGroupId), Id(FakeDirectory.StaffGroupId)], null, null, "groupType", "2"));
        var staff = await EditAsync(session, FakeDirectory.StaffGroupId, new AdminAttributeEdit("groupType", [staffType], ["2"]));

        Assert.Equal(AdminErrorCodes.SelfAction, edit.ErrorCode);
        // Bulk actions never set groupType (Queries:BulkAttributes can't list it).
        Assert.Equal(AdminErrorCodes.NotEditable, preview.ErrorCode);
        Assert.True(staff.Success, staff.ErrorMessage);
        Assert.Equal(before, admins.Text("groupType"));
    }

    [Fact]
    public async Task A_user_who_must_change_their_password_is_taken_out_of_a_group_that_denies_it_again()
    {
        var carl = _directory.AddObjectUser($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", "carl.new");
        var dave = _directory.AddObjectUser($"CN=Dave New,OU=Staff,{FakeDirectory.DomainDn}", "dave.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(dave).Values["pwdLastSet"] = ["133000000000000000"];
        _directory.GroupDeniesChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(carl), Id(dave)], true));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, AdminErrorCodes.MustChangeNotPossible), (outcome.Done, outcome.ErrorCode));
        Assert.Contains("Carl New must change their password", outcome.ErrorMessage, StringComparison.Ordinal);
        // Dave was still added, so the group did change.
        Assert.True(outcome.PartlyDone);
        var members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        Assert.DoesNotContain($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", members);
        Assert.Contains($"CN=Dave New,OU=Staff,{FakeDirectory.DomainDn}", members);
    }

    [Fact]
    public async Task A_user_who_must_change_their_password_is_put_back_in_a_group_that_was_their_only_allow()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var daveDn = $"CN=Dave New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        var dave = _directory.AddObjectUser(daveDn, "dave.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(dave).Values["pwdLastSet"] = ["133000000000000000"];
        var members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        members.AddRange([carlDn, daveDn]);
        _directory.GroupAllowsChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(carl), Id(dave)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, true, AdminErrorCodes.MustChangeNotPossible), (outcome.Done, outcome.PartlyDone, outcome.ErrorCode));
        Assert.Contains("Carl New must change their password", outcome.ErrorMessage, StringComparison.Ordinal);
        members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        Assert.Contains(carlDn, members);
        Assert.DoesNotContain(daveDn, members);
        Assert.DoesNotContain(carl, _directory.CannotChangePassword);
    }

    [Fact]
    public async Task A_user_put_back_in_one_group_is_still_watched_for_the_next_groups_removal()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(FakeDirectory.StaffGroupId).Values["member"].Add(carlDn);
        var it = _directory.AddGroup(4978, "IT", carlDn);
        _directory.GroupAllowsChangePassword = it;
        var session = await SignInAsync();
        // Reading Carl's permissions fails once, right after the removal from Staff, so he's put back there.
        _directory.BeforeNextModify = () =>
        {
            _directory.PermissionsReadThrows.Add(carl);
            _directory.BeforeNextModify = () => _directory.PermissionsReadThrows.Remove(carl);
        };

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId), Id(it)], [Id(carl)], false));

        var outcomes = response.PayloadAs<AdminMembershipChangeResult>()!.Groups;
        Assert.All(outcomes, outcome => Assert.Equal(AdminErrorCodes.MustChangeNotPossible, outcome.ErrorCode));
        Assert.Contains(carlDn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        Assert.Contains(carlDn, _directory.Object(it).Values["member"]);
    }

    [Fact]
    public async Task A_put_back_that_throws_is_still_reported_with_what_was_removed()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(FakeDirectory.StaffGroupId).Values["member"].Add(carlDn);
        _directory.GroupAllowsChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();
        _directory.BeforeNextModify = () => _directory.BeforeNextModify = () => throw new InvalidOperationException("The admin's token couldn't be made.");

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(carl)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, true, AdminErrorCodes.MustChangeNotPossible), (outcome.Done, outcome.PartlyDone, outcome.ErrorCode));
        Assert.Contains("couldn't put them back", outcome.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_add_that_denies_changing_the_password_is_noticed_for_a_user_whose_permissions_couldnt_be_read_before()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.PermissionsUnreadable.Add(carl);
        _directory.GroupDeniesChangePassword = FakeDirectory.StaffGroupId;
        var session = await SignInAsync();
        _directory.BeforeNextModify = () => _directory.PermissionsUnreadable.Remove(carl);

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(carl)], true));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, false, AdminErrorCodes.MustChangeNotPossible), (outcome.Done, outcome.PartlyDone, outcome.ErrorCode));
        Assert.DoesNotContain(carlDn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
    }

    [Fact]
    public async Task An_add_that_may_have_changed_nothing_doesnt_take_out_a_member_whose_old_deny_couldnt_be_read_before()
    {
        var ann = FakeDirectory.Ann.Summary.Id;
        _directory.Object(ann).Values["pwdLastSet"] = ["0"];
        _directory.CannotChangePassword.Add(ann);
        _directory.PermissionsUnreadable.Add(ann);
        // Ann is in Staff already, but the admin can't see that.
        _directory.AttributesUnreadable.Add("member");
        var session = await SignInAsync();
        _directory.BeforeNextModify = () => _directory.PermissionsUnreadable.Remove(ann);

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(ann)], true));

        Assert.True(Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups).Done);
        Assert.Contains(FakeDirectory.Ann.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
    }

    [Fact]
    public async Task A_removal_from_a_group_whose_members_the_admin_cant_read_is_still_made_one_by_one()
    {
        var carl = _directory.AddObjectUser($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", "carl.new");
        var members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        Assert.Contains(FakeDirectory.Ann.DistinguishedName, members);
        _directory.AttributesUnreadable.Add("member");
        var session = await SignInAsync();

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(FakeDirectory.Ann.Summary.Id), Id(carl)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.True(outcome.Done, outcome.ErrorMessage);
        Assert.DoesNotContain(FakeDirectory.Ann.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values.GetValueOrDefault("member") ?? []);
        // One strict modify each: the one that wasn't a member is skipped.
        Assert.Equal(2, Modifies().Count(call => call.StartsWith($"modify {FakeDirectory.StaffGroupId} member", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_removal_that_stops_part_way_says_the_group_changed()
    {
        var carlDn = $"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}";
        var carl = _directory.AddObjectUser(carlDn, "carl.new");
        var members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        members.Add(carlDn);
        _directory.AttributesUnreadable.Add("member");
        var session = await SignInAsync();
        // Ann's removal works; Carl's is refused.
        _directory.BeforeNextModify = () => _directory.BeforeNextModify = () => _directory.Object(FakeDirectory.StaffGroupId).DenyWrite.Add("member");

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(FakeDirectory.Ann.Summary.Id), Id(carl)], false));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal((false, true), (outcome.Done, outcome.PartlyDone));
        Assert.Equal(AdminErrorCodes.AccessDenied, outcome.ErrorCode);
        members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        Assert.DoesNotContain(FakeDirectory.Ann.DistinguishedName, members);
        Assert.Contains(carlDn, members);
    }

    [Fact]
    public async Task The_type_of_a_group_the_admin_is_in_isnt_changed_in_the_attribute_editor_or_in_bulk()
    {
        var staff = _directory.Object(FakeDirectory.StaffGroupId);
        _directory.GroupMembers[staff.DistinguishedName] = [FakeDirectory.Jordan.Sid];
        var before = staff.Text("groupType")!;
        var session = await SignInAsync();

        var edit = await EditAsync(session, FakeDirectory.StaffGroupId, new AdminAttributeEdit("groupType", [before], ["2"]));
        var preview = await SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, AdminBulkAction.SetAttribute,
            [Id(FakeDirectory.StaffGroupId)], null, null, "groupType", "2"));

        Assert.Equal(AdminErrorCodes.SelfAction, edit.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotEditable, preview.ErrorCode);
        Assert.Equal(before, staff.Text("groupType"));
    }

    [Fact]
    public async Task An_add_only_takes_out_again_users_it_made_members()
    {
        var carl = _directory.AddObjectUser($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", "carl.new");
        var ann = FakeDirectory.Ann.Summary.Id;
        _directory.Object(carl).Values["pwdLastSet"] = ["0"];
        _directory.Object(ann).Values["pwdLastSet"] = ["0"];
        var session = await SignInAsync();
        // After the add SHIP can't tell whether either may change their password; Ann was in Staff already.
        _directory.BeforeNextModify = () =>
        {
            _directory.PermissionsUnreadable.Add(carl);
            _directory.PermissionsUnreadable.Add(ann);
        };

        var response = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId)], [Id(carl), Id(ann)], true));

        var outcome = Assert.Single(response.PayloadAs<AdminMembershipChangeResult>()!.Groups);
        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, outcome.ErrorCode);
        var members = _directory.Object(FakeDirectory.StaffGroupId).Values["member"];
        Assert.DoesNotContain($"CN=Carl New,OU=Staff,{FakeDirectory.DomainDn}", members);
        Assert.Contains(FakeDirectory.Ann.DistinguishedName, members);
    }

    [Fact]
    public async Task Nothing_is_read_or_changed_for_someone_outside_the_admin_group()
    {
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var session = await SignInAsync();
        var target = Id(FakeDirectory.StaffGroupId);

        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, true))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "staff", AdminObjectFilter.Group))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, target))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminObjectOperations.Members, new AdminMembersRequest(session, target))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(session, target))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.ProtectedDana.Summary.Id, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await EditAsync(session, FakeDirectory.StaffGroupId, new AdminAttributeEdit("description", [], ["x"]))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin,
            (await SendAsync(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, Id(FakeDirectory.WorkstationId), false))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
        Assert.Empty(_directory.RequestedAttributes);
    }

    [Theory]
    [InlineData("CN=Staff,OU=Groups,DC=example,DC=test")]
    [InlineData("Staff")]
    [InlineData("<GUID=00000000-0000-0000-0000-000000000910>")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public async Task Objects_are_only_named_by_object_guid_or_sid(string target)
    {
        var session = await SignInAsync();

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, target))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(session, target, true))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest,
            (await SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [target], [Id(FakeDirectory.Ann.Summary.Id)], true))).ErrorCode);
        Assert.Empty(_directory.RequestedAttributes);
    }

    [Fact]
    public async Task The_tree_lists_containers_under_the_domain_and_hides_advanced_ones_unless_asked()
    {
        var session = await SignInAsync();

        var root = await OkAsync<AdminObjectList>(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: true));
        var advanced = await OkAsync<AdminObjectList>(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: true, Advanced: true));

        Assert.Equal(FakeDirectory.DomainId, root.Parent!.Id);
        Assert.Equal(AdminObjectKind.Domain, root.Parent.Kind);
        Assert.Equal(["Computers", "Domain Controllers", "Groups", "Staff", "Users"], root.Items.Select(item => item.Name));
        Assert.All(root.Items, item => Assert.True(AdminObjectText.IsContainer(item.Kind)));
        Assert.Contains(advanced.Items, item => item.Name == "System");
        Assert.All(_directory.ObjectSearches, search => Assert.False(search.Subtree));
        Assert.Contains("(!(showInAdvancedViewOnly=TRUE))", _directory.ObjectSearches[0].LdapFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("showInAdvancedViewOnly", _directory.ObjectSearches[1].LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_ou_lists_its_contents_with_containers_first_and_the_filter_escaped()
    {
        var session = await SignInAsync();

        var staff = await OkAsync<AdminObjectList>(AdminObjectOperations.Children, new AdminChildrenRequest(session, Id(FakeDirectory.StaffOuId), ContainersOnly: false));
        var filtered = await OkAsync<AdminObjectList>(AdminObjectOperations.Children, new AdminChildrenRequest(session, Id(FakeDirectory.StaffOuId), false, Query: "*)(ann"));

        Assert.Equal("Staff", staff.Parent!.Name);
        Assert.Contains(staff.Items, item => item is { Name: "Ann Example", Kind: AdminObjectKind.User, Enabled: true });
        Assert.Contains(staff.Items, item => item is { Name: "Vendor Contact", Kind: AdminObjectKind.Contact });
        Assert.Equal(staff.Items.Count, staff.Total);
        Assert.Empty(filtered.Items);
        Assert.Contains(@"(name=*\2a\29\28ann*)", _directory.ObjectSearches[^1].LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Searches_find_groups_and_computers_by_name_with_a_page_size_cap()
    {
        var session = await SignInAsync();

        var groups = await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "staff", AdminObjectFilter.Group, PageSize: 500));
        var computers = await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, null, AdminObjectFilter.Computer));

        Assert.Equal(["All Staff", "Staff"], groups.Items.Select(item => item.Name));
        Assert.Equal("Universal distribution group", groups.Items[0].Detail);
        Assert.Equal("Global security group", groups.Items[1].Detail);
        Assert.Equal(AdminObjectSearchRequest.MaxPageSize, groups.PageSize);
        Assert.StartsWith("(&(objectCategory=group)", _directory.ObjectSearches[0].LdapFilter, StringComparison.Ordinal);
        Assert.Equal(["DC01", "WS-ANN"], computers.Items.Select(item => item.Name));
        Assert.Equal("ws-ann.example.test", computers.Items[1].Detail);
        Assert.Equal(BrokerErrorCodes.InvalidRequest,
            (await SendAsync(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "a\u0000b", AdminObjectFilter.Group))).ErrorCode);
    }

    [Fact]
    public async Task A_container_search_leaves_out_advanced_ones_only_when_asked()
    {
        var session = await SignInAsync();

        var all = await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "System", AdminObjectFilter.Container));
        var plain = await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "System", AdminObjectFilter.Container, Advanced: false));

        // Every other search still finds them, as before the tree's search followed its Advanced switch.
        Assert.Contains(all.Items, item => item.Name == "System");
        Assert.DoesNotContain(plain.Items, item => item.Name == "System");
        Assert.DoesNotContain("showInAdvancedViewOnly", _directory.ObjectSearches[0].LdapFilter, StringComparison.Ordinal);
        Assert.Contains("(!(showInAdvancedViewOnly=TRUE))", _directory.ObjectSearches[1].LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Group_details_decode_scope_and_type_and_link_to_objects_by_guid()
    {
        var session = await SignInAsync();

        var staff = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        var list = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.AllStaffListId)));

        Assert.Equal(AdminObjectKind.Group, staff.Summary.Kind);
        Assert.Equal(new AdminGroupInfo(AdminGroupScope.Global, true, unchecked((int)0x80000002), null, null, 3, false), staff.Group);
        Assert.Equal(FakeDirectory.JordanAsTarget.Summary.Id, staff.ManagedBy!.Id);
        Assert.Equal("Jordan Langley", staff.ManagedBy.Name);
        Assert.Equal("All Staff", Assert.Single(staff.MemberOf).Name);
        Assert.Equal(FakeDirectory.AllStaffListId, staff.MemberOf[0].Id);
        Assert.False(staff.IsCritical);
        Assert.Equal(new AdminGroupInfo(AdminGroupScope.Universal, false, 8, "all-staff@example.test", null, 1, false), list.Group);
    }

    [Fact]
    public async Task User_and_computer_details_show_memberships_the_primary_group_and_what_is_critical()
    {
        var session = await SignInAsync();

        var ann = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.Ann.Summary.Id)));
        var workstation = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.WorkstationId)));
        var dc = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.DomainControllerId)));
        var staffOu = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.StaffOuId)));
        var users = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.UsersContainerId)));
        var domainAdmins = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.DomainAdminsGroupId)));

        Assert.Equal(FakeDirectory.Ann.Summary.Sid, ann.Sid);
        Assert.Equal(["Staff"], ann.MemberOf.Select(group => group.Name));
        Assert.Equal(new AdminObjectLink(FakeDirectory.DomainUsersGroupId, "Domain Users", "CN=Domain Users,CN=Users,DC=example,DC=test"), ann.PrimaryGroup);
        Assert.Equal("ws-ann.example.test", workstation.Computer!.DnsHostName);
        Assert.Equal("Windows 11 Pro", workstation.Computer.OperatingSystem);
        Assert.True(workstation.Summary.Enabled);
        Assert.False(workstation.IsCritical);
        Assert.True(dc.Computer!.IsDomainController);
        Assert.True(dc.IsCritical);
        Assert.True(staffOu.Container!.ProtectedFromAccidentalDeletion);
        Assert.True(users.IsCritical);
        Assert.False(domainAdmins.IsCritical);
        Assert.True(domainAdmins.Summary.IsProtected);
    }

    [Fact]
    public async Task Large_groups_are_paged_by_name_and_only_the_page_is_looked_up()
    {
        var big = _directory.AddBigGroup(120);
        var session = await SignInAsync();

        var first = await OkAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(big)));
        var lookup = _directory.ObjectSearches[^1];
        var last = await OkAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(big), Page: 2));
        var filtered = await OkAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(big), Query: "member 011"));

        Assert.Equal(50, first.Items.Count);
        Assert.Equal("Member 0001", first.Items[0].Name);
        Assert.Equal(AdminObjectKind.User, first.Items[0].Kind);
        Assert.True(first.HasMore);
        Assert.Equal(120, first.Total);
        Assert.Equal(50, lookup.Ids!.Count);
        Assert.Equal(20, last.Items.Count);
        Assert.False(last.HasMore);
        Assert.Equal(10, filtered.Total);
        Assert.Equal(AdminErrorCodes.WrongKind, (await SendAsync(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(FakeDirectory.StaffOuId)))).ErrorCode);
    }

    [Fact]
    public async Task Members_beyond_the_list_read_at_once_are_found_by_searching_the_domain()
    {
        var big = _directory.AddBigGroup(AdminObjects.MaxValues + 10);
        var session = await SignInAsync();

        var first = await OkAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(big)));
        var late = await OkAsync<AdminObjectList>(AdminObjectOperations.Members, new AdminMembersRequest(session, Id(big), Query: "Member 5005"));

        // The list read is only the first part, so it has no total; a name search covers every member.
        Assert.True(first.Truncated);
        Assert.Null(first.Total);
        Assert.Equal(["Member 5005"], late.Items.Select(item => item.Name));
        Assert.Equal(1, late.Total);
        var search = _directory.ObjectSearches[^1];
        Assert.StartsWith("(&(memberOf=CN=Big Group,OU=Groups,DC=example,DC=test)", search.LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Members_are_added_and_removed_with_the_dns_the_directory_returned_and_each_group_is_audited()
    {
        var session = await SignInAsync();

        var added = await OkAsync<AdminMembershipChangeResult>(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.AllStaffListId)], [Id(FakeDirectory.VendorContactId)], Add: true));
        var removed = await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.LockedBob.Summary.Id, add: false);

        Assert.All(added.Groups, group => Assert.True(group.Done));
        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Contains("CN=Vendor Contact,OU=Staff,DC=example,DC=test", Values(_directory.Object(FakeDirectory.AllStaffListId), "member"));
        Assert.Equal([FakeDirectory.Ann.DistinguishedName, FakeDirectory.JordanAsTarget.DistinguishedName, "CN=Vendor Contact,OU=Staff,DC=example,DC=test"],
            Values(_directory.Object(FakeDirectory.StaffGroupId), "member"));
        var modification = Assert.Single(_directory.LastModifications!);
        Assert.Equal("member", modification.Name);
        Assert.Equal(FakeDirectory.LockedBob.DistinguishedName, Encoding.UTF8.GetString(Assert.Single(modification.Remove)));
        Assert.Equal(3, Modifies().Count);
        Assert.Equal(3, _logs.GetSnapshot().Count(record => record.Id.Id == 7101 && record.Message.Contains("jordan.langley", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Protected_groups_need_a_recent_sign_in_and_can_be_turned_off()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await MembershipAsync(session, FakeDirectory.DomainAdminsGroupId, FakeDirectory.Ann.Summary.Id, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.ProtectedDana.Summary.Id, add: true)).ErrorCode);
        Assert.True((await MembershipAsync(await SignInAsync(), FakeDirectory.DomainAdminsGroupId, FakeDirectory.Ann.Summary.Id, add: true)).Success);

        _policy["Admin:AllowProtectedAccounts"] = "false";
        _broker = null;
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await MembershipAsync(await SignInAsync(), FakeDirectory.DomainAdminsGroupId, FakeDirectory.LockedBob.Summary.Id, add: true)).ErrorCode);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Membership_changes_refuse_critical_members_wrong_kinds_and_removing_yourself_from_the_admin_group()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.Krbtgt.Summary.Id, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.DomainControllerId, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, (await MembershipAsync(session, FakeDirectory.StaffOuId, FakeDirectory.Ann.Summary.Id, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.StaffOuId, add: true)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.StaffGroupId, add: true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, (await MembershipAsync(session, FakeDirectory.ShipAdminsGroupId, FakeDirectory.JordanAsTarget.Summary.Id, add: false)).ErrorCode);
        // One bad group refuses the whole request before anything changes.
        var mixed = await SendAsync(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.WorkstationId)], [Id(FakeDirectory.VendorContactId)], true));
        Assert.Equal(AdminErrorCodes.WrongKind, mixed.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Removals_that_would_cut_your_only_route_into_the_admin_group_through_nested_groups_are_refused()
    {
        // Jordan is in SHIP Admins only through IT.
        var jordan = FakeDirectory.JordanAsTarget;
        var it = _directory.AddGroup(4977, "IT", jordan.DistinguishedName);
        var itDn = _directory.Object(it).DistinguishedName;
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Remove(jordan.DistinguishedName);
        admins.Add(itDn);
        var session = await SignInAsync();

        var leaveIt = await MembershipAsync(session, it, jordan.Summary.Id, add: false);
        var itLeavesAdmins = await MembershipAsync(session, FakeDirectory.ShipAdminsGroupId, it, add: false);
        var deleteIt = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(it), "IT", false, null));
        Assert.Empty(Modifies());

        // With a second route (directly in SHIP Admins), leaving IT is fine.
        admins.Add(jordan.DistinguishedName);
        var leaveItNow = await MembershipAsync(session, it, jordan.Summary.Id, add: false);

        Assert.Equal(AdminErrorCodes.SelfAction, leaveIt.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, itLeavesAdmins.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, deleteIt.ErrorCode);
        Assert.True(leaveItNow.Success, leaveItNow.ErrorMessage);
    }

    [Fact]
    public async Task A_distribution_list_is_never_counted_as_a_route_into_the_admin_group()
    {
        // Jordan is in SHIP Admins through IT, and seemingly through the IT News list, which no token ever includes.
        var jordan = FakeDirectory.JordanAsTarget;
        var it = _directory.AddGroup(4977, "IT", jordan.DistinguishedName);
        var news = _directory.AddGroup(4978, "IT News", jordan.DistinguishedName);
        _directory.Object(news).Values["groupType"] = ["8"];
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Remove(jordan.DistinguishedName);
        admins.Add(_directory.Object(it).DistinguishedName);
        admins.Add(_directory.Object(news).DistinguishedName);
        var session = await SignInAsync();

        var itLeavesAdmins = await MembershipAsync(session, FakeDirectory.ShipAdminsGroupId, it, add: false);

        Assert.Equal(AdminErrorCodes.SelfAction, itLeavesAdmins.ErrorCode);
        Assert.Empty(Modifies());
    }

    /// <summary>Signs in a second admin, as another person using the console at the same time.</summary>
    private async Task<SessionRequest> SecondAdminAsync()
    {
        var second = new DirectoryAccount("S-1-5-21-100-200-300-1201", "second.admin", "second.admin@example.test", "Second Admin",
            "CN=Second Admin,CN=Users,DC=example,DC=test", true);
        _directory.Replace(second);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(second.Sid);
        return await Broker.SignInAsync(_time, "second.admin");
    }

    [Fact]
    public async Task Another_admins_removal_is_made_before_yours_is_checked()
    {
        // Jordan is in SHIP Admins through IT and through Ops, and nothing else.
        var (it, admins) = OnlyThroughIt();
        var jordan = FakeDirectory.JordanAsTarget;
        var ops = _directory.Object(_directory.AddGroup(4978, "Ops", jordan.DistinguishedName));
        admins.Add(ops.DistinguishedName);
        var mine = await SignInAsync();
        var other = await SecondAdminAsync();
        Task<BrokerResponse>? own = null;
        // The other admin takes Jordan out of IT; just before that's written, Jordan takes himself out of Ops.
        _directory.BeforeNextModify = () => own = MembershipAsync(mine, ops.Id, jordan.Summary.Id, add: false);

        var removed = await MembershipAsync(other, it.Id, jordan.Summary.Id, add: false);
        var refused = await own!;

        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(AdminErrorCodes.SelfAction, refused.ErrorCode);
        Assert.Contains(jordan.DistinguishedName, Values(ops, "member"));
    }

    [Fact]
    public async Task Two_admins_cant_give_two_accounts_the_same_sign_in_name_at_once()
    {
        var mine = await SignInAsync();
        var other = await SecondAdminAsync();
        var ann = _directory.Object(FakeDirectory.Ann.Summary.Id);
        var bob = _directory.Object(FakeDirectory.LockedBob.Summary.Id);
        var bobs = bob.Text("sAMAccountName")!;
        Task<BrokerResponse>? second = null;
        // Just before Jordan's rename of Ann is written, the other admin gives Bob the same name.
        _directory.BeforeNextModify = () => second = EditAsync(other, bob.Id, new AdminAttributeEdit("sAMAccountName", [bobs], ["pat"]));

        var first = await EditAsync(mine, ann.Id, new AdminAttributeEdit("sAMAccountName", [ann.Text("sAMAccountName")!], ["pat"]));
        var clash = await second!;

        Assert.True(first.Success, first.ErrorMessage);
        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, clash.ErrorCode);
        Assert.Equal("pat", ann.Text("sAMAccountName"));
        Assert.Equal(bobs, bob.Text("sAMAccountName"));
    }

    [Fact]
    public async Task A_change_waits_for_the_one_before_it_or_says_the_broker_is_busy_and_reads_dont_wait()
    {
        var broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
            services: services => services.AddSingleton(new DirectoryWriteLock(TimeSpan.FromMilliseconds(100))));
        var session = await broker.SignInAsync(_time);
        var ann = Id(FakeDirectory.Ann.Summary.Id);
        BrokerResponse? read = null;
        BrokerResponse? busy = null;
        // While Jordan's first change is being checked, he reads Ann's page and saves another change.
        _directory.BeforeMembershipCheck = async () =>
        {
            _directory.BeforeMembershipCheck = null;
            read = await broker.SendAsync(_time, AdminObjectOperations.Get, new AdminObjectRequest(session, ann));
            busy = await broker.SendAsync(_time, AdminObjectOperations.ChangeAttributes,
                new AdminAttributeChangeRequest(session, ann, [new AdminAttributeEdit("description", [], ["Second"])]));
        };

        var first = await broker.SendAsync(_time, AdminObjectOperations.ChangeAttributes,
            new AdminAttributeChangeRequest(session, ann, [new AdminAttributeEdit("title", [], ["First"])]));

        Assert.True(first.Success, first.ErrorMessage);
        Assert.True(read!.Success, read.ErrorMessage);
        Assert.Equal(BrokerErrorCodes.Busy, busy!.ErrorCode);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task A_change_that_only_gets_the_lock_after_its_request_ran_out_is_refused_unmade()
    {
        DirectoryWriteLock? writes = null;
        var broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, built: provider => writes = provider.GetRequiredService<DirectoryWriteLock>());
        var session = await broker.SignInAsync(_time);
        using var held = await writes!.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken);

        var change = broker.SendAsync(_time, AdminObjectOperations.ChangeAttributes,
            new AdminAttributeChangeRequest(session, Id(FakeDirectory.Ann.Summary.Id), [new AdminAttributeEdit("title", [], ["Late"])]));
        // The change before it ends long after the portal stopped waiting for this one (and the broker's clock-skew allowance).
        _time.Advance(TimeSpan.FromMinutes(3));
        held!.Dispose();
        var response = await change;

        Assert.Equal(BrokerErrorCodes.Busy, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task A_change_waits_at_most_half_its_requests_lifetime()
    {
        var session = await SignInAsync();
        var ann = Id(FakeDirectory.Ann.Summary.Id);
        BrokerResponse? busy = null;
        var waited = TimeSpan.Zero;
        // While Jordan's first change is being checked, a change whose request lives 400 ms comes in.
        _directory.BeforeMembershipCheck = async () =>
        {
            _directory.BeforeMembershipCheck = null;
            var now = _time.GetUtcNow();
            var payload = System.Text.Json.JsonSerializer.SerializeToElement(
                new AdminAttributeChangeRequest(session, ann, [new AdminAttributeEdit("description", [], ["Second"])]), ChannelProtocol.JsonOptions);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            busy = await Broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), AdminObjectOperations.ChangeAttributes, now, now.AddMilliseconds(400), payload),
                TestContext.Current.CancellationToken);
            waited = clock.Elapsed;
        };

        var first = await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("title", [], ["First"]));

        Assert.True(first.Success, first.ErrorMessage);
        Assert.Equal(BrokerErrorCodes.Busy, busy!.ErrorCode);
        Assert.True(waited < TimeSpan.FromSeconds(5), $"waited {waited}");
        Assert.Single(Modifies());
    }

    /// <summary>Jordan is in SHIP Admins only through IT; the admins group lists IT instead of him.</summary>
    private (FakeDirectory.FakeObject It, List<string> Admins) OnlyThroughIt(int number = 4977)
    {
        var jordan = FakeDirectory.JordanAsTarget;
        var it = _directory.Object(_directory.AddGroup(number, "IT", jordan.DistinguishedName));
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        admins.Remove(jordan.DistinguishedName);
        admins.Add(it.DistinguishedName);
        return (it, admins);
    }

    [Fact]
    public async Task The_admin_groups_name_and_the_type_of_groups_on_your_route_arent_changed_in_all_attributes()
    {
        var (it, _) = OnlyThroughIt();
        var session = await SignInAsync();
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId);

        var rename = await EditAsync(session, FakeDirectory.ShipAdminsGroupId, new AdminAttributeEdit("sAMAccountName", [admins.Text("sAMAccountName")!], ["Former Admins"]));
        var adminsType = await EditAsync(session, FakeDirectory.ShipAdminsGroupId, new AdminAttributeEdit("groupType", [admins.Text("groupType")!], ["2"]));
        // IT turned into a distribution group would no longer put Jordan in SHIP Admins.
        var itType = await EditAsync(session, it.Id, new AdminAttributeEdit("groupType", [it.Text("groupType")!], ["2"]));
        var otherType = await EditAsync(session, FakeDirectory.StaffGroupId, new AdminAttributeEdit("groupType", [_directory.Object(FakeDirectory.StaffGroupId).Text("groupType")!], ["-2147483644"]));

        Assert.Equal(AdminErrorCodes.SelfAction, rename.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, adminsType.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, itType.ErrorCode);
        Assert.True(otherType.Success, otherType.ErrorMessage);
        Assert.Single(Modifies());
        Assert.False(Ship.Broker.Core.Queries.QueriesPolicy.MayBulkSet("groupType"));
        Assert.False(Ship.Broker.Core.Queries.QueriesPolicy.MayBulkSet("sAMAccountName"));
    }

    [Fact]
    public async Task A_group_moved_while_its_delete_is_checked_still_counts_as_deleted()
    {
        var (it, admins) = OnlyThroughIt();
        var session = await SignInAsync();
        // Someone moves IT to another OU between reading it and checking the routes; Active Directory updates the links.
        _directory.BeforeProtectionRead = () =>
        {
            var moved = $"CN=IT,OU=Staff,{FakeDirectory.DomainDn}";
            admins[admins.IndexOf(it.DistinguishedName)] = moved;
            it.DistinguishedName = moved;
        };

        var response = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(it.Id), "IT", false, null));

        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.DoesNotContain(_directory.LifecycleCalls, call => call.StartsWith("delete", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_route_check_that_would_read_too_many_objects_counts_as_unknown()
    {
        // Hundreds of distribution lists come before IT, the only route.
        var jordan = FakeDirectory.JordanAsTarget;
        for (var i = 0; i < AdminGroupRoutes.MaxLookups; i++)
        {
            _directory.Object(_directory.AddGroup(6000 + i, $"List {i:D3}", jordan.DistinguishedName)).Values["groupType"] = ["8"];
        }

        OnlyThroughIt();
        var session = await SignInAsync();

        var response = await MembershipAsync(session, FakeDirectory.StaffGroupId, jordan.Summary.Id, add: false);

        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task An_admin_group_named_by_a_differently_escaped_dn_is_still_found_on_the_route()
    {
        // The policy writes the comma as \2C; the directory returns it as \,.
        const string configured = "CN=Ops\\2C East,OU=Groups," + FakeDirectory.DomainDn;
        _policy["Admin:Group"] = configured;
        _directory.GroupMembers[configured] = [FakeDirectory.Jordan.Sid];
        _directory.AddGroup(4979, "Ops\\, East", FakeDirectory.JordanAsTarget.DistinguishedName);
        var session = await SignInAsync();

        var leaveStaff = await MembershipAsync(session, FakeDirectory.StaffGroupId, FakeDirectory.JordanAsTarget.Summary.Id, add: false);

        Assert.True(leaveStaff.Success, leaveStaff.ErrorMessage);
    }

    [Fact]
    public async Task A_route_into_the_admin_group_that_cant_be_read_refuses_removing_a_group()
    {
        _policy["Admin:HiddenAttributes:0"] = "memberOf";
        var session = await SignInAsync();

        var response = await MembershipAsync(session, FakeDirectory.AllStaffListId, FakeDirectory.StaffGroupId, add: false);

        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task A_group_the_directory_refuses_is_reported_without_hiding_the_ones_that_worked()
    {
        var session = await SignInAsync();
        _directory.Object(FakeDirectory.AllStaffListId).DenyWrite.Add("member");

        var result = await OkAsync<AdminMembershipChangeResult>(AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.AllStaffListId)], [Id(FakeDirectory.VendorContactId)], Add: true));

        Assert.True(result.Groups.Single(group => group.Group == FakeDirectory.StaffGroupId).Done);
        Assert.Equal(AdminErrorCodes.AccessDenied, result.Groups.Single(group => group.Group == FakeDirectory.AllStaffListId).ErrorCode);
    }

    [Fact]
    public async Task Computers_are_disabled_by_swapping_the_exact_value_read_and_retried_when_it_changed_meanwhile()
    {
        var session = await SignInAsync();
        _directory.NextModifyOutcome = AdminChangeOutcome.Conflict;

        var disabled = await OkAsync<AdminObjectDetails>(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, Id(FakeDirectory.WorkstationId), false));

        Assert.False(disabled.Summary.Enabled);
        Assert.Equal(["4098"], Values(_directory.Object(FakeDirectory.WorkstationId), "userAccountControl"));
        var swap = Assert.Single(_directory.LastModifications!);
        Assert.Equal("4096", Encoding.UTF8.GetString(Assert.Single(swap.Remove)));
        Assert.Equal("4098", Encoding.UTF8.GetString(Assert.Single(swap.Add)));
        Assert.Equal(2, Modifies().Count);

        Assert.Equal(AdminErrorCodes.ProtectedAccount,
            (await SendAsync(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, Id(FakeDirectory.DomainControllerId), false))).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind,
            (await SendAsync(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, Id(FakeDirectory.Ann.Summary.Id), false))).ErrorCode);
        Assert.Equal(2, Modifies().Count);
    }

    [Fact]
    public async Task A_computer_that_became_a_domain_controller_meanwhile_is_refused_on_the_retry()
    {
        var session = await SignInAsync();
        // Promoted between SHIP's read (4096) and its write: the swap conflicts, and the reread shows a domain controller.
        _directory.BeforeNextModify = () => _directory.Object(FakeDirectory.WorkstationId).Values["userAccountControl"] = ["8192"];

        var refused = await SendAsync(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, Id(FakeDirectory.WorkstationId), false));

        Assert.Equal(AdminErrorCodes.ProtectedAccount, refused.ErrorCode);
        Assert.Equal(["8192"], Values(_directory.Object(FakeDirectory.WorkstationId), "userAccountControl"));
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task The_attribute_sheet_lists_every_allowed_attribute_decoded_by_syntax()
    {
        var session = await SignInAsync();

        var sheet = await SheetAsync(session, FakeDirectory.Ann.Summary.Id);
        var attributes = sheet.Attributes.ToDictionary(attribute => attribute.Name, StringComparer.OrdinalIgnoreCase);

        // From user, its superclasses and its auxiliary classes, set or not.
        Assert.Contains("title", attributes.Keys);
        Assert.Contains("thumbnailPhoto", attributes.Keys);
        Assert.Contains("sIDHistory", attributes.Keys);
        Assert.Empty(attributes["title"].Values);
        Assert.True(attributes["title"].IsWritable);
        Assert.Equal(FakeDirectory.Ann.Summary.Sid, Assert.Single(attributes["objectSid"].Values).Text);
        Assert.Equal(AdminAttributeFormat.Sid, attributes["objectSid"].Format);
        Assert.Equal(Id(FakeDirectory.Ann.Summary.Id), Assert.Single(attributes["objectGUID"].Values).Text);
        Assert.Equal(AdminAttributeFormat.Flags, attributes["userAccountControl"].Format);
        Assert.Equal(AdminAttributeFormat.FileTime, attributes["pwdLastSet"].Format);
        Assert.True(attributes["userAccountControl"].NeedsRecentSignIn);
        var memberOf = Assert.Single(attributes["memberOf"].Values);
        Assert.Equal(new AdminAttributeValue("CN=Staff,OU=Groups,DC=example,DC=test", FakeDirectory.StaffGroupId), memberOf);
        Assert.False(attributes["memberOf"].IsWritable);
        Assert.Contains("back link", attributes["memberOf"].ReadOnlyReason, StringComparison.Ordinal);
        Assert.False(attributes["objectSid"].IsWritable);
        Assert.Contains("Rename", attributes["cn"].ReadOnlyReason, StringComparison.Ordinal);
        Assert.True(attributes["canonicalName"].IsLoaded);
        Assert.False(attributes["tokenGroups"].IsLoaded);
        Assert.False(attributes["unicodePwd"].IsLoaded);
        Assert.False(attributes["unicodePwd"].IsWritable);
        Assert.Null(sheet.EditingNote);
    }

    [Fact]
    public async Task Secrets_and_hidden_attributes_are_never_requested_from_the_directory()
    {
        _policy["Admin:HiddenAttributes:0"] = "employeeNumber";
        _policy["Admin:HiddenAttributes:1"] = "mail";
        var session = await SignInAsync();

        await SheetAsync(session, FakeDirectory.Ann.Summary.Id);
        var computer = await SheetAsync(session, FakeDirectory.WorkstationId);
        var list = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.AllStaffListId)));
        await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "staff", AdminObjectFilter.Group));

        Assert.Null(list.Group!.Mail);
        Assert.DoesNotContain("(mail=", _directory.ObjectSearches[^1].LdapFilter, StringComparison.Ordinal);
        Assert.All(_directory.ObjectSearches, search => Assert.DoesNotContain("mail", search.Attributes));

        Assert.Contains("description", _directory.RequestedAttributes);
        Assert.DoesNotContain(_directory.RequestedAttributes, name =>
            name is "unicodePwd" or "userPassword" or "pwmResponseSet" or "msLAPS-Password" or "ms-Mcs-AdmPwd" or "employeeNumber" or "mail" or "nTSecurityDescriptor" or "tokenGroups");
        Assert.Contains("Hidden by the broker policy", computer.Attributes.Single(attribute => attribute.Name == "employeeNumber").ReadOnlyReason, StringComparison.Ordinal);
        Assert.False(computer.Attributes.Single(attribute => attribute.Name == "msLAPS-Password").IsLoaded);
    }

    [Fact]
    public async Task The_authenticator_attribute_is_never_read_or_edited_like_the_security_answers()
    {
        // pwmOtpSecret never is; whichever attribute the policy names for authenticators is treated the same way.
        _policy["Authenticator:Attribute"] = "info";
        var session = await SignInAsync();

        var sheet = await SheetAsync(session, FakeDirectory.Ann.Summary.Id);
        var group = await OkAsync<AdminObjectDetails>(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        var edit = await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("info", [], ["JBSWY3DPEHPK3PXP"]));

        var info = sheet.Attributes.Single(attribute => attribute.Name == "info");
        Assert.False(info.IsLoaded);
        Assert.False(info.IsWritable);
        Assert.Empty(info.Values);
        Assert.Contains("authenticator secrets", info.ReadOnlyReason, StringComparison.Ordinal);
        Assert.NotNull(group);
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name is "info" or "pwmOtpSecret");
        Assert.Equal(AdminErrorCodes.NotEditable, edit.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task An_authenticator_attribute_written_as_something_other_than_a_name_stops_the_console_reading_attributes()
    {
        // The section can't be used (Attribute isn't a name), so what's written would name the attribute to hide; it names none.
        _policy["Authenticator:Attribute:Name"] = "info";
        var session = await SignInAsync();

        // The host turns the exception into a failed request.
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(
            () => SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(session, Id(FakeDirectory.Ann.Summary.Id))));

        Assert.Contains("Authenticator:Attribute", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name is "info");
    }

    [Theory]
    [InlineData("testUtcStamp", "261218120000Z", "261218120000Z")]
    [InlineData("testUtcStamp", "2612181200Z", "261218120000Z")]
    [InlineData("testUtcStamp", "491231235959Z", "491231235959Z")]
    [InlineData("testUtcStamp", "500101000000Z", "500101000000Z")]
    [InlineData("testUtcStamp", "2026-12-18 12:00", "261218120000Z")]
    [InlineData("msTSExpireDate", "20261218120000Z", "20261218120000.0Z")]
    [InlineData("msTSExpireDate", "20261218120000.0Z", "20261218120000.0Z")]
    [InlineData("msTSExpireDate", "20261218120000.1234567Z", "20261218120000.0Z")]
    [InlineData("msTSExpireDate", "2026-12-18 12:00", "20261218120000.0Z")]
    public async Task Times_are_read_in_the_attributes_own_syntax(string attribute, string typed, string stored)
    {
        var session = await SignInAsync();

        var edit = await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit(attribute, [], [typed]));

        Assert.True(edit.Success, edit.ErrorMessage);
        var modification = Assert.Single(_directory.LastModifications!);
        Assert.Equal(stored, Encoding.UTF8.GetString(Assert.Single(modification.Add)));
    }

    [Theory]
    [InlineData("testUtcStamp", "261318120000Z")]
    [InlineData("testUtcStamp", "20261218120000.0Z")]
    [InlineData("testUtcStamp", "2050-01-01 00:00")]
    [InlineData("msTSExpireDate", "261218120000Z")]
    [InlineData("msTSExpireDate", "20261332120000Z")]
    public async Task Times_that_dont_fit_the_attributes_syntax_are_refused(string attribute, string typed)
    {
        var session = await SignInAsync();

        var edit = await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit(attribute, [], [typed]));

        Assert.Equal(AdminErrorCodes.InvalidValue, edit.ErrorCode);
        Assert.Empty(Modifies());
    }

    [Theory]
    [InlineData("Authenticator", "msLAPS-Password")]
    [InlineData("Authenticator", "msLAPS-PasswordExpirationTime")]
    [InlineData("SecurityQuestions", "ms-Mcs-AdmPwd")]
    [InlineData("SecurityQuestions", "msFVE-RecoveryPassword")]
    [InlineData("Authenticator", "msKds-RootKeyData")]
    [InlineData("SecurityQuestions", "unicodePwd")]
    [InlineData("Authenticator", "msTPM-OwnerInformation")]
    public void A_secret_attribute_can_not_be_one_that_holds_another_secret(string section, string attribute)
    {
        object policy = section == "Authenticator"
            ? new Ship.Broker.Core.Authenticator.AuthenticatorPolicy { Attribute = attribute }
            : new Ship.Broker.Core.Questions.SecurityQuestionsPolicy { Attribute = attribute };
        var results = new List<System.ComponentModel.DataAnnotations.ValidationResult>();

        Assert.False(System.ComponentModel.DataAnnotations.Validator.TryValidateObject(policy, new(policy), results, validateAllProperties: true));
        Assert.Contains(results, result => result.MemberNames.Contains("Attribute"));
        // PWM's own attributes stay usable.
        Assert.False(Ship.Broker.Core.Admin.AdminPolicy.IsReservedFromSecrets("pwmResponseSet"));
        Assert.False(Ship.Broker.Core.Admin.AdminPolicy.IsReservedFromSecrets("pwmOtpSecret"));
    }

    [Theory]
    [InlineData("Authenticator", "adminCount")]
    [InlineData("Authenticator", "userAccountControl")]
    [InlineData("SecurityQuestions", "isCriticalSystemObject")]
    [InlineData("SecurityQuestions", "memberOf")]
    public async Task A_secret_attribute_named_like_one_SHIP_decides_on_is_refused_not_hidden(string section, string attribute)
    {
        // Refused by the section's own rules, whether the feature is on or not...
        object policy = section == "Authenticator"
            ? new Ship.Broker.Core.Authenticator.AuthenticatorPolicy { Attribute = attribute }
            : new Ship.Broker.Core.Questions.SecurityQuestionsPolicy { Attribute = attribute };
        var results = new List<System.ComponentModel.DataAnnotations.ValidationResult>();
        Assert.False(System.ComponentModel.DataAnnotations.Validator.TryValidateObject(policy, new(policy), results, validateAllProperties: true));
        Assert.Contains(results, result => result.MemberNames.Contains("Attribute"));

        // ...and when policy.json says so anyway (the section then can't be used), the console reads nothing rather than
        // leave the attribute out and show a protected object as an ordinary one.
        _policy[$"{section}:Attribute"] = attribute;
        var session = await SignInAsync();
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(
            () => SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(FakeDirectory.DomainAdminsGroupId))));

        Assert.Contains(attribute, refused.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(AdminObjectKind.Computer, null, null, true)]
    [InlineData(AdminObjectKind.Computer, 4096L, null, false)]
    [InlineData(AdminObjectKind.Computer, 8192L, null, true)]
    [InlineData(AdminObjectKind.OrganizationalUnit, null, "TRUE", true)]
    [InlineData(AdminObjectKind.OrganizationalUnit, null, "garbled", true)]
    [InlineData(AdminObjectKind.OrganizationalUnit, null, "FALSE", false)]
    [InlineData(AdminObjectKind.OrganizationalUnit, null, null, false)]
    public void Critical_markers_that_cant_be_read_count_as_critical(AdminObjectKind kind, long? userAccountControl, string? isCritical, bool critical) =>
        Assert.Equal(critical, AdminObjectText.IsCriticalObject(
            kind, "CN=Thing,DC=example,DC=test", null, null, userAccountControl, Ship.Broker.Core.DirectoryText.AccountAttributeText.IsCriticalSystemObject(isCritical)));

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("0", false)]
    [InlineData("1", true)]
    [InlineData("2", true)]
    [InlineData("yes", true)]
    public void AdminCount_that_cant_be_read_counts_as_protected(string? adminCount, bool isProtected) =>
        Assert.Equal(isProtected, Ship.Broker.Core.DirectoryText.AccountAttributeText.IsProtected(adminCount));

    [Fact]
    public async Task Nothing_outside_the_domain_naming_context_is_read_listed_or_changed()
    {
        var (configuration, rootKey, dnsZones) = _directory.AddOtherNamingContexts();
        var session = await SignInAsync();

        foreach (var id in new[] { configuration, rootKey, dnsZones })
        {
            Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(id)))).ErrorCode);
            Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(session, Id(id)))).ErrorCode);
            Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(session, Id(id), false))).ErrorCode);
            Assert.Equal(AdminErrorCodes.NotFound, (await EditAsync(session, id, new AdminAttributeEdit("description", [], ["x"]))).ErrorCode);
        }

        var top = await OkAsync<AdminObjectList>(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, false, Advanced: true));
        var search = await OkAsync<AdminObjectList>(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "Root", AdminObjectFilter.Any));

        Assert.DoesNotContain(top.Items, item => item.Id == configuration || item.Id == dnsZones);
        Assert.Contains(top.Items, item => item.Id == FakeDirectory.StaffOuId);
        Assert.DoesNotContain(search.Items, item => item.Id == rootKey);
        Assert.Empty(Modifies());
        Assert.DoesNotContain(_directory.RequestedAttributes, name => name == "msKds-RootKeyData");
    }

    [Fact]
    public async Task Creating_copying_organization_edits_and_bulk_actions_never_reach_outside_the_domain_naming_context()
    {
        var (configuration, rootKey, _) = _directory.AddOtherNamingContexts();
        var session = await SignInAsync();
        var ann = FakeDirectory.Ann.Summary.Id;

        var create = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.OrganizationalUnit, Id(configuration), "Inside", Ou: new AdminNewOu()));
        var organization = await SendAsync(AdminAccountOperations.ChangeOrganization, new AdminOrganizationChangeRequest(session, Id(ann), [new AdminAttributeEdit("manager", [], [Id(rootKey)])]));
        var copy = await SendAsync(AdminLifecycleOperations.CopyUser, new AdminUserCopyRequest(session, Id(ann), Id(FakeDirectory.StaffOuId), "Carl Copy", "Carl", null, "Copy", null,
            "carl.copy", "carl.copy@example.test", "Long-enough-1", true, false, false, [new AdminCopyField("manager", [Id(rootKey)])], []));
        var bulk = (await SendAsync(AdminQueryOperations.BulkPreview, new AdminBulkPreviewRequest(session, AdminBulkAction.Disable, [Id(rootKey)]))).PayloadAs<AdminBulkPlan>()!;

        Assert.Equal(AdminErrorCodes.NotFound, create.ErrorCode);
        Assert.False(organization.Success);
        Assert.Equal(AdminErrorCodes.InvalidValue, copy.ErrorCode);
        Assert.Equal(AdminBulkItemState.Skip, Assert.Single(bulk.Items).State);
        Assert.Empty(Modifies());
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public async Task Group_members_change_only_through_the_membership_checks()
    {
        var session = await SignInAsync();

        var sheet = await SheetAsync(session, FakeDirectory.StaffGroupId);
        var member = sheet.Attributes.Single(attribute => attribute.Name == "member");

        Assert.False(member.IsWritable);
        Assert.Contains("Members tab", member.ReadOnlyReason, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.NotEditable,
            (await EditAsync(session, FakeDirectory.StaffGroupId, new AdminAttributeEdit("member", [], [Id(FakeDirectory.DomainControllerId)]))).ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Attributes_the_safety_checks_rest_on_cannot_be_hidden()
    {
        _policy["Admin:HiddenAttributes:0"] = "adminCount";
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        // Settings refuses to hide it, and a policy.json that does is refused as a whole, so the console changes nothing.
        await Assert.ThrowsAsync<InvalidOperationException>(() => EditAsync(session, FakeDirectory.ProtectedDana.Summary.Id, new AdminAttributeEdit("title", [], ["Boss"])));
        Assert.Empty(Modifies());
        Assert.Contains(new AdminPolicy { HiddenAttributes = ["mail", " AdminCount "] }.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(new object())),
            result => result.MemberNames.Contains(nameof(AdminPolicy.HiddenAttributes)));
        // pwdLastSet decides whether a change to an admin's own account would make them change a password they can't.
        Assert.Contains(new AdminPolicy { HiddenAttributes = ["pwdLastSet"] }.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(new object())),
            result => result.MemberNames.Contains(nameof(AdminPolicy.HiddenAttributes)));
    }

    [Fact]
    public async Task The_schema_is_read_once_an_hour()
    {
        var session = await SignInAsync();

        await SheetAsync(session, FakeDirectory.Ann.Summary.Id);
        await SheetAsync(session, FakeDirectory.StaffGroupId);
        Assert.Equal(1, _directory.SchemaReads);

        _time.Advance(TimeSpan.FromMinutes(61));
        await SheetAsync(await SignInAsync(), FakeDirectory.StaffGroupId);
        Assert.Equal(2, _directory.SchemaReads);
    }

    [Fact]
    public async Task Attribute_edits_apply_together_as_the_admin_and_the_audit_names_attributes_but_never_values()
    {
        var session = await SignInAsync();

        var sheet = await OkAsync<AdminAttributeSheet>(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, Id(FakeDirectory.Ann.Summary.Id),
        [
            new AdminAttributeEdit("description", ["Test account"], ["Sales lead"]),
            new AdminAttributeEdit("title", [], ["Very Secret Title"]),
            new AdminAttributeEdit("manager", [], [Id(FakeDirectory.JordanAsTarget.Summary.Id)]),
        ]));

        var ann = _directory.Object(FakeDirectory.Ann.Summary.Id);
        Assert.Equal(["Sales lead"], Values(ann, "description"));
        Assert.Equal(["Very Secret Title"], Values(ann, "title"));
        Assert.Equal([FakeDirectory.JordanAsTarget.DistinguishedName], Values(ann, "manager"));
        Assert.Equal(FakeDirectory.JordanAsTarget.Summary.Id, sheet.Attributes.Single(attribute => attribute.Name == "manager").Values[0].Link);
        Assert.Equal($"modify {FakeDirectory.Ann.Summary.Id} description,title,manager by jordan.langley", Assert.Single(Modifies()));
        var done = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7101);
        Assert.Contains("description, title, manager", done.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains("Very Secret", StringComparison.Ordinal) || record.Message.Contains("Sales lead", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("logonCount", "", "abc", AdminErrorCodes.InvalidValue)]
    [InlineData("minPwdLength", "", "12", AdminErrorCodes.NotEditable)]
    [InlineData("initials", "", "TOOLONGX", AdminErrorCodes.InvalidValue)]
    [InlineData("title", "", "bad\u0001text", AdminErrorCodes.InvalidValue)]
    [InlineData("description", "Test account", "", AdminErrorCodes.InvalidValue)]
    [InlineData("displayName", "", "Second name", AdminErrorCodes.InvalidValue)]
    [InlineData("description", "Not the current value", "x", AdminErrorCodes.ChangedMeanwhile)]
    [InlineData("objectSid", "", "S-1-5-21-1-2-3-4", AdminErrorCodes.NotEditable)]
    [InlineData("unicodePwd", "", "Pa55word!", AdminErrorCodes.NotEditable)]
    [InlineData("memberOf", "", "00000000-0000-0000-0000-000000000910", AdminErrorCodes.NotEditable)]
    [InlineData("cn", "", "Renamed", AdminErrorCodes.NotEditable)]
    [InlineData("gPLink", "", "x", AdminErrorCodes.NotEditable)]
    [InlineData("manager", "", "CN=Jordan Langley,OU=Staff,DC=example,DC=test", AdminErrorCodes.InvalidValue)]
    [InlineData("manager", "", "00000000-0000-0000-0000-000000099999", AdminErrorCodes.InvalidValue)]
    public async Task Edits_that_do_not_fit_are_refused_before_anything_is_written(string name, string remove, string add, string expected)
    {
        var session = await SignInAsync();

        var response = await EditAsync(session, FakeDirectory.Ann.Summary.Id,
            new AdminAttributeEdit(name, remove.Length == 0 ? [] : [remove], [add]));

        Assert.Equal(expected, response.ErrorCode);
        Assert.Empty(Modifies());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7102);
    }

    [Fact]
    public async Task Values_are_written_in_the_form_the_directory_stores()
    {
        var session = await SignInAsync();

        var response = await EditAsync(session, FakeDirectory.Ann.Summary.Id,
            new AdminAttributeEdit("userAccountControl", ["512"], [" 66048 "]),
            new AdminAttributeEdit("accountExpires", [], ["133000000000000000"]),
            new AdminAttributeEdit("otherMailbox", [], ["a@example.test", "b@example.test"]));

        Assert.True(response.Success, response.ErrorMessage);
        var ann = _directory.Object(FakeDirectory.Ann.Summary.Id);
        Assert.Equal(["66048"], Values(ann, "userAccountControl"));
        Assert.Equal(["a@example.test", "b@example.test"], Values(ann, "otherMailbox"));
        Assert.Equal(AdminErrorCodes.InvalidValue,
            (await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("otherMailbox", [], ["A@example.test"]))).ErrorCode);
    }

    [Fact]
    public async Task Sensitive_attributes_and_protected_accounts_need_a_recent_sign_in()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired,
            (await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("servicePrincipalName", [], ["HTTP/web.example.test"]))).ErrorCode);
        // Sign-in names need one too, as in Rename.
        var ann = _directory.Object(FakeDirectory.Ann.Summary.Id);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired,
            (await EditAsync(session, ann.Id, new AdminAttributeEdit("sAMAccountName", [ann.Text("sAMAccountName")!], ["ann.renamed"]))).ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await EditAsync(session, ann.Id,
            new AdminAttributeEdit("userPrincipalName", ann.Text("userPrincipalName") is { } upn ? [upn] : [], ["ann.renamed@example.test"]))).ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired,
            (await EditAsync(session, FakeDirectory.ProtectedDana.Summary.Id, new AdminAttributeEdit("title", [], ["Boss"]))).ErrorCode);
        Assert.True((await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("title", [], ["Engineer"]))).Success);
        Assert.Single(Modifies());
        Assert.Equal(AdminErrorCodes.SelfAction,
            (await EditAsync(await SignInAsync(), FakeDirectory.JordanAsTarget.Summary.Id, new AdminAttributeEdit("userAccountControl", ["512"], ["514"]))).ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction,
            (await EditAsync(await SignInAsync(), FakeDirectory.JordanAsTarget.Summary.Id, new AdminAttributeEdit("accountExpires", [], ["1"]))).ErrorCode);
        Assert.Single(Modifies());
    }

    [Fact]
    public async Task Critical_objects_are_shown_but_never_edited()
    {
        var session = await SignInAsync();

        var krbtgt = await SheetAsync(session, FakeDirectory.Krbtgt.Summary.Id);
        var domain = await SheetAsync(session, FakeDirectory.DomainId);

        Assert.True(krbtgt.IsCritical);
        Assert.NotNull(krbtgt.EditingNote);
        Assert.All(krbtgt.Attributes, attribute => Assert.False(attribute.IsWritable));
        Assert.True(domain.IsCritical);
        Assert.Contains(domain.Attributes, attribute => attribute is { Name: "maxPwdAge", Format: AdminAttributeFormat.Interval });
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await EditAsync(session, FakeDirectory.Krbtgt.Summary.Id, new AdminAttributeEdit("description", [], ["x"]))).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await EditAsync(session, FakeDirectory.AdminSdHolderId, new AdminAttributeEdit("description", [], ["x"]))).ErrorCode);
        Assert.Empty(Modifies());
    }

    [Fact]
    public async Task Policy_can_turn_editing_off_or_make_attributes_read_only_and_ad_permissions_still_apply()
    {
        _policy["Admin:ReadOnlyAttributes:0"] = "title";
        _directory.Object(FakeDirectory.Ann.Summary.Id).DenyWrite.Add("department");
        var session = await SignInAsync();

        var sheet = await SheetAsync(session, FakeDirectory.Ann.Summary.Id);
        Assert.Equal("Read-only in the broker policy.", sheet.Attributes.Single(attribute => attribute.Name == "title").ReadOnlyReason);
        Assert.Equal("Active Directory doesn't let you change it.", sheet.Attributes.Single(attribute => attribute.Name == "department").ReadOnlyReason);
        Assert.Equal(AdminErrorCodes.NotEditable, (await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("title", [], ["x"]))).ErrorCode);

        _policy["Admin:AllowAttributeEditing"] = "false";
        _broker = null;
        session = await SignInAsync();
        Assert.NotNull((await SheetAsync(session, FakeDirectory.Ann.Summary.Id)).EditingNote);
        Assert.Equal(AdminErrorCodes.EditingDisabled, (await EditAsync(session, FakeDirectory.Ann.Summary.Id, new AdminAttributeEdit("company", [], ["x"]))).ErrorCode);
        Assert.Empty(Modifies());
    }

    [Theory]
    [InlineData(-2147483646L, new[] { "ACCOUNT_GROUP", "SECURITY_ENABLED" })]
    [InlineData(0x8L, new[] { "UNIVERSAL_GROUP" })]
    [InlineData(-2147483643L, new[] { "BUILTIN_LOCAL_GROUP", "RESOURCE_GROUP", "SECURITY_ENABLED" })]
    public void Group_types_decode_from_their_signed_form(long value, string[] expected)
    {
        Assert.Equal(expected, DirectoryFlags.Describe("groupType", value));
        Assert.Equal(-2147483640L, DirectoryFlags.Combine(0x8, [(0x80000000, true)]));
        Assert.Equal(0x8L, DirectoryFlags.Combine(-2147483640L, [(0x80000000, false)]));
        Assert.Equal(["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD", "0x8000000000"], DirectoryFlags.Describe("userAccountControl", 0x8000010200));
        Assert.Equal(["SAM_MACHINE_ACCOUNT"], DirectoryFlags.Describe("sAMAccountType", 805306369));
    }

    [Theory]
    [InlineData("<GUID=00000000-0000-0000-0000-000000000910>;<SID=S-1-5-21-1-2-3-4>;CN=Smith\\, Ann,OU=Staff,DC=example,DC=test", true, "Smith, Ann")]
    [InlineData("<GUID=00000000000000000000000000000000>;CN=Hex,DC=example,DC=test", true, "Hex")]
    [InlineData("CN=Plain,DC=example,DC=test", false, "Plain")]
    public void Extended_dns_give_the_guid_the_dn_and_the_name(string value, bool hasGuid, string name)
    {
        var link = AdminObjectText.ParseLink(value);

        Assert.Equal(hasGuid, link.Id is not null);
        Assert.Equal(name, link.Name);
        Assert.StartsWith("CN=", link.DistinguishedName, StringComparison.Ordinal);
        Assert.EndsWith("DC=example,DC=test", link.DistinguishedName, StringComparison.Ordinal);
    }

    [Fact]
    public void Sids_decode_and_guid_filters_use_ldap_byte_order()
    {
        Assert.Equal("S-1-5-21-100-200-300-1105",
            AdminObjectText.SidText([1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 100, 0, 0, 0, 200, 0, 0, 0, 44, 1, 0, 0, 81, 4, 0, 0]));
        Assert.Null(AdminObjectText.SidText([1, 5, 0]));
        Assert.Equal(@"(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff)",
            AdminObjectText.GuidFilter([Guid.Parse("00112233-4455-6677-8899-aabbccddeeff")]));
    }

    [Fact]
    public void Allowed_attributes_follow_superclasses_and_auxiliary_classes()
    {
        var (allowed, required) = FakeDirectory.Schema.AllowedFor(["top", "person", "organizationalPerson", "user", "computer"]);

        Assert.Contains("dNSHostName", allowed);
        Assert.Contains("title", allowed);
        Assert.Contains("thumbnailPhoto", allowed);
        Assert.Contains("objectSid", required);
        Assert.Contains("objectClass", required);
        Assert.DoesNotContain("groupType", allowed);
    }
}
