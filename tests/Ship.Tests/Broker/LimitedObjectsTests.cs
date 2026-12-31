using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Channel;
using Ship.Portal.Components.Admin;

namespace Ship.Tests.Broker;

/// <summary>
/// A directory connection that offers the group and account work but not the whole object console (the Linux broker, which works
/// through one service account): looking around, group membership and creating objects work; everything else is refused.
/// </summary>
public class LimitedObjectsTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new() { ObjectsAvailable = false, ObjectsLimited = true };
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private static string Id(Guid id) => id.ToString("D");

    [Fact]
    public async Task Capabilities_say_the_objects_are_limited_not_offered()
    {
        var session = await Broker.SignInAsync(_time);

        var response = await SendAsync(AdminOperations.Capabilities, session);

        var capabilities = response.PayloadAs<AdminCapabilities>()!;
        Assert.True(capabilities.IsAdmin);
        Assert.False(capabilities.DirectoryObjects);
        Assert.True(capabilities.ObjectsLimited);
    }

    [Fact]
    public async Task Where_all_objects_are_offered_or_none_the_limit_is_not_reported()
    {
        _directory.ObjectsLimited = false;
        var none = (await SendAsync(AdminOperations.Capabilities, await Broker.SignInAsync(_time))).PayloadAs<AdminCapabilities>()!;
        _directory.ObjectsAvailable = true;
        _directory.ObjectsLimited = true;
        var all = (await SendAsync(AdminOperations.Capabilities, await Broker.SignInAsync(_time))).PayloadAs<AdminCapabilities>()!;

        Assert.False(none.DirectoryObjects);
        Assert.False(none.ObjectsLimited);
        Assert.True(all.DirectoryObjects);
        Assert.False(all.ObjectsLimited);
    }

    [Fact]
    public async Task Looking_around_and_group_membership_work()
    {
        var session = await Broker.SignInAsync(_time);
        var staff = Id(FakeDirectory.StaffGroupId);

        var children = await SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: true));
        var search = await SendAsync(AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "Staff", AdminObjectFilter.Group));
        var group = await SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, staff));
        var members = await SendAsync(AdminObjectOperations.Members, new AdminMembersRequest(session, staff));

        Assert.True(children.Success, children.ErrorMessage);
        Assert.True(search.Success, search.ErrorMessage);
        Assert.True(group.Success, group.ErrorMessage);
        Assert.True(members.Success, members.ErrorMessage);
    }

    [Fact]
    public async Task Creating_a_group_works_and_goes_through_the_directory()
    {
        var session = await Broker.SignInAsync(_time);
        var request = new AdminCreateRequest(
            session, AdminNewObjectKind.Group, Id(FakeDirectory.GroupsOuId), "Movie Night", Group: new AdminNewGroup("Movie Night", AdminNewGroupScope.Global, true));

        var options = await SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.Group, Id(FakeDirectory.GroupsOuId)));
        var created = await SendAsync(AdminCreateOperations.Create, request);

        Assert.True(options.Success, options.ErrorMessage);
        Assert.True(created.Success, created.ErrorMessage);
        Assert.Contains(_directory.CreateCalls, call => call.StartsWith("add ", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Computer_accounts_are_not_created_on_a_limited_connection()
    {
        var session = await Broker.SignInAsync(_time);
        var ou = Id(FakeDirectory.GroupsOuId);

        var refused = new[]
        {
            await SendAsync(AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.Computer, ou)),
            await SendAsync(AdminCreateOperations.CheckNames, new AdminNameCheckRequest(session, AdminNewObjectKind.Computer, ou, "PC1", "PC1")),
            await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.Computer, ou, "PC1", Computer: new AdminNewComputer("PC1"))),
        };

        Assert.All(refused, response => Assert.Equal(AdminErrorCodes.ObjectsUnavailable, response.ErrorCode));
        Assert.Empty(_directory.CreateCalls);
    }

    [Fact]
    public void The_New_menu_leaves_computers_out_on_a_limited_connection()
    {
        var limited = new AdminCapabilities(true, true, null, true, DirectoryObjects: false, ObjectsLimited: true);

        Assert.DoesNotContain(AdminNewObjectKind.Computer, AdminCreateUi.Offered(AdminCreateUi.Kinds, limited));
        Assert.Contains(AdminNewObjectKind.Group, AdminCreateUi.Offered(AdminCreateUi.Kinds, limited));
        Assert.Contains(AdminNewObjectKind.Computer, AdminCreateUi.Offered(AdminCreateUi.Kinds, null));
    }

    [Fact]
    public async Task Everything_else_the_object_console_does_is_refused_before_the_directory_is_asked()
    {
        var session = await Broker.SignInAsync(_time);
        var staff = Id(FakeDirectory.StaffGroupId);
        var computer = Id(FakeDirectory.WorkstationId);

        var refused = new[]
        {
            await SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(session, staff)),
            await SendAsync(AdminObjectOperations.SetComputerEnabled, new AdminSetEnabledRequest(session, computer, false)),
        };

        Assert.All(refused, response => Assert.Equal(AdminErrorCodes.ObjectsUnavailable, response.ErrorCode));
        Assert.Empty(_directory.RequestedAttributes);
    }

    [Fact]
    public void The_operations_a_limited_connection_offers_are_exactly_these()
    {
        string[] expected =
        [
            AdminObjectOperations.Children, AdminObjectOperations.Search, AdminObjectOperations.Get, AdminObjectOperations.Members,
            AdminObjectOperations.ChangeMembership, AdminObjectOperations.LeadsToAdmins, AdminCreateOperations.Options, AdminCreateOperations.CheckNames, AdminCreateOperations.Create,
        ];

        Assert.Equal(expected.Order(StringComparer.Ordinal), AdminObjects.LimitedOperations.Order(StringComparer.Ordinal));
    }
}
