using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Ldap;
using Ship.Tests.Broker;

namespace Ship.Tests.Ldap;

/// <summary>
/// The admin console's group and OU work through the LDAP directory (the Linux broker): browsing and reading as the service
/// account, and changing group membership only where DirectLdap:AdminOus allows it.
/// </summary>
public class LdapObjectsTests
{
    private static string Id(Guid id) => id.ToString("D");

    private static LdapBroker Create(FakeLdapServer server, FakeLogCollector? logs = null, params string[] adminOus) =>
        LdapBroker.Create(server, adminOus.Select((ou, index) => ($"DirectLdap:AdminOus:{index}", ou)).ToDictionary(pair => pair.Item1, pair => (string?)pair.ou), logs, limitedObjects: true);

    private static async Task<T> OkAsync<T>(LdapBroker broker, string operation, object payload)
    {
        var response = await broker.SendAsync(operation, payload);
        Assert.True(response.Success, $"{operation}: {response.ErrorCode} {response.ErrorMessage}");
        return response.PayloadAs<T>()!;
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory, true)]
    [InlineData(DirectoryFlavor.Samba, true)]
    [InlineData(DirectoryFlavor.OpenLdap, false)]
    public async Task Active_Directory_and_Samba_offer_the_limited_console_and_OpenLDAP_offers_none_of_it(DirectoryFlavor flavor, bool limited)
    {
        var broker = Create(LdapBroker.Sample(flavor));
        var session = await broker.SignInAsync();

        var capabilities = (await broker.SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        var attributes = await broker.SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(session, Id(Guid.NewGuid())));

        Assert.False(capabilities.DirectoryObjects);
        Assert.Equal(limited, capabilities.ObjectsLimited);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, attributes.ErrorCode);
    }

    [Fact]
    public async Task The_tree_lists_the_OUs_and_a_group_shows_who_is_in_it_with_links()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var broker = Create(server);
        var session = await broker.SignInAsync();

        var root = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: true));
        var staff = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: false, Query: "Staff"));
        var group = await OkAsync<AdminObjectDetails>(broker, AdminObjectOperations.Get, new AdminObjectRequest(session, Id(server.IdOf($"CN={LdapBroker.AdminGroup},{LdapBroker.Other}"))));
        var members = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Members, new AdminMembersRequest(session, Id(group.Summary.Id)));

        Assert.Contains(root.Items, item => item.Kind == AdminObjectKind.OrganizationalUnit && item.Name == "Staff");
        Assert.Contains(root.Items, item => item.Kind == AdminObjectKind.OrganizationalUnit && item.Name == "Other");
        Assert.Contains(staff.Items, item => item.Name == "Staff");
        Assert.Equal(AdminObjectKind.Group, group.Summary.Kind);
        Assert.Equal(LdapBroker.AdminGroup, group.Summary.Name);
        var jordan = Assert.Single(members.Items);
        Assert.Equal(AdminObjectKind.User, jordan.Kind);
        Assert.Equal(server.IdOf(LdapBroker.Jordan(server)), jordan.Id);
    }

    [Fact]
    public async Task A_search_finds_groups_by_name_and_the_service_account_is_never_in_the_results()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var broker = Create(server);
        var session = await broker.SignInAsync();

        var groups = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "Admins", AdminObjectFilter.Group));
        var service = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Search, new AdminObjectSearchRequest(session, "svc-ship", AdminObjectFilter.Any));

        Assert.Equal(LdapBroker.AdminGroup, Assert.Single(groups.Items).Name);
        Assert.Empty(service.Items);
    }

    [Fact]
    public async Task Membership_changes_inside_AdminOus_are_made_with_the_service_account_and_read_back()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var broker = Create(server, null, LdapBroker.Other);
        var session = await broker.SignInAsync();
        var group = Id(server.IdOf($"CN={LdapBroker.AdminGroup},{LdapBroker.Other}"));
        var jane = Id(server.IdOf(LdapBroker.Jane(server)));

        var added = await OkAsync<AdminMembershipChangeResult>(broker, AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [group], [jane], Add: true));
        var members = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Members, new AdminMembersRequest(session, group));
        var removed = await OkAsync<AdminMembershipChangeResult>(broker, AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [group], [jane], Add: false));
        var after = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Members, new AdminMembersRequest(session, group));

        Assert.All(added.Groups, outcome => Assert.True(outcome.Done, outcome.ErrorMessage));
        Assert.Equal(2, members.Items.Count);
        Assert.All(removed.Groups, outcome => Assert.True(outcome.Done, outcome.ErrorMessage));
        Assert.Equal(LdapBroker.Jordan(server), server[$"CN={LdapBroker.AdminGroup},{LdapBroker.Other}"].Texts("member").Single());
        Assert.Single(after.Items);
    }

    [Fact]
    public async Task A_group_outside_AdminOus_is_read_but_never_changed()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var logs = new FakeLogCollector();
        var broker = Create(server, logs, LdapBroker.Staff);
        var session = await broker.SignInAsync();
        var group = Id(server.IdOf($"CN={LdapBroker.AdminGroup},{LdapBroker.Other}"));
        var jane = Id(server.IdOf(LdapBroker.Jane(server)));

        var read = await broker.SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, group));
        var added = await broker.SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session, [group], [jane], Add: true));

        Assert.True(read.Success, read.ErrorMessage);
        Assert.False(added.Success && added.PayloadAs<AdminMembershipChangeResult>()!.Groups.All(outcome => outcome.Done));
        Assert.DoesNotContain(server.Changes, change => change.Contains("member", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3207);
    }

    [Fact]
    public async Task Nothing_but_membership_can_be_changed_through_the_object_directory()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var broker = Create(server, null, LdapBroker.Other, LdapBroker.Staff);
        var admin = (await broker.Directory.FindByLoginAsync("jordan.langley", TestContext.Current.CancellationToken))!;
        var group = server.IdOf($"CN={LdapBroker.AdminGroup},{LdapBroker.Other}");
        var user = server.IdOf(LdapBroker.Jane(server));
        var service = server.IdOf(server.ServiceDn);
        var description = new AdminModification("description", [], ["changed"u8.ToArray()], Replace: true);
        var directory = broker.Directory;
        var ct = TestContext.Current.CancellationToken;

        var onGroup = await directory.ModifyAsync(admin, group, [description], permissive: false, ct);
        var replaced = await directory.ModifyAsync(admin, group, [new AdminModification("member", [], [], Replace: true)], permissive: false, ct);
        var onUser = await directory.ModifyAsync(admin, user, [description], permissive: false, ct);
        var onService = await directory.ModifyAsync(admin, service, [new AdminModification("member", [], [], Replace: true)], permissive: false, ct);
        var nothing = await directory.ModifyAsync(admin, group, [], permissive: false, ct);
        var missing = await directory.ModifyAsync(admin, Guid.NewGuid(), [new AdminModification("member", [], [], Replace: true)], permissive: false, ct);

        Assert.Equal(AdminChangeOutcome.AccessDenied, onGroup);
        Assert.Equal(AdminChangeOutcome.AccessDenied, replaced);
        Assert.Equal(AdminChangeOutcome.AccessDenied, onUser);
        Assert.Equal(AdminChangeOutcome.AccessDenied, onService);
        Assert.Equal(AdminChangeOutcome.AccessDenied, nothing);
        Assert.Equal(AdminChangeOutcome.NotFound, missing);
        Assert.Empty(server.Changes);
    }

    [Theory]
    [InlineData("protected")]
    [InlineData("nested-in-protected")]
    [InlineData("nested-in-adminCount")]
    [InlineData("protected-missing")]
    public async Task A_group_that_leads_to_a_protected_group_keeps_its_members(string setup)
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var dn = $"CN=Helpers,{LdapBroker.Staff}";
        server.AddGroup("Helpers", dn, 1400);
        var settings = new Dictionary<string, string?> { ["DirectLdap:AdminOus:0"] = LdapBroker.Staff };
        if (setup == "protected")
        {
            settings["DirectLdap:ProtectedGroups:0"] = "Helpers";
        }
        else if (setup == "protected-missing")
        {
            settings["DirectLdap:ProtectedGroups:0"] = "No Such Group";
        }
        else
        {
            server.AddGroup("Middle", $"CN=Middle,{LdapBroker.Other}", 1401, dn);
            var top = server.AddGroup("Top", $"CN=Top,{LdapBroker.Other}", 1402, $"CN=Middle,{LdapBroker.Other}");
            if (setup == "nested-in-protected")
            {
                settings["DirectLdap:ProtectedGroups:0"] = "Top";
            }
            else
            {
                top.Set("adminCount", "1");
            }
        }

        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, settings, logs, limitedObjects: true);
        var session = await broker.SignInAsync();

        var added = await OkAsync<AdminMembershipChangeResult>(broker, AdminObjectOperations.ChangeMembership,
            new AdminMembershipChangeRequest(session, [Id(server.IdOf(dn))], [Id(server.IdOf(LdapBroker.Jane(server)))], Add: true));

        Assert.False(Assert.Single(added.Groups).Done);
        Assert.Empty(server.Changes);
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3222);
        // Reading the group says so too, so a page doesn't offer the change.
        var read = await OkAsync<AdminObjectDetails>(broker, AdminObjectOperations.Get, new AdminObjectRequest(session, Id(server.IdOf(dn))));
        Assert.True(read.Group!.MembersLocked);
    }

    [Fact]
    public async Task The_portals_direct_LDAP_mode_offers_none_of_it()
    {
        var broker = LdapBroker.Create(LdapBroker.Sample(DirectoryFlavor.Samba));
        var session = await broker.SignInAsync();

        var capabilities = (await broker.SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        var children = await broker.SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(session, null, ContainersOnly: true));

        Assert.False(capabilities.ObjectsLimited);
        Assert.Equal(AdminErrorCodes.ObjectsUnavailable, children.ErrorCode);
    }

    [Fact]
    public async Task The_schema_is_read_for_checking_templates()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var schema = $"CN=Schema,CN=Configuration,{FakeLdapServer.BaseDn}";
        server.Add($"CN=Configuration,{FakeLdapServer.BaseDn}");
        server.Add(schema);
        server.Add($"CN=User,{schema}", ("objectClass", ["classSchema"]), ("lDAPDisplayName", ["user"]), ("subClassOf", ["top"]), ("mayContain", ["description"]));
        server.Add($"CN=Description,{schema}", ("objectClass", ["attributeSchema"]), ("lDAPDisplayName", ["description"]),
            ("attributeSyntax", ["2.5.5.12"]), ("oMSyntax", ["64"]), ("isSingleValued", ["TRUE"]), ("rangeUpper", ["1024"]));
        var broker = Create(server);
        var admin = (await broker.Directory.FindByLoginAsync("jordan.langley", TestContext.Current.CancellationToken))!;

        var read = await broker.Directory.ReadSchemaAsync(admin, TestContext.Current.CancellationToken);

        Assert.Equal(1, read.ClassCount);
        Assert.Contains("description", read.AllowedFor(["user"]).Allowed);
        Assert.Equal(1024, read.Attribute("description")!.RangeUpper);
        Assert.True(read.Attribute("description")!.IsSingleValued);
    }

    [Fact]
    public void A_member_list_the_server_sends_in_ranges_is_marked_cut_short()
    {
        var entry = new Ship.Ldap.Client.LdapEntry("CN=Big,DC=example,DC=test", new Dictionary<string, IReadOnlyList<byte[]>>
        {
            ["member;range=0-1499"] = [System.Text.Encoding.UTF8.GetBytes("CN=A,DC=example,DC=test")],
            // Active Directory also returns the attribute itself, empty.
            ["member"] = [],
            ["description"] = [System.Text.Encoding.UTF8.GetBytes("text")],
        });

        var converted = Ship.Ldap.Directory.LdapDirectory.ToAdminEntry(entry, 100);

        Assert.True(converted.IsTruncated("member"));
        Assert.Single(converted.Raw("member"));
        Assert.False(converted.IsTruncated("description"));
    }

    [Fact]
    public void Values_beyond_what_the_console_reads_are_cut_off_and_marked()
    {
        var values = Enumerable.Range(0, 5).Select(i => System.Text.Encoding.UTF8.GetBytes($"CN={i},DC=example,DC=test")).ToList();
        var entry = new Ship.Ldap.Client.LdapEntry("CN=Big,DC=example,DC=test", new Dictionary<string, IReadOnlyList<byte[]>> { ["member"] = values });

        var converted = Ship.Ldap.Directory.LdapDirectory.ToAdminEntry(entry, 3);

        Assert.True(converted.IsTruncated("member"));
        Assert.Equal(3, converted.Raw("member").Count);
    }
}
