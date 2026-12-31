using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Channel;
using Ship.Ldap;
using Ship.Tests.Broker;

namespace Ship.Tests.Ldap;

/// <summary>
/// Creating objects through the LDAP directory (the Linux broker), with the broker calls "Connect an app" and Quick groups make,
/// in the order they make them.
/// </summary>
public class LdapCreateTests
{
    private const string Apps = $"OU=SHIP Apps,{FakeLdapServer.BaseDn}";
    private const string Groups = $"OU=Groups,{FakeLdapServer.BaseDn}";

    private static string Id(Guid id) => id.ToString("D");

    private static FakeLdapServer Server(DirectoryFlavor flavor = DirectoryFlavor.Samba)
    {
        var server = LdapBroker.Sample(flavor);
        server.Add(Apps, ("objectClass", ["top", "organizationalUnit"]), ("name", ["SHIP Apps"]), ("ou", ["SHIP Apps"]));
        server.Add(Groups, ("objectClass", ["top", "organizationalUnit"]), ("name", ["Groups"]), ("ou", ["Groups"]));
        return server;
    }

    private static LdapBroker Create(FakeLdapServer server, FakeLogCollector? logs = null, params string[] adminOus) =>
        LdapBroker.Create(
            server,
            (adminOus.Length > 0 ? adminOus : [Apps, Groups]).Select((ou, index) => ($"DirectLdap:AdminOus:{index}", ou)).ToDictionary(pair => pair.Item1, pair => (string?)pair.ou),
            logs,
            limitedObjects: true);

    private static async Task<T> OkAsync<T>(LdapBroker broker, string operation, object payload)
    {
        var response = await broker.SendAsync(operation, payload);
        Assert.True(response.Success, $"{operation}: {response.ErrorCode} {response.ErrorMessage}");
        return response.PayloadAs<T>()!;
    }

    private static Task<AdminObjectList> ChildrenAsync(LdapBroker broker, SessionRequest session, string? parent, bool containersOnly, string query) =>
        OkAsync<AdminObjectList>(broker, AdminObjectOperations.Children, new AdminChildrenRequest(session, parent, containersOnly, Query: query));

    private static AdminCreateRequest User(SessionRequest session, Guid parent, string sam, string suffix, bool mustChange, params string[] memberOf) =>
        new(session, AdminNewObjectKind.User, Id(parent), $"App: {sam}", Description: "Made by a test.",
            User: new AdminNewUser("App", null, sam, $"App: {sam}", sam, suffix, sam, null, "Long-enough-Passw0rd!", mustChange, PasswordNeverExpires: !mustChange, Disabled: false),
            MemberOf: memberOf);

    [Theory]
    [InlineData(DirectoryFlavor.Samba)]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    public async Task Connect_an_app_makes_the_group_and_the_account_in_the_SHIP_Apps_OU(DirectoryFlavor flavor)
    {
        var server = Server(flavor);
        var broker = Create(server);
        var session = await broker.SignInAsync();

        var domain = await ChildrenAsync(broker, session, null, containersOnly: true, "SHIP Apps");
        var ou = Assert.Single(domain.Items, item => item.Kind == AdminObjectKind.OrganizationalUnit && item.Name == "SHIP Apps");
        var before = await ChildrenAsync(broker, session, Id(ou.Id), containersOnly: false, "SHIP App Readers");
        var group = await OkAsync<AdminCreateResult>(broker, AdminCreateOperations.Create, new AdminCreateRequest(
            session, AdminNewObjectKind.Group, Id(ou.Id), "SHIP App Readers", Description: "Read-only app accounts.",
            Group: new AdminNewGroup("ship-app-readers", AdminNewGroupScope.Global, true)));
        var options = await OkAsync<AdminCreateOptions>(broker, AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.User, Id(ou.Id)));
        var user = await OkAsync<AdminCreateResult>(broker, AdminCreateOperations.Create,
            User(session, ou.Id, "app-jellyfin", options.UpnSuffixes[0], mustChange: false, Id(group.Created.Id)));

        Assert.Empty(before.Items);
        Assert.Null(options.ParentProblem);
        Assert.True(Assert.Single(user.Groups).Done);
        var account = server[$"CN=App: app-jellyfin,{Apps}"];
        Assert.Equal("app-jellyfin", account.Text("sAMAccountName"));
        Assert.Equal("66048", account.Text("userAccountControl")); // A normal account, enabled, whose password never expires.
        Assert.Contains($"CN=App: app-jellyfin,{Apps}", server[$"CN=SHIP App Readers,{Apps}"].Texts("member"));
    }

    [Fact]
    public async Task Quick_groups_finds_nothing_then_makes_the_group_in_the_Groups_OU()
    {
        var server = Server();
        var broker = Create(server);
        var session = await broker.SignInAsync();

        var found = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Search,
            new AdminObjectSearchRequest(session, "HomePort Users", AdminObjectFilter.Group, PageSize: 50));
        var domain = await ChildrenAsync(broker, session, null, containersOnly: true, "Groups");
        var parent = Assert.Single(domain.Items, item => item.Kind == AdminObjectKind.OrganizationalUnit && item.Name == "Groups");
        await OkAsync<AdminCreateResult>(broker, AdminCreateOperations.Create, new AdminCreateRequest(
            session, AdminNewObjectKind.Group, Id(parent.Id), "HomePort Users", Group: new AdminNewGroup("HomePort Users", AdminNewGroupScope.Global, true)));
        var after = await OkAsync<AdminObjectList>(broker, AdminObjectOperations.Search,
            new AdminObjectSearchRequest(session, "HomePort Users", AdminObjectFilter.Group, PageSize: 50));

        Assert.Empty(found.Items);
        Assert.Equal("HomePort Users", Assert.Single(after.Items).Name);
        Assert.Equal("-2147483646", server[$"CN=HomePort Users,{Groups}"].Text("groupType"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_user_who_must_change_their_password_is_made_only_when_they_may_change_it(bool may)
    {
        var server = Server();
        if (!may)
        {
            // A descriptor with an empty permission list: nobody, the user included, may change the password.
            server.Dacls[Ship.Core.Directory.LdapDn.Normalize($"CN=App: pat,{Apps}")] =
                [1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 4, 0, 8, 0, 0, 0, 0, 0];
        }

        var broker = Create(server);
        var session = await broker.SignInAsync();
        var ou = Assert.Single((await ChildrenAsync(broker, session, null, containersOnly: true, "SHIP Apps")).Items);
        var options = await OkAsync<AdminCreateOptions>(broker, AdminCreateOperations.Options, new AdminCreateOptionsRequest(session, AdminNewObjectKind.User, Id(ou.Id)));

        var response = await broker.SendAsync(AdminCreateOperations.Create, User(session, ou.Id, "pat", options.UpnSuffixes[0], mustChange: true));

        Assert.Equal(may, response.Success);
        Assert.Equal(may, server.Exists($"CN=App: pat,{Apps}"));
        if (may)
        {
            Assert.Equal("0", server[$"CN=App: pat,{Apps}"].Text("pwdLastSet"));
        }
    }

    [Fact]
    public async Task An_OU_is_made_without_protection_and_the_admin_is_told()
    {
        var server = Server();
        var broker = Create(server);
        var session = await broker.SignInAsync();
        var parent = Assert.Single((await ChildrenAsync(broker, session, null, containersOnly: true, "Groups")).Items);

        var created = await OkAsync<AdminCreateResult>(broker, AdminCreateOperations.Create,
            new AdminCreateRequest(session, AdminNewObjectKind.OrganizationalUnit, Id(parent.Id), "Family", Ou: new AdminNewOu()));

        Assert.Contains(created.Notes, note => note.Contains("isn't protected from accidental deletion", StringComparison.Ordinal));
        Assert.True(server.Exists($"OU=Family,{Groups}"));
    }

    [Fact]
    public async Task Nothing_is_made_outside_AdminOus_or_over_a_name_already_taken()
    {
        var server = Server();
        var logs = new FakeLogCollector();
        var broker = Create(server, logs, Groups);
        var session = await broker.SignInAsync();
        var apps = Assert.Single((await ChildrenAsync(broker, session, null, containersOnly: true, "SHIP Apps")).Items);
        var groups = Assert.Single((await ChildrenAsync(broker, session, null, containersOnly: true, "Groups")).Items);

        var outside = await broker.SendAsync(AdminCreateOperations.Create,
            new AdminCreateRequest(session, AdminNewObjectKind.Group, Id(apps.Id), "Family", Group: new AdminNewGroup("family", AdminNewGroupScope.Global, true)));
        var taken = await broker.SendAsync(AdminCreateOperations.Create,
            new AdminCreateRequest(session, AdminNewObjectKind.Group, Id(groups.Id), "Family", Group: new AdminNewGroup("jane.doe", AdminNewGroupScope.Global, true)));

        Assert.False(outside.Success);
        Assert.Equal(AdminCreateErrorCodes.NameTaken, taken.ErrorCode);
        Assert.False(server.Exists($"CN=Family,{Apps}"));
        Assert.False(server.Exists($"CN=Family,{Groups}"));
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3207);
    }
}
