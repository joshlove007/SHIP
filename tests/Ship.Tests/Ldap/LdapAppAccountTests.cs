using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Ldap;
using Ship.Tests.Broker;

namespace Ship.Tests.Ldap;

/// <summary>
/// App accounts over LDAP, which is how both direct LDAP mode and the Linux broker reach the directory: recorded in their
/// policy.json by objectGUID (entryUUID) and refused at sign-in.
/// </summary>
public class LdapAppAccountTests
{
    private const string Apps = $"OU=SHIP Apps,{FakeLdapServer.BaseDn}";
    private const string Readers = $"CN=SHIP App Readers,{Apps}";

    private static (FakeLdapServer Server, string App) Sample(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        server.Add(Apps, ("objectClass", ["organizationalUnit"]), ("ou", ["SHIP Apps"]));
        var app = server.IsAd ? $"CN=App Jellyfin,{Apps}" : $"uid=app-jellyfin,{Apps}";
        server.AddUser("app-jellyfin", "App Jellyfin", app, LdapBroker.Password, 1210, "app@example.test");
        // Jane was added to the group by hand, from outside the OU.
        server.AddGroup("SHIP App Readers", Readers, 1310, LdapBroker.Jane(server));
        return (server, app);
    }

    private static async Task<string?> SignInErrorAsync(LdapBroker broker, string username) =>
        (await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, LdapBroker.Password, TestBroker.PortalSession))).ErrorCode;

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.Samba)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Accounts_in_the_recorded_OU_or_group_cant_sign_in(DirectoryFlavor flavor)
    {
        var (server, _) = Sample(flavor);
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["AppAccounts:Ou"] = server.IdOf(Apps).ToString("D"),
            ["AppAccounts:Group"] = server.IdOf(Readers).ToString("D"),
        });

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, await SignInErrorAsync(broker, "app-jellyfin"));
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, await SignInErrorAsync(broker, "jane.doe"));
        Assert.Null(await SignInErrorAsync(broker, "ann.other"));
    }

    [Theory]
    [InlineData(DirectoryFlavor.Samba)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task With_nothing_recorded_the_names_refuse_nobody(DirectoryFlavor flavor)
    {
        var broker = LdapBroker.Create(Sample(flavor).Server);

        Assert.Null(await SignInErrorAsync(broker, "app-jellyfin"));
        Assert.Null(await SignInErrorAsync(broker, "jane.doe"));
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.Samba)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task App_accounts_with_no_record_are_reported(DirectoryFlavor flavor)
    {
        var ct = TestContext.Current.CancellationToken;

        var found = await LdapBroker.Create(Sample(flavor).Server).Service<AppAccountRegistrar>().ReportAsync(ct);
        var none = await LdapBroker.Create(LdapBroker.Sample(flavor)).Service<AppAccountRegistrar>().ReportAsync(ct);

        Assert.True(found!.Unrecorded);
        Assert.False(none!.Unrecorded);
    }

    [Theory]
    [InlineData(DirectoryFlavor.Samba)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task What_SHIP_creates_is_saved_to_the_policy_file_and_enforced_and_joins_are_guarded(DirectoryFlavor flavor)
    {
        var (server, app) = Sample(flavor);
        var file = new InMemoryPolicyFile($$"""{ "Admin": { "Group": "{{LdapBroker.AdminGroup}}" } }""");
        var broker = LdapBroker.Create(server, policyFile: file);
        var registrar = broker.Service<AppAccountRegistrar>();
        var ct = TestContext.Current.CancellationToken;
        var (ou, group) = (server.IdOf(Apps), server.IdOf(Readers));

        Assert.True(await registrar.RecordCreatedAsync(AdminNewObjectKind.OrganizationalUnit, "SHIP Apps", FakeLdapServer.BaseDn, ou, ct));
        Assert.True(await registrar.RecordCreatedAsync(AdminNewObjectKind.Group, "SHIP App Readers", Apps, group, ct));

        Assert.Equal(new AppAccountObjects(ou, group), await registrar.CurrentAsync(ct));
        Assert.Contains(ou.ToString("D"), file.Read(), StringComparison.Ordinal);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, await SignInErrorAsync(broker, "app-jellyfin"));
        var guard = broker.Service<AppAccountGuard>();
        Assert.True(guard.IsRecorded(ou));
        Assert.Null(await guard.JoinProblemAsync(group, app, ct));
        Assert.Equal(AppAccounts.OutsideJoinMessage, await guard.JoinProblemAsync(group, LdapBroker.Ann(server), ct));
    }
}
