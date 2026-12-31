using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>The bind accounts "Connect an app" makes are for apps to read the directory with: SHIP never signs one in.</summary>
public class AppAccountTests
{
    private const string AppSid = "S-1-5-21-100-200-300-3001";
    private const string AppDn = "CN=App: Jellyfin,OU=SHIP Apps,DC=example,DC=test";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time);

    private static DirectoryAccount App(string dn = AppDn, bool reader = false) =>
        new(AppSid, "app-jellyfin", "app-jellyfin@example.test", "App: Jellyfin", dn, true) { IsAppAccount = reader };

    [Theory]
    [InlineData("CN=App: Jellyfin,OU=SHIP Apps,DC=example,DC=test", true)]
    [InlineData("cn=x,ou=ship apps,dc=example,dc=test", true)]
    [InlineData("CN=x,OU=Sub,OU=SHIP Apps,DC=corp,DC=example,DC=test", true)]
    [InlineData("CN=x,OU=SHIP Apps , DC=example,DC=test", true)]
    [InlineData("CN=SHIP Apps,OU=Staff,DC=example,DC=test", false)]
    [InlineData("CN=x,OU=SHIP Apps,OU=Staff,DC=example,DC=test", false)]
    [InlineData("CN=x,OU=SHIP Apps2,DC=example,DC=test", false)]
    [InlineData("CN=x\\,OU=SHIP Apps,OU=Staff,DC=example,DC=test", false)]
    [InlineData("CN=Josh Lovelace,CN=Users,DC=example,DC=test", false)]
    [InlineData("OU=SHIP Apps,DC=example,DC=test", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void An_account_in_the_SHIP_Apps_OU_at_the_top_of_the_domain_is_an_app_account(string? dn, bool expected) =>
        Assert.Equal(expected, AppAccounts.IsInAppOu(dn));

    [Fact]
    public void Membership_of_the_readers_group_makes_an_app_account_wherever_the_account_is()
    {
        Assert.True(AppAccounts.IsMemberOfReaders(["CN=Domain Users,CN=Users,DC=example,DC=test", "CN=SHIP App Readers,OU=SHIP Apps,DC=example,DC=test"]));
        // Still refused if the group was moved, by some other tool.
        Assert.True(AppAccounts.IsMemberOfReaders(["CN=SHIP App Readers,OU=Staff,DC=example,DC=test"]));
        Assert.False(AppAccounts.IsMemberOfReaders(["CN=SHIP App Readers 2,OU=SHIP Apps,DC=example,DC=test", "CN=Domain Users,CN=Users,DC=example,DC=test"]));
        Assert.False(AppAccounts.IsMemberOfReaders([]));
        Assert.True(AppAccounts.Is(App("CN=Moved,CN=Users,DC=example,DC=test", reader: true)));
        Assert.True(AppAccounts.Is(App()));
        Assert.False(AppAccounts.Is(FakeDirectory.Josh));
    }

    [Fact]
    public void Nobody_signs_in_as_an_app_account_by_any_route_that_asks_the_shared_policy()
    {
        Assert.False(AccountPolicy.CanSignIn(App()));
        Assert.False(AccountPolicy.CanSignIn(App("CN=Moved,CN=Users,DC=example,DC=test", reader: true)));
        Assert.True(AccountPolicy.CanSignIn(FakeDirectory.Josh));
    }

    [Fact]
    public async Task The_right_password_for_an_app_account_gets_the_same_answer_as_a_wrong_one_without_trying_it()
    {
        _directory.Replace(App());

        var response = await Broker.SendAsync(_time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("app-jellyfin", FakeDirectory.Password, TestBroker.PortalSession));
        var wrong = await Broker.SendAsync(_time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest("nobody.here", FakeDirectory.Password, TestBroker.PortalSession));

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, response.ErrorCode);
        Assert.Equal(wrong.ErrorCode, response.ErrorCode);
        Assert.Equal(wrong.ErrorMessage, response.ErrorMessage);
        Assert.Equal(0, _directory.PasswordChecks);
    }

    [Fact]
    public async Task An_app_account_cannot_change_its_own_password_through_SHIP()
    {
        _directory.Replace(App());

        var response = await Broker.SendAsync(_time, BrokerOperations.ChangePassword, new PasswordChangeRequest("app-jellyfin", FakeDirectory.Password, "Another-Passw0rd-123"));

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, response.ErrorCode);
        Assert.Equal(0, _directory.PasswordChecks);
    }

    [Fact]
    public void An_app_account_has_no_password_recovery_profile()
    {
        var policy = new Ship.Broker.Core.Recovery.RecoveryPolicy { Enabled = true };
        var app = new Ship.Broker.Core.Recovery.RecoveryAccount(App(), "app@example.test", 0, []);
        var person = new Ship.Broker.Core.Recovery.RecoveryAccount(FakeDirectory.Josh, "josh@example.test", 0, []);

        Assert.Empty(Ship.Broker.Core.Recovery.RecoveryEligibility.PossibleProfiles(app, policy, new Dictionary<string, string?>()));
        Assert.NotEmpty(Ship.Broker.Core.Recovery.RecoveryEligibility.PossibleProfiles(person, policy, new Dictionary<string, string?>()));
    }

    [Fact]
    public void The_names_the_portal_uses_to_make_the_accounts_are_the_ones_the_broker_refuses()
    {
        Assert.Equal(AppAccounts.OuName, Ship.Portal.Apps.AppConnector.OuName);
        Assert.Equal(AppAccounts.GroupName, Ship.Portal.Apps.AppConnector.GroupName);
    }
}
