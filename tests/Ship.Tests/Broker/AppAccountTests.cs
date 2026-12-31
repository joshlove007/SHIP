using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.Settings;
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

    private IBrokerRequestHandler Broker =>
        _broker ??= TestBroker.Create(_directory, _time, policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });

    private static DirectoryAccount App(string dn = AppDn) =>
        new(AppSid, "app-jellyfin", "app-jellyfin@example.test", "App: Jellyfin", dn, true) { IsAppAccount = true };

    private static readonly Guid OuId = Guid.Parse("0a000000-0000-0000-0000-000000000001");
    private static readonly Guid ReadersId = Guid.Parse("0a000000-0000-0000-0000-000000000002");

    private static AppAccountRecords Records(Guid? ou, string? group) => new(BrokerPolicyDocument.FromConfiguration(new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["AppAccounts:Ou"] = ou?.ToString("D"), ["AppAccounts:Group"] = group }).Build()));

    [Fact]
    public void Only_the_recorded_OU_and_group_make_an_app_account_and_their_names_dont_matter()
    {
        var records = Records(OuId, ReadersId.ToString("D"));
        // Both renamed since they were recorded.
        var now = new Dictionary<Guid, string> { [OuId] = "OU=Apps,DC=example,DC=test", [ReadersId] = "CN=Readers,OU=Apps,DC=example,DC=test" };
        bool Is(string dn, params string[] memberOf) => records.IsAppAccount(dn, memberOf, id => now.GetValueOrDefault(id));

        Assert.True(Is("CN=App: Jellyfin,OU=Apps,DC=example,DC=test"));
        Assert.True(Is("CN=x,OU=Sub,OU=Apps,DC=example,DC=test"));
        Assert.True(Is("CN=Moved,CN=Users,DC=example,DC=test", "CN=Readers,OU=Apps,DC=example,DC=test"));
        // Look-alikes elsewhere are nothing to SHIP.
        Assert.False(Is("CN=Jordan,OU=SHIP Apps,DC=example,DC=test"));
        Assert.False(Is("CN=Jordan,OU=Apps,OU=Staff,DC=example,DC=test", "CN=SHIP App Readers,OU=Staff,DC=example,DC=test"));
    }

    [Fact]
    public void With_nothing_recorded_no_name_makes_an_app_account_and_an_unreadable_record_refuses_everyone()
    {
        Assert.False(Records(null, null).IsAppAccount(AppDn, ["CN=SHIP App Readers,OU=SHIP Apps,DC=example,DC=test"], _ => null));
        Assert.True(Records(null, "not a guid").IsAppAccount(FakeDirectory.Jordan.DistinguishedName, [], _ => null));
    }

    private async Task<Guid> CreateAsync(SessionRequest session, AdminNewObjectKind kind, Guid parent, string name, params Guid[] members)
    {
        var request = new AdminCreateRequest(session, kind, parent.ToString("D"), name,
            Group: kind == AdminNewObjectKind.Group ? new AdminNewGroup($"g{_groups++}", AdminNewGroupScope.Global, true) : null,
            Ou: kind == AdminNewObjectKind.OrganizationalUnit ? new AdminNewOu() : null,
            Members: [.. members.Select(id => id.ToString("D"))]);
        var response = await Broker.SendAsync(_time, AdminCreateOperations.Create, request);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<AdminCreateResult>()!.Created.Id;
    }

    private int _groups;

    private async Task<AppAccountObjects> RecordedAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, AppAccountOperations.Get, session)).PayloadAs<AppAccountObjects>()!;

    [Fact]
    public async Task An_OU_and_group_that_were_already_there_are_never_taken_by_their_names()
    {
        _directory.AddAppReaders();
        var session = await Broker.SignInAsync(_time);

        // Not taken, and said: nothing refuses what's in them.
        Assert.Equal(new AppAccountObjects(null, null, Unrecorded: true), await RecordedAsync(session));
    }

    [Fact]
    public async Task With_no_app_accounts_there_is_nothing_to_warn_about()
    {
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(new AppAccountObjects(null, null), await RecordedAsync(session));
    }

    [Fact]
    public async Task The_OU_and_group_are_recorded_when_SHIP_creates_them_and_only_those()
    {
        var session = await Broker.SignInAsync(_time);

        await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.StaffOuId, AppAccounts.OuName);
        await CreateAsync(session, AdminNewObjectKind.Group, FakeDirectory.GroupsOuId, AppAccounts.GroupName);
        Assert.Equal(new AppAccountObjects(null, null, Unrecorded: true), await RecordedAsync(session));

        var ou = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);
        var group = await CreateAsync(session, AdminNewObjectKind.Group, ou, AppAccounts.GroupName);
        Assert.Equal(new AppAccountObjects(ou, group), await RecordedAsync(session));

        // A rename outside SHIP changes nothing.
        _directory.Object(ou).DistinguishedName = "OU=Apps,DC=example,DC=test";
        Assert.Equal(new AppAccountObjects(ou, group), await RecordedAsync(session));
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_making_or_resetting_an_app_account_still_needs_one()
    {
        _broker = TestBroker.Create(_directory, _time, policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:RequireFreshSignIn"] = "false" });
        var session = await Broker.SignInAsync(_time);
        var ou = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);
        var group = await CreateAsync(session, AdminNewObjectKind.Group, ou, AppAccounts.GroupName);
        var ann = FakeDirectory.Ann.Summary;
        _directory.Replace(new DirectoryAccount(ann.Sid, ann.SamAccountName, ann.UserPrincipalName, ann.DisplayName, "CN=Ann Example,OU=SHIP Apps,DC=example,DC=test", true) { IsAppAccount = true });
        _time.Advance(TimeSpan.FromHours(2));

        Task<BrokerResponse> Create(Guid parent, string name, AdminNewObjectKind kind, params Guid[] memberOf) =>
            Broker.SendAsync(_time, AdminCreateOperations.Create, new AdminCreateRequest(session, kind, parent.ToString("D"), name,
                Group: kind == AdminNewObjectKind.Group ? new AdminNewGroup($"g{_groups++}", AdminNewGroupScope.Global, true) : null,
                Ou: kind == AdminNewObjectKind.OrganizationalUnit ? new AdminNewOu() : null,
                User: kind == AdminNewObjectKind.User ? new AdminNewUser("App", null, "Gitea", name, "app-gitea", "example.test", "app-gitea", null, "Sup3r-Secret-Pass!", false, true, false) : null,
                MemberOf: [.. memberOf.Select(id => id.ToString("D"))]));

        var inTheOu = await Create(ou, "Another", AdminNewObjectKind.Group);
        var account = await Create(FakeDirectory.StaffOuId, "App: Gitea", AdminNewObjectKind.User, group);
        var reset = await Broker.SendAsync(_time, AdminOperations.ResetPassword, new AdminPasswordResetRequest(session, ann.Id.ToString("D"), "Sup3r-Secret-Pass!", false, Unlock: false));
        var elsewhere = await Create(FakeDirectory.GroupsOuId, "Ordinary", AdminNewObjectKind.Group);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, inTheOu.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, account.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
        Assert.True(elsewhere.Success, elsewhere.ErrorMessage);

        // The first step of Connect an app, where there's no OU yet.
        _directory.Delete(group);
        _directory.Delete(ou);
        var first = await Create(FakeDirectory.DomainId, AppAccounts.OuName, AdminNewObjectKind.OrganizationalUnit);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, first.ErrorCode);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_moving_into_or_out_of_the_app_OU_still_needs_one()
    {
        _broker = TestBroker.Create(_directory, _time, policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:RequireFreshSignIn"] = "false" });
        var session = await Broker.SignInAsync(_time);
        var ou = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);
        var sub = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, ou, "Media");
        _time.Advance(TimeSpan.FromHours(2));
        var ann = FakeDirectory.Ann.Summary.Id;

        Task<BrokerResponse> Move(Guid target, Guid to) =>
            Broker.SendAsync(_time, AdminLifecycleOperations.Move, new AdminMoveRequest(session, [target.ToString("D")], to.ToString("D")));
        Task<BrokerResponse> PreviewMoveAsync(Guid target, Guid to) =>
            Broker.SendAsync(_time, AdminQueryOperations.BulkPreview,
                new AdminBulkPreviewRequest(session, AdminBulkAction.Move, [target.ToString("D")], Container: to.ToString("D")));

        foreach (var (target, to) in new[] { (ann, ou), (ann, sub), (sub, FakeDirectory.StaffOuId) })
        {
            Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await Move(target, to)).ErrorCode);
            // Bulk actions take accounts and groups, not OUs.
            if (target == ann)
            {
                Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await PreviewMoveAsync(target, to)).ErrorCode);
            }
        }

        var elsewhere = await Move(ann, FakeDirectory.GroupsOuId);
        Assert.True(Assert.Single(elsewhere.PayloadAs<AdminLifecycleResult>()!.Objects).Done);
        var fresh = await Broker.SignInAsync(_time);
        var moved = await Broker.SendAsync(_time, AdminLifecycleOperations.Move, new AdminMoveRequest(fresh, [ann.ToString("D")], ou.ToString("D")));
        Assert.True(Assert.Single(moved.PayloadAs<AdminLifecycleResult>()!.Objects).Done);
    }

    [Fact]
    public async Task A_group_created_with_members_is_not_recorded()
    {
        var session = await Broker.SignInAsync(_time);
        var ou = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);

        await CreateAsync(session, AdminNewObjectKind.Group, ou, AppAccounts.GroupName, FakeDirectory.Ann.Summary.Id);

        Assert.Equal(new AppAccountObjects(ou, null), await RecordedAsync(session));
    }

    [Fact]
    public async Task A_deleted_OU_or_group_reads_as_gone_and_its_replacement_is_recorded()
    {
        var session = await Broker.SignInAsync(_time);
        var ou = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);
        var group = await CreateAsync(session, AdminNewObjectKind.Group, ou, AppAccounts.GroupName);

        _directory.Delete(group);
        _directory.Delete(ou);
        Assert.Equal(new AppAccountObjects(null, null, OuGone: true, GroupGone: true), await RecordedAsync(session));

        var newOu = await CreateAsync(session, AdminNewObjectKind.OrganizationalUnit, FakeDirectory.DomainId, AppAccounts.OuName);
        var newGroup = await CreateAsync(session, AdminNewObjectKind.Group, newOu, AppAccounts.GroupName);
        Assert.Equal(new AppAccountObjects(newOu, newGroup), await RecordedAsync(session));
    }

    [Fact]
    public void Nobody_signs_in_as_an_app_account_by_any_route_that_asks_the_shared_policy()
    {
        Assert.False(AccountPolicy.CanSignIn(App()));
        Assert.True(AccountPolicy.CanSignIn(FakeDirectory.Jordan));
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
        var person = new Ship.Broker.Core.Recovery.RecoveryAccount(FakeDirectory.Jordan, "jordan@example.test", 0, []);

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
