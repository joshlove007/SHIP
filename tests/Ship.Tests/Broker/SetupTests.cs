using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Settings;
using Ship.Broker.Core.Setup;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class SetupTests
{
    private const string DomainAdmins = "Domain Admins";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly InMemoryPolicyFile _file = new();
    private IBrokerRequestHandler? _broker;

    public SetupTests() => _directory.GroupMembers[DomainAdmins] = [FakeDirectory.Jordan.Sid];

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, logs: _logs, policyFile: _file);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> ClaimAsync(SessionRequest session, string group = DomainAdmins) =>
        SendAsync(SetupOperations.ClaimAdmin, new SetupClaimAdminRequest(session, group));

    private async Task<SetupStatus> StatusAsync(SessionRequest session)
    {
        var response = await SendAsync(SetupOperations.Status, session);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SetupStatus>()!;
    }

    private void AssertRefused(BrokerResponse response, string errorCode, string? before)
    {
        Assert.False(response.Success);
        Assert.Equal(errorCode, response.ErrorCode);
        Assert.Equal(before, _file.Read());
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id is 3400 or 8001);
    }

    [Fact]
    public async Task A_domain_administrator_in_the_group_sets_the_admin_group_once_and_then_it_always_refuses()
    {
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(SetupAdminState.Claimable, (await StatusAsync(session)).AdminGroup);
        var claimed = await ClaimAsync(session with { ClientAddress = "192.168.1.20" });

        Assert.True(claimed.Success, claimed.ErrorMessage);
        Assert.Equal(DomainAdmins, claimed.PayloadAs<SetupClaimAdminResult>()!.Group);
        Assert.Equal(DomainAdmins, JsonNode.Parse(_file.Read()!)!["Admin"]!["Group"]!.GetValue<string>());
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 3400);
        Assert.Contains("jordan.langley", audit.Message, StringComparison.Ordinal);
        Assert.Contains(DomainAdmins, audit.Message, StringComparison.Ordinal);
        Assert.Contains("192.168.1.20", audit.Message, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8001 && record.Message.Contains("Group = \"Domain Admins\"", StringComparison.Ordinal));

        // The new admin is one at once, and setup is over: only Settings changes the group from now on.
        Assert.True((await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session))).Success);
        Assert.Equal(SetupAdminState.Set, (await StatusAsync(session)).AdminGroup);
        var again = await ClaimAsync(session, FakeDirectory.AdminGroup);
        Assert.Equal(SetupErrorCodes.AdminGroupSet, again.ErrorCode);
        Assert.Equal(DomainAdmins, JsonNode.Parse(_file.Read()!)!["Admin"]!["Group"]!.GetValue<string>());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 3401 && record.Message.Contains("already names an admin group", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Domänen-Admins", "Domänen-Admins")]
    [InlineData(null, null)]
    public async Task The_status_suggests_the_domains_own_name_for_Domain_Admins(string? name, string? suggested)
    {
        _directory.DomainAdminsName = name;
        var session = await Broker.SignInAsync(_time);

        var status = await StatusAsync(session);

        Assert.Equal(SetupAdminState.Claimable, status.AdminGroup);
        Assert.Equal(suggested, status.SuggestedGroup);
    }

    [Theory]
    [InlineData("""{ "Admin": { "AllowSelfChanges": true }, "Mail": { "Host": "mail.example.test" } }""")]
    [InlineData("""{ "Admin:AllowSelfChanges": true, "Mail": { "Host": "mail.example.test" } }""")]
    public async Task Other_admin_settings_written_before_stay_when_the_group_is_set(string policy)
    {
        _file.Write(policy);
        var session = await Broker.SignInAsync(_time);

        Assert.True((await ClaimAsync(session)).Success);

        var document = JsonNode.Parse(_file.Read()!)!;
        Assert.True(document["Admin"]!["AllowSelfChanges"]!.GetValue<bool>());
        Assert.False(document.AsObject().ContainsKey("Admin:AllowSelfChanges"));
        Assert.Equal("mail.example.test", document["Mail"]!["Host"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins" } }""")]
    [InlineData("""{ "Admin": { "Group": "" } }""")]
    [InlineData("""{ "admin": { "group": "Someone Else" } }""")]
    [InlineData("""{ "Admin:Group": "SHIP Admins" }""")]
    [InlineData("""{ "Admin": { "AllowSelfChanges": true }, "admin:group": "" }""")]
    public async Task Any_admin_group_already_in_policy_json_is_refused(string policy)
    {
        _file.Write(policy);
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(SetupAdminState.Set, (await StatusAsync(session)).AdminGroup);
        AssertRefused(await ClaimAsync(session), SetupErrorCodes.AdminGroupSet, policy);
    }

    [Fact]
    public async Task A_caller_without_a_valid_session_is_refused_and_logged()
    {
        var forged = new SessionRequest("t1.forged.x", TestBroker.PortalSession);

        AssertRefused(await ClaimAsync(forged), BrokerErrorCodes.InvalidSession, null);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(SetupOperations.Status, forged)).ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 3401 && record.Message.Contains(SetupClaimAdminOperation.NoSession, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Someone_who_is_not_a_domain_administrator_is_refused_even_in_the_group()
    {
        _directory.DomainAdministrators.Clear();
        var session = await Broker.SignInAsync(_time);

        AssertRefused(await ClaimAsync(session), SetupErrorCodes.NotDomainAdministrator, null);
        Assert.Equal(SetupAdminState.NotDomainAdministrator, (await StatusAsync(session)).AdminGroup);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 3401 && record.Message.Contains("BUILTIN\\Administrators", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_group_the_caller_is_not_in_is_refused_so_they_cant_lock_themselves_out()
    {
        _directory.GroupMembers["Staff"] = [FakeDirectory.Ann.Summary.Sid];
        var session = await Broker.SignInAsync(_time);

        AssertRefused(await ClaimAsync(session, "Staff"), SetupErrorCodes.NotInGroup, null);
    }

    [Theory]
    [InlineData("Domain Users")]
    [InlineData("Domain Computers")]
    [InlineData("Users")]
    public async Task A_group_that_takes_in_everyone_is_refused_even_for_a_member(string group)
    {
        _directory.GroupMembers[group] = [FakeDirectory.Jordan.Sid];
        var session = await Broker.SignInAsync(_time);

        var refused = await ClaimAsync(session, group);

        AssertRefused(refused, SetupErrorCodes.BroadGroup, null);
        Assert.Equal(Ship.Broker.Core.Admin.BroadGroups.Refusal, refused.ErrorMessage);
    }

    [Theory]
    [InlineData("S-1-1-0", true)]
    [InlineData("S-1-5-11", true)]
    [InlineData("S-1-5-4", true)]
    [InlineData("S-1-5-2", true)]
    [InlineData("S-1-5-9", true)]
    [InlineData("S-1-5-32-545", true)]
    [InlineData("S-1-5-32-546", true)]
    [InlineData("S-1-5-21-1-2-3-513", true)]
    [InlineData("S-1-5-21-1-2-3-514", true)]
    [InlineData("S-1-5-21-1-2-3-515", true)]
    [InlineData("S-1-5-21-1-2-3-516", true)]
    [InlineData("S-1-5-21-1-2-3-512", false)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData("S-1-5-21-1-2-3-1513", false)]
    [InlineData("S-1-5-21-1-2-513", false)]
    public void Broad_groups_are_told_by_SID_never_by_name(string sid, bool broad) =>
        Assert.Equal(broad, Ship.Broker.Core.Admin.BroadGroups.IsBroad(sid));

    [Fact]
    public async Task A_group_that_does_not_exist_is_refused()
    {
        var session = await Broker.SignInAsync(_time);

        AssertRefused(await ClaimAsync(session, "No Such Group"), SetupErrorCodes.GroupNotFound, null);
    }

    [Fact]
    public async Task A_directory_that_cant_be_asked_refuses_and_says_so_in_the_log()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.SetupCheckFails = true;

        AssertRefused(await ClaimAsync(session), SetupErrorCodes.CheckFailed, null);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 3402 && record.Exception is not null);
    }

    [Fact]
    public async Task Direct_LDAP_mode_cant_tell_who_is_a_domain_administrator_so_it_refuses()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.SetupAdministratorOverride = SetupAdministrator.NotSupported;

        var refused = await ClaimAsync(session);

        AssertRefused(refused, SetupErrorCodes.NotSupported, null);
        Assert.Contains("policy.json", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(SetupAdminState.NotSupported, (await StatusAsync(session)).AdminGroup);
    }

    [Fact]
    public async Task An_old_sign_in_has_to_sign_in_again()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        AssertRefused(await ClaimAsync(session), Ship.Channel.AdminErrorCodes.ReauthenticationRequired, null);
    }

    [Fact]
    public async Task Allowed_networks_already_in_policy_json_apply()
    {
        var policy = """{ "Admin": { "AllowedNetworks": [ "10.0.0.0/8" ] } }""";
        _file.Write(policy);
        var session = await Broker.SignInAsync(_time);

        AssertRefused(await ClaimAsync(session with { ClientAddress = "192.168.1.20" }), Ship.Channel.AdminErrorCodes.OutsideAllowedNetworks, policy);
        AssertRefused(await ClaimAsync(session with { ClientAddress = "10.1.2.3", NoTrustedProxies = true }), Ship.Channel.AdminErrorCodes.OutsideAllowedNetworks, policy);
    }

    [Fact]
    public async Task An_admin_section_that_cant_be_read_is_never_taken_as_having_no_admin_group()
    {
        // Saved by hand while the broker was stopped: it starts without knowing what the Admin section says.
        var broken = """{ "Admin": { "Grop": "SHIP Admins" } }""";
        _file.Write(broken);
        var session = await Broker.SignInAsync(_time);

        var refused = await ClaimAsync(session);

        Assert.False(refused.Success);
        Assert.Contains(refused.ErrorCode, new[] { SettingsErrorCodes.FilePending, SettingsErrorCodes.Unreadable });
        Assert.Equal(broken, _file.Read());
        Assert.Equal(SetupAdminState.PolicyProblem, (await StatusAsync(session)).AdminGroup);
    }

    [Fact]
    public async Task A_broken_hand_edit_after_start_is_never_taken_as_having_no_admin_group()
    {
        var session = await Broker.SignInAsync(_time);
        var broken = """{ "Admin": { "Group": "SHIP Admins", """;
        _file.Edit(broken);

        AssertRefused(await ClaimAsync(session), SettingsErrorCodes.FilePending, broken);
        Assert.Equal(SetupAdminState.PolicyProblem, (await StatusAsync(session)).AdminGroup);

        // Even one saved without the watcher noticing yet.
        _file.Edit(null);
        var unnoticed = """{ "Admin": [] }""";
        _file.Write(unnoticed);
        AssertRefused(await ClaimAsync(session), SettingsErrorCodes.FilePending, unnoticed);
    }

    [Fact]
    public async Task An_admin_group_written_by_hand_while_the_caller_is_checked_wins()
    {
        var session = await Broker.SignInAsync(_time);
        var edit = """{ "Admin": { "Group": "SHIP Admins" } }""";
        // Written without the watcher's signal, as a save can land between a change event and the broker reading it.
        _directory.DuringSetupCheck = () => _file.Write(edit);

        AssertRefused(await ClaimAsync(session), SettingsErrorCodes.Conflict, edit);
        _directory.DuringSetupCheck = null;
        Assert.Equal(SetupErrorCodes.AdminGroupSet, (await ClaimAsync(session)).ErrorCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("Domain\nAdmins")]
    public async Task A_group_name_that_isnt_one_is_refused_before_anything_is_asked(string group)
    {
        var session = await Broker.SignInAsync(_time);
        _directory.SetupCheckFails = true;

        AssertRefused(await ClaimAsync(session, group), BrokerErrorCodes.InvalidRequest, null);
        AssertRefused(await ClaimAsync(session, new string('a', SetupClaimAdminRequest.MaxGroupLength + 1)), BrokerErrorCodes.InvalidRequest, null);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 3402);
    }

    [Fact]
    public async Task The_group_picker_is_for_domain_administrators_until_the_group_is_set()
    {
        var session = await Broker.SignInAsync(_time);

        var found = await SendAsync(SetupOperations.SearchGroups, new SetupGroupSearchRequest(session, "Admins"));
        Assert.True(found.Success, found.ErrorMessage);
        Assert.Contains(found.PayloadAs<SettingsDirectorySearchResult>()!.Entries, entry => entry.Value == FakeDirectory.AdminGroup);
        Assert.Contains("settings Group Admins by jordan.langley", _directory.AdminCalls);

        _directory.DomainAdministrators.Clear();
        Assert.Equal(SetupErrorCodes.NotDomainAdministrator, (await SendAsync(SetupOperations.SearchGroups, new SetupGroupSearchRequest(session, "Admins"))).ErrorCode);

        _directory.DomainAdministrators.Add(FakeDirectory.Jordan.Sid);
        Assert.True((await ClaimAsync(session)).Success);
        Assert.Equal(SetupErrorCodes.AdminGroupSet, (await SendAsync(SetupOperations.SearchGroups, new SetupGroupSearchRequest(session, "Admins"))).ErrorCode);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 3403));
    }
}
