using Microsoft.Extensions.Configuration;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>The "Confirm it's you" switch, its hours and the choice for each group of actions.</summary>
public class ConfirmItsYouTests
{
    private const string Plain = """{ "Admin": { "Group": "SHIP Admins" } }""";
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly InMemoryPolicyFile _file = new(Plain);
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(new FakeDirectory(), _time, policyFile: _file);

    private void Admin(string settings) => _file.Write($$"""{ "Admin": { "Group": "SHIP Admins", {{settings}} } }""");

    private async Task<AdminCapabilities> CapabilitiesAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

    private async Task<BrokerResponse> SaveAsync(SessionRequest session, Dictionary<string, object?> values, bool imported = false)
    {
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin")))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        values["Group"] = "SHIP Admins";
        return await Broker.SendAsync(_time, SettingsOperations.Update,
            new SettingsUpdateRequest(session, "Admin", section.Version, System.Text.Json.JsonSerializer.SerializeToElement(values)) { Imported = imported });
    }

    [Fact]
    public async Task By_default_ordinary_changes_count_for_eight_hours_and_the_sensitive_groups_ask_every_time()
    {
        var session = await Broker.SignInAsync(_time);
        var signedIn = _time.GetUtcNow();

        var capabilities = await CapabilitiesAsync(session);

        Assert.Equal(signedIn + TimeSpan.FromHours(8), capabilities.RecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromHours(8), capabilities.PasswordResetSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(15), capabilities.StrictRecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(15), capabilities.TrustRecentSignInUntil);
    }

    [Fact]
    public async Task Each_group_follows_its_own_choice_and_the_window_does_not_move()
    {
        Admin("\"ConfirmEveryHours\": 2, \"ConfirmPasswordResets\": \"EveryTime\", \"ConfirmTrustSettings\": \"DontAsk\", \"ConfirmProtectedAccounts\": \"Follow\"");
        var session = await Broker.SignInAsync(_time);
        var signedIn = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromHours(1));

        var capabilities = await CapabilitiesAsync(session);

        Assert.Equal(signedIn + TimeSpan.FromHours(2), capabilities.RecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromHours(2), capabilities.StrictRecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(15), capabilities.PasswordResetSignInUntil);
        Assert.True(capabilities.TrustRecentSignInUntil > signedIn + TimeSpan.FromHours(2));
    }

    [Fact]
    public async Task Off_stops_the_groups_that_follow_it_and_not_those_set_to_every_time()
    {
        Admin("\"ConfirmItsYou\": false");
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromHours(3));

        var capabilities = await CapabilitiesAsync(session);

        Assert.True(capabilities.RecentSignInUntil > _time.GetUtcNow());
        Assert.True(capabilities.StrictRecentSignInUntil < _time.GetUtcNow());
    }

    [Theory]
    [InlineData("ConfirmItsYou", false)]
    [InlineData("ConfirmEveryHours", 24)]
    [InlineData("ConfirmAccountChanges", "DontAsk")]
    [InlineData("ConfirmTrustSettings", "Follow")]
    [InlineData("ProtectedActionMaxSignInAge", "08:00:00")]
    public async Task Weakening_needs_a_sign_in_just_now_even_when_nothing_else_would_ask(string setting, object value)
    {
        // Everything set to never ask: only the weakening rule is left.
        Admin("\"ConfirmTrustSettings\": \"DontAsk\"");
        if (setting == "ConfirmTrustSettings")
        {
            Admin("\"ConfirmAccountChanges\": \"Follow\"");
        }

        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(20));
        var before = _file.Read();
        var values = new Dictionary<string, object?> { [setting] = value };
        if (setting != "ConfirmTrustSettings")
        {
            values["ConfirmTrustSettings"] = "DontAsk";
        }

        var stale = await SaveAsync(session, new(values));
        var unchanged = _file.Read();
        var fresh = await SaveAsync(await Broker.SignInAsync(_time), new(values));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Equal(before, unchanged);
        Assert.True(fresh.Success, fresh.ErrorMessage);
    }

    [Fact]
    public async Task Resetting_the_section_to_defaults_that_ask_less_needs_a_sign_in_just_now()
    {
        // Stronger than the defaults by its hours alone, with trust changes following the switch.
        Admin("\"ConfirmEveryHours\": 1, \"ConfirmTrustSettings\": \"Follow\"");
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(20));
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin")))
            .PayloadAs<SettingsOverview>()!.Details.Single();

        var reset = await Broker.SendAsync(_time, SettingsOperations.Reset, new SettingsResetRequest(session, "Admin", section.Version));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
    }

    [Fact]
    public async Task Turning_everything_off_is_one_save_and_one_audit_entry_listing_the_changes()
    {
        var logs = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
        _broker = TestBroker.Create(new FakeDirectory(), _time, policyFile: _file, logs: logs);
        var session = await Broker.SignInAsync(_time);
        var values = new System.Text.Json.Nodes.JsonObject();
        Ship.Portal.Components.Settings.ConfirmPresets.TurnOffEverything(values);

        var saved = await SaveAsync(session, values.ToDictionary(pair => pair.Key, pair => (object?)pair.Value!.DeepClone()));

        Assert.True(saved.Success, saved.ErrorMessage);
        var audit = Assert.Single(logs.GetSnapshot(), record => record.Id.Id == 8001);
        Assert.Contains("ConfirmItsYou = false", audit.Message, StringComparison.Ordinal);
        Assert.Contains("ConfirmTrustSettings = \"DontAsk\"", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_upgrade_starts_on_whatever_the_old_switch_said()
    {
        var policy = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Admin:RequireFreshSignIn"] = "false" })
            .Build().GetSection("Admin").Get<AdminPolicy>()!;

        Assert.True(policy.ConfirmItsYou);
        Assert.Equal(8, policy.ConfirmEveryHours);
    }

    [Fact]
    public async Task An_import_keeps_the_stronger_choice_for_the_switch_and_each_group()
    {
        Admin("\"ConfirmEveryHours\": 2, \"ConfirmAccountChanges\": \"EveryTime\"");
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, new()
        {
            ["ConfirmItsYou"] = false,
            ["ConfirmEveryHours"] = 24,
            ["ConfirmAccountChanges"] = "DontAsk",
            ["ConfirmHelpdesk"] = "EveryTime",
        }, imported: true);
        var written = System.Text.Json.Nodes.JsonNode.Parse(_file.Read()!)!["Admin"]!;

        Assert.True(saved.Success, saved.ErrorMessage);
        Assert.True(written["ConfirmItsYou"]?.GetValue<bool>() ?? true);
        Assert.Equal(2, written["ConfirmEveryHours"]!.GetValue<int>());
        Assert.Equal("EveryTime", written["ConfirmAccountChanges"]!.GetValue<string>());
        Assert.Equal("EveryTime", written["ConfirmHelpdesk"]!.GetValue<string>());
    }
}
