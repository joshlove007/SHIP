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
    private readonly Microsoft.Extensions.Logging.Testing.FakeLogCollector _logs = new();
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(new FakeDirectory(), _time, policyFile: _file, logs: _logs);

    private void Admin(string settings) => _file.Write($$"""{ "Admin": { "Group": "SHIP Admins", {{settings}} } }""");

    private async Task<AdminCapabilities> CapabilitiesAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

    // A password-only sign-in doesn't start the window; this does.
    private async Task ConfirmAsync(SessionRequest session) =>
        Assert.True((await Broker.SendAsync(_time, AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password, Record: true))).Success);

    private async Task<BrokerResponse> SaveAsync(SessionRequest session, Dictionary<string, object?> values, bool imported = false)
    {
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin")))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        values["Group"] = "SHIP Admins";
        return await Broker.SendAsync(_time, SettingsOperations.Update,
            new SettingsUpdateRequest(session, "Admin", section.Version, System.Text.Json.JsonSerializer.SerializeToElement(values)) { Imported = imported });
    }

    private async Task<BrokerResponse> SaveDockAsync(SessionRequest session)
    {
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Dock")))
            .PayloadAs<SettingsOverview>()!.Details.Single();
        return await Broker.SendAsync(_time, SettingsOperations.Update,
            new SettingsUpdateRequest(session, "Dock", section.Version, System.Text.Json.JsonSerializer.SerializeToElement(new { Hosts = Array.Empty<object>() })));
    }

    [Fact]
    public async Task One_confirm_is_one_change_to_the_portals_or_one_weakening_never_both()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);
        Assert.True((await SaveDockAsync(session)).Success);

        // The same confirm can't then make "Confirm it's you" ask less often. (A reset goes through the same check, right
        // before its write; Admin's defaults can't be saved at all, having no admin group.)
        var weaker = await SaveAsync(session, new() { ["ConfirmTrustSettings"] = "DontAsk" });
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, weaker.ErrorCode);

        // A confirm of its own does it.
        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);
        Assert.True((await SaveAsync(session, new() { ["ConfirmTrustSettings"] = "DontAsk" })).Success);
    }

    [Fact]
    public async Task A_change_to_the_portals_that_isnt_valid_keeps_its_confirm()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Dock"))).PayloadAs<SettingsOverview>()!.Details.Single();

        var invalid = await Broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, "Dock", section.Version,
            System.Text.Json.JsonSerializer.SerializeToElement(new { Hosts = new[] { new { Origin = "not an address" } } })));

        Assert.True(invalid.Success);
        Assert.NotEmpty(invalid.PayloadAs<SettingsUpdateResult>()!.Errors);
        Assert.NotNull((await CapabilitiesAsync(session)).NewStepUpUntil);
        Assert.True((await SaveDockAsync(session)).Success);
    }

    [Fact]
    public async Task A_change_to_the_portals_that_lost_a_conflict_keeps_its_confirm_for_the_retry()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);

        var stale = await Broker.SendAsync(_time, SettingsOperations.Update,
            new SettingsUpdateRequest(session, "Dock", "not-the-version", System.Text.Json.JsonSerializer.SerializeToElement(new { Hosts = Array.Empty<object>() })));

        Assert.Equal(SettingsErrorCodes.Conflict, stale.ErrorCode);
        Assert.True((await SaveDockAsync(session)).Success);
    }

    [Theory]
    [InlineData("\"ConfirmTrustSettings\": \"DontAsk\"")]
    [InlineData("\"ConfirmItsYou\": false")]
    [InlineData("\"ConfirmTrustSettings\": \"Follow\", \"ConfirmEveryHours\": 8")]
    public async Task Which_portals_may_show_SHIP_needs_a_new_step_up_for_each_change_whatever_the_choices_say(string settings)
    {
        Admin(settings);
        var session = await Broker.SignInAsync(_time);
        await ConfirmAsync(session);
        Assert.NotNull((await CapabilitiesAsync(session)).NewStepUpUntil);
        Assert.True((await CapabilitiesAsync(session)).NewStepUpOffered);

        // The confirm just now is this change's; the next change needs its own, even within the window the choices give.
        var first = await SaveDockAsync(session);
        Assert.True(first.Success, first.ErrorCode + ": " + first.ErrorMessage);
        Assert.Null((await CapabilitiesAsync(session)).NewStepUpUntil);
        var again = await SaveDockAsync(session);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, again.ErrorCode);

        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);
        Assert.True((await SaveDockAsync(session)).Success);

        // An unused confirm goes stale after a few minutes, as a step-up is new only for so long.
        _time.Advance(TimeSpan.FromSeconds(10));
        await ConfirmAsync(session);
        _time.Advance(Ship.Broker.Core.Sessions.SessionTicket.JustSignedIn + TimeSpan.FromSeconds(1));
        Assert.Null((await CapabilitiesAsync(session)).NewStepUpUntil);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SaveDockAsync(session)).ErrorCode);

    }

    [Fact]
    public async Task By_default_ordinary_changes_count_for_eight_hours_and_the_sensitive_groups_ask_every_time()
    {
        var session = await Broker.SignInAsync(_time);
        await ConfirmAsync(session);
        var signedIn = _time.GetUtcNow();

        var capabilities = await CapabilitiesAsync(session);

        Assert.Equal(signedIn + TimeSpan.FromHours(8), capabilities.RecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromHours(8), capabilities.PasswordResetSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(5), capabilities.StrictRecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(5), capabilities.TrustRecentSignInUntil);
    }

    [Fact]
    public async Task Each_group_follows_its_own_choice_and_the_window_does_not_move()
    {
        Admin("\"ConfirmEveryHours\": 2, \"ConfirmPasswordResets\": \"EveryTime\", \"ConfirmTrustSettings\": \"DontAsk\", \"ConfirmProtectedAccounts\": \"Follow\"");
        var session = await Broker.SignInAsync(_time);
        await ConfirmAsync(session);
        var signedIn = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromHours(1));

        var capabilities = await CapabilitiesAsync(session);

        Assert.Equal(signedIn + TimeSpan.FromHours(2), capabilities.RecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromHours(2), capabilities.StrictRecentSignInUntil);
        Assert.Equal(signedIn + TimeSpan.FromMinutes(5), capabilities.PasswordResetSignInUntil);
        Assert.True(capabilities.TrustRecentSignInUntil > signedIn + TimeSpan.FromHours(2));
    }

    [Fact]
    public async Task The_sign_in_itself_is_told_apart_from_every_confirm_choice()
    {
        Admin("\"ConfirmItsYou\": false, \"ConfirmTrustSettings\": \"DontAsk\", \"ConfirmProtectedAccounts\": \"DontAsk\"");
        var session = await Broker.SignInAsync(_time);
        var signedIn = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromHours(3));

        var capabilities = await CapabilitiesAsync(session);

        Assert.True(capabilities.TrustRecentSignInUntil > _time.GetUtcNow());
        Assert.True(capabilities.StrictRecentSignInUntil > _time.GetUtcNow());
        Assert.Equal(signedIn + TimeSpan.FromMinutes(15), capabilities.ProofUntil);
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
    public async Task An_install_that_had_the_old_switch_off_starts_cleanly_with_the_new_one_on()
    {
        // Through the broker's own loader, which refuses names it doesn't know.
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins", "RequireFreshSignIn": false } }""");

        var session = await Broker.SignInAsync(_time);
        var capabilities = await CapabilitiesAsync(session);
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin")))
            .PayloadAs<SettingsOverview>()!.Details.Single();

        Assert.True(capabilities.IsAdmin);
        Assert.False(capabilities.FreshSignInNotAsked);
        Assert.True(section.CanSave);
        Assert.True(section.Fields.Single(field => field.Key == "ConfirmItsYou").Value!.Value.GetBoolean());
        Assert.DoesNotContain(section.Fields, field => field.Key == "RequireFreshSignIn");

        // The next save drops the old name from the file.
        var saved = await SaveAsync(session, new() { ["ConfirmEveryHours"] = 4 });
        Assert.True(saved.Success, saved.ErrorMessage);
        Assert.DoesNotContain("RequireFreshSignIn", _file.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public void Every_settings_section_has_been_given_a_group_on_purpose()
    {
        var sections = new[] { typeof(AdminPolicy).Assembly, typeof(Ship.Ldap.DirectLdapPolicy).Assembly }
            .SelectMany(assembly => assembly.GetTypes())
            .Where(type => type.GetCustomAttributes(typeof(SettingsSectionAttribute), false).Length > 0)
            .Select(type => (string?)type.GetField("SectionName")?.GetRawConstantValue())
            .Concat([Ship.Core.Mail.MailTemplates.SectionName])
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var lists = ConfirmGroups.TrustSections.Concat(ConfirmGroups.TakeoverSections).Concat(ConfirmGroups.OrdinarySections).ToList();

        Assert.True(sections.Count > 25, string.Join(", ", sections));
        Assert.All(sections, key => Assert.True(lists.Count(listed => string.Equals(listed, key, StringComparison.OrdinalIgnoreCase)) == 1, key));
    }

    [Fact]
    public async Task Importing_a_file_that_asks_less_keeps_what_is_here_and_says_so()
    {
        var session = await Broker.SignInAsync(_time);
        var read = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin"))).PayloadAs<SettingsOverview>();
        var file = System.Text.Encoding.UTF8.GetBytes(
            """{ "format": "ship-settings", "version": 1, "sections": { "Admin": { "ConfirmItsYou": false, "ConfirmTrustSettings": "DontAsk" } } }""");
        var (preview, problem) = Ship.Portal.Settings.SettingsTransfer.Compare(file, read!);
        Assert.Null(problem);
        Assert.Equal(2, preview!.Changes.Count);

        var done = await Ship.Portal.Settings.SettingsTransfer.ApplyAsync(
            preview.Changes,
            async section => new((await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, section))).PayloadAs<SettingsOverview>()!, null, null),
            async (section, version, values, imported) =>
            {
                var response = await Broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, section, version, values) { Imported = imported });
                return new(response.PayloadAs<SettingsUpdateResult>()!, response.ErrorCode, response.ErrorMessage);
            },
            _time,
            () => true);

        Assert.Null(done.Stop);
        var (_, saved, note) = Assert.Single(done.Sections);
        Assert.True(saved);
        Assert.Equal(Ship.Portal.Settings.SettingsTransfer.KeptStrongerNote, note);
        var after = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin"))).PayloadAs<SettingsOverview>()!.Details.Single();
        Assert.True(after.Fields.Single(field => field.Key == "ConfirmItsYou").Value!.Value.GetBoolean());
        Assert.Equal("EveryTime", after.Fields.Single(field => field.Key == "ConfirmTrustSettings").Value!.Value.GetString());
    }

    [Theory]
    [InlineData("Helpdesk", "MaxSignInAge")]
    [InlineData("Family", "MaxSignInAge")]
    [InlineData("Profile", "SaveMaxSignInAge")]
    [InlineData("Authenticator", "SaveMaxSignInAge")]
    [InlineData("SecurityQuestions", "SaveMaxSignInAge")]
    [InlineData("PushChannels", "SaveMaxSignInAge")]
    public async Task Letting_an_older_sign_in_count_needs_a_sign_in_just_now(string section, string setting)
    {
        // The section's own group only needs the 8 hour window, so it's the age limit itself that refuses.
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins", "ConfirmTakeoverSettings": "Follow" } }""");
        var session = await Broker.SignInAsync(_time);
        await ConfirmAsync(session);
        _time.Advance(TimeSpan.FromMinutes(20));
        var values = System.Text.Json.JsonSerializer.SerializeToElement(new Dictionary<string, object?> { [setting] = "08:00:00" });
        async Task<string> VersionAsync(SessionRequest who) =>
            (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(who, section))).PayloadAs<SettingsOverview>()!.Details.Single().Version;

        var refused = await Broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, section, await VersionAsync(session), values));
        var imported = await Broker.SendAsync(_time, SettingsOperations.Update,
            new SettingsUpdateRequest(session, section, await VersionAsync(session), values) { Imported = true });

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, refused.ErrorCode);
        // An import keeps the shorter age instead, and says so.
        Assert.True(imported.PayloadAs<SettingsUpdateResult>()!.KeptStronger, imported.ErrorMessage);
        var fresh = await Broker.SignInAsync(_time);
        var allowed = await Broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(fresh, section, await VersionAsync(fresh), values));
        Assert.True(allowed.PayloadAs<SettingsUpdateResult>()!.Saved, allowed.ErrorMessage);
    }

    [Fact]
    public async Task An_import_that_is_refused_doesnt_log_that_it_kept_the_stronger_choices()
    {
        Admin("\"ConfirmEveryHours\": 2");
        var session = await Broker.SignInAsync(_time);
        var section = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Admin"))).PayloadAs<SettingsOverview>()!.Details.Single();
        // It would ask less often (kept as it is), and names an admin group that isn't there, so it's refused.
        var values = System.Text.Json.JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["Group"] = "No Such Group", ["ConfirmEveryHours"] = 24 });

        var refused = await Broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, "Admin", section.Version, values) { Imported = true });
        var kept = await SaveAsync(session, new() { ["ConfirmEveryHours"] = 24 }, imported: true);

        Assert.NotEmpty(refused.PayloadAs<SettingsUpdateResult>()!.Errors);
        Assert.True(kept.PayloadAs<SettingsUpdateResult>()!.KeptStronger, kept.ErrorMessage);
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 8013);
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
