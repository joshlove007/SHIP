using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Registration;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class SettingsTests
{
    private const string SecretPassword = "Smtp-Secret-Value-42";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeMailPasswordStore _mailPassword = new();
    private readonly InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" } }""");
    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;
    private Action? _whileChecking;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory,
        _time,
        logs: _logs,
        policyFile: _file,
        services: services =>
        {
            services.AddSingleton<IBrokerMailer>(provider =>
            {
                _services = provider;
                return _mailer;
            });
            services.AddMailPasswordStore(_mailPassword);
            services.AddSingleton<ISettingsCheck>(new CallbackCheck(() => _whileChecking?.Invoke()));
        },
        policies: (services, policy) => services.AddBrokerPolicy<TestProfilesPolicy>(policy, TestProfilesPolicy.SectionName));

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<SettingsOverview> GetAsync(SessionRequest session, string? section = null)
    {
        var response = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session, section));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SettingsOverview>()!;
    }

    private async Task<SettingsSection> SectionAsync(SessionRequest session, string section) => Assert.Single((await GetAsync(session, section)).Details);

    private async Task<BrokerResponse> UpdateAsync(SessionRequest session, string section, object values, string? version = null, IReadOnlyList<SettingSecretChange>? secrets = null)
    {
        version ??= (await SectionAsync(session, section)).Version;
        return await SendAsync(SettingsOperations.Update,
            new SettingsUpdateRequest(session, section, version, JsonSerializer.SerializeToElement(values), secrets));
    }

    private async Task<SettingsUpdateResult> SaveAsync(SessionRequest session, string section, object values, IReadOnlyList<SettingSecretChange>? secrets = null)
    {
        var response = await UpdateAsync(session, section, values, secrets: secrets);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SettingsUpdateResult>()!;
    }

    private static JsonObject File(InMemoryPolicyFile file) => JsonNode.Parse(file.Read()!)!.AsObject();

    [Fact]
    public async Task Only_members_of_the_admin_group_get_settings()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();

        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await UpdateAsync(session, "Registration", new Dictionary<string, object?> { ["Enabled"] = true }, "x")).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "a@example.test"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(SettingsOperations.SearchDirectory, new SettingsDirectorySearchRequest(session, SettingsDirectoryKind.Group, "a"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(SettingsOperations.Get, new SettingsGetRequest(new SessionRequest("t1.forged.x", TestBroker.PortalSession)))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
        Assert.Empty(_mailer.Sent);
        Assert.Equal("""{ "Admin": { "Group": "SHIP Admins" } }""", _file.Read());
    }

    [Fact]
    public async Task Settings_describe_every_annotated_section_in_menu_order_with_values_defaults_and_rules()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.True((await Broker.SendAsync(_time, AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password, Record: true))).Success);

        var overview = await GetAsync(session);

        Assert.Equal(["Admin", "AdminTemplates", "AdminLifecycle", "Queries", "RecycleBin", "Passkeys", "PasswordPolicies", "History", "AdminDelegation", "Helpdesk", "AdminLockout", "Cleanup", "Reports", "Family", "ImportExport", "EntraSignIn", "OidcClients", "Registration", "PasswordRules", "Recovery", "SecurityQuestions", "Authenticator", "ProofOfWork", "SecureAccount", "Profile", "People", "AppTiles", "Dock", "Notifications", "Mail", "MailTemplates", "PushChannels", "AuditForwarding", "AdminAlerts", TestProfilesPolicy.SectionName], overview.Sections.Select(section => section.Key));
        Assert.Equal(overview.Sections.Count, overview.Details.Count);
        Assert.Null(overview.Problem);
        // Ordinary settings follow the switch: 8 hours, not the old 15 minutes.
        Assert.Equal(_time.GetUtcNow() + TimeSpan.FromHours(8), overview.RecentSignInUntil);

        var admin = overview.Details[0];
        var group = admin.Fields.Single(field => field.Key == "Group");
        Assert.Equal(SettingEditorKind.Group, group.Editor);
        Assert.Equal("SHIP Admins", group.Value!.Value.GetString());
        Assert.Equal("15 minutes", admin.Fields.Single(field => field.Key == "ProtectedActionMaxSignInAge").DefaultText);

        var registration = overview.Details.Single(section => section.Key == "Registration");
        var perHour = registration.Fields.Single(field => field.Key == "MaxPerHour");
        Assert.Equal(SettingKind.WholeNumber, perHour.Kind);
        Assert.Equal(new SettingRules(Minimum: 1, Maximum: 100_000), perHour.Rules);
        Assert.Equal("10", perHour.DefaultText);
        Assert.DoesNotContain(registration.Fields, field => field.Key is "IsAvailable" or "ConfigurationProblem" or "NormalizedUpnSuffix");

        var recovery = overview.Details.Single(section => section.Key == "Recovery");
        var recoveryProfiles = recovery.Fields.Single(field => field.Key == "Profiles");
        Assert.Equal(SettingKind.GroupList, recoveryProfiles.Kind);
        Assert.Equal(SettingEditorKind.Group, recoveryProfiles.Fields!.Single(field => field.Key == "Groups").Editor);
        Assert.Equal(SettingEditorKind.DistinguishedName, recoveryProfiles.Fields!.Single(field => field.Key == "Ous").Editor);
        Assert.Equal(SettingKind.Choice, recovery.Fields.Single(field => field.Key == "EmailCode").Kind);
        Assert.DoesNotContain(recovery.Fields, field => field.Key is "DefaultProfile" or "AllProfiles");

        var questions = overview.Details.Single(section => section.Key == "SecurityQuestions");
        Assert.Equal(SettingKind.TextList, questions.Fields.Single(field => field.Key == "Questions").Kind);
        Assert.Equal(SettingEditorKind.LdapAttribute, questions.Fields.Single(field => field.Key == "Attribute").Editor);
        Assert.DoesNotContain(questions.Fields, field => field.Key is "Pool" or "EffectiveQuestionsToAsk" or "ValidAttribute");

        var mail = overview.Details.Single(section => section.Key == "Mail");
        var security = mail.Fields.Single(field => field.Key == "Security");
        Assert.Equal(SettingKind.Choice, security.Kind);
        Assert.Equal(["StartTls", "SslOnConnect", "None"], security.Choices!.Select(choice => choice.Value));
        var password = mail.Fields.Single(field => field.Key == "Password");
        Assert.Equal(SettingKind.Secret, password.Kind);
        Assert.False(password.IsSet);
        Assert.True(password.CanStore);
        Assert.Equal(MailTestAction.Key, Assert.Single(mail.Actions).Key);

        var test = overview.Details.Single(section => section.Key == TestProfilesPolicy.SectionName);
        var profiles = test.Fields.Single(field => field.Key == "Profiles");
        Assert.Equal(SettingKind.GroupList, profiles.Kind);
        Assert.Equal(["Name", "Groups", "Methods"], profiles.Fields!.Select(field => field.Key));
        Assert.True(profiles.Fields![0].Rules!.Required);
        Assert.Equal(SettingKind.Group, test.Fields.Single(field => field.Key == "Limits").Kind);
    }

    [Fact]
    public async Task A_saved_change_applies_at_once_and_is_written_to_policy_json()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.False((await SendAsync(RegistrationOperations.GetSettings, null!)).PayloadAs<RegistrationSettings>()!.Enabled);

        var result = await SaveAsync(session, "Registration", new Dictionary<string, object?>
        {
            ["Enabled"] = true,
            ["CreateIn"] = "OU=Registered,DC=example,DC=test",
            ["UpnSuffix"] = "example.test",
            ["MaxPerHour"] = 10,
        });

        Assert.True(result.Saved);
        Assert.True((await SendAsync(RegistrationOperations.GetSettings, null!)).PayloadAs<RegistrationSettings>()!.Enabled);
        var written = File(_file)["Registration"]!.AsObject();
        Assert.Equal("OU=Registered,DC=example,DC=test", written["CreateIn"]!.GetValue<string>());
        Assert.False(written.ContainsKey("MaxPerHour"));
        Assert.Contains("OU=Registered,DC=example,DC=test", _file.Read(), StringComparison.Ordinal);
        Assert.Equal("SHIP Admins", File(_file)["Admin"]!["Group"]!.GetValue<string>());
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 8001);
        Assert.Contains("jordan.langley", audit.Message, StringComparison.Ordinal);
        Assert.Contains("Enabled = true", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Changes_need_a_recent_sign_in()
    {
        var session = await Broker.SignInAsync(_time);
        var version = (await SectionAsync(session, "Recovery")).Version;
        _time.Advance(TimeSpan.FromMinutes(16));

        var response = await UpdateAsync(session, "Recovery", new Dictionary<string, object?> { ["Enabled"] = true }, version);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode);
        Assert.DoesNotContain("Recovery", _file.Read(), StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8002);
        Assert.True((await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session))).Success);
    }

    [Fact]
    public async Task Turning_fresh_sign_ins_off_needs_a_fresh_sign_in_and_is_recorded()
    {
        var session = await Broker.SignInAsync(_time);
        var off = new Dictionary<string, object?> { ["Group"] = "SHIP Admins", ["ConfirmItsYou"] = false };
        _time.Advance(TimeSpan.FromMinutes(16));

        var stale = await UpdateAsync(session, "Admin", off);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.DoesNotContain("ConfirmItsYou", _file.Read(), StringComparison.Ordinal);

        var fresh = await Broker.SignInAsync(_time);
        var saved = await UpdateAsync(fresh, "Admin", off);

        Assert.True(saved.Success, saved.ErrorMessage);
        Assert.False(File(_file)["Admin"]!["ConfirmItsYou"]!.GetValue<bool>());
        var audit = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 8001);
        Assert.Contains("ConfirmItsYou = false", audit.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_other_settings_need_no_new_sign_in_and_turning_it_on_needs_none()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins", "ConfirmItsYou": false } }""");
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromHours(2));

        var other = await UpdateAsync(session, "History", new Dictionary<string, object?> { ["Activity"] = false });
        var overview = await GetAsync(session);
        var admin = await GetAsync(session, "Admin");
        var networks = await UpdateAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "SHIP Admins", ["ConfirmItsYou"] = false, ["AllowedNetworks"] = new List<string> { "0.0.0.0/0" } });
        var group = await UpdateAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "Other Admins", ["ConfirmItsYou"] = false });
        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Admin", (await SectionAsync(session, "Admin")).Version));
        var on = await UpdateAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "SHIP Admins", ["ConfirmItsYou"] = true });

        Assert.True(other.Success, other.ErrorMessage);
        Assert.True(overview.RecentSignInUntil > _time.GetUtcNow());
        Assert.True(admin.RecentSignInUntil < _time.GetUtcNow());
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, networks.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, group.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
        Assert.True(on.Success, on.ErrorMessage);
        Assert.True(File(_file)["Admin"]!["ConfirmItsYou"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData("EntraSignIn")]
    [InlineData("Dock")]
    [InlineData("OidcClients")]
    [InlineData("AuditForwarding")]
    [InlineData("Mail")]
    [InlineData("MailTemplates")]
    [InlineData("Notifications")]
    [InlineData("PushChannels")]
    [InlineData("Recovery")]
    [InlineData("SecurityQuestions")]
    [InlineData("Authenticator")]
    [InlineData("Helpdesk")]
    [InlineData("Family")]
    [InlineData("Registration")]
    [InlineData("Profile")]
    public async Task With_fresh_sign_ins_off_settings_that_could_take_over_an_account_or_change_trust_still_need_one(string section)
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins", "ConfirmItsYou": false } }""");
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromHours(2));
        var shown = await GetAsync(session, section);

        var update = await UpdateAsync(session, section, new Dictionary<string, object?>());
        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, section, (await SectionAsync(session, section)).Version));
        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

        Assert.True(shown.RecentSignInUntil < _time.GetUtcNow());
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, update.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
        Assert.True(capabilities.FreshSignInNotAsked);
        Assert.True(capabilities.StrictRecentSignInUntil < _time.GetUtcNow());
        Assert.True(capabilities.RecentSignInUntil > _time.GetUtcNow());
    }

    [Fact]
    public async Task Values_that_break_the_rules_come_back_per_setting_and_nothing_is_saved()
    {
        var session = await Broker.SignInAsync(_time);
        var before = _file.Read();

        var types = await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["Enabled"] = "yes", ["MaxPerHour"] = "ten", ["Nope"] = 1 });
        var rules = await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["Enabled"] = true, ["MaxPerHour"] = 0 });
        var between = await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["Enabled"] = true, ["UpnSuffix"] = "example.test" });
        var list = await SaveAsync(session, "Recovery", new Dictionary<string, object?> { ["AllowedOus"] = new List<string> { "Staff" } });
        var nested = await SaveAsync(session, TestProfilesPolicy.SectionName, new Dictionary<string, object?>
        {
            ["Profiles"] = new object[] { new Dictionary<string, object?> { ["Name"] = "", ["Methods"] = 11 } },
            ["Limits"] = new Dictionary<string, object?> { ["PerHour"] = 0 },
        });

        Assert.Equal(["Enabled", "MaxPerHour", "Nope"], types.Errors.Select(error => error.Field));
        Assert.Equal("Choose on or off.", types.Errors[0].Message);
        Assert.Equal("MaxPerHour", Assert.Single(rules.Errors).Field);
        Assert.Equal("Enter a number from 1 to 100000.", rules.Errors[0].Message);
        Assert.Equal("CreateIn", Assert.Single(between.Errors).Field);
        Assert.Equal("AllowedOus", Assert.Single(list.Errors).Field);
        Assert.Equal(["Profiles[0].Name", "Profiles[0].Methods", "Limits.PerHour"], nested.Errors.Select(error => error.Field));
        Assert.All(new[] { types, rules, between, list, nested }, result => Assert.Null(result.Section));
        Assert.Equal(before, _file.Read());
    }

    [Fact]
    public async Task A_change_made_meanwhile_is_not_overwritten()
    {
        var session = await Broker.SignInAsync(_time);
        var version = (await SectionAsync(session, "Profile")).Version;
        var values = JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["PhotoEnabled"] = false });

        var first = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Profile", version, values));
        var second = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Profile",
            version, JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["EditableAttributes"] = Array.Empty<string>() })));

        Assert.True(first.PayloadAs<SettingsUpdateResult>()!.Saved);
        Assert.Equal(SettingsErrorCodes.Conflict, second.ErrorCode);
        Assert.False(File(_file)["Profile"]!.AsObject().ContainsKey("EditableAttributes"));

        // A hand edit counts too.
        var current = (await SectionAsync(session, "Profile")).Version;
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Profile": { "PhotoEnabled": true } }""");
        Assert.Equal(SettingsErrorCodes.Conflict, (await UpdateAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false }, current)).ErrorCode);
    }

    [Fact]
    public async Task Secrets_are_stored_but_never_returned_or_logged()
    {
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.example.test", ["Username"] = "ship" },
            [new SettingSecretChange("Password", SecretPassword)]);
        var overview = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session));

        Assert.True(saved.Saved);
        Assert.Equal(SecretPassword, _mailPassword.Password);
        Assert.True(saved.Section!.Fields.Single(field => field.Key == "Password").IsSet);
        Assert.DoesNotContain(SecretPassword, overview.Payload!.Value.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain(SecretPassword, JsonSerializer.Serialize(saved), StringComparison.Ordinal);
        Assert.DoesNotContain(SecretPassword, _file.Read(), StringComparison.Ordinal);
        Assert.DoesNotContain("Password", File(_file)["Mail"]!.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(SecretPassword, StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8001 && record.Message.Contains("Password changed", StringComparison.Ordinal));
        Assert.DoesNotContain(SecretPassword, new SettingsUpdateRequest(session, "Mail", "v", default, [new SettingSecretChange("Password", SecretPassword)]).ToString(), StringComparison.Ordinal);

        var cleared = await SaveAsync(session, "Mail", new Dictionary<string, object?>(), [new SettingSecretChange("Password", null)]);
        Assert.False(cleared.Section!.Fields.Single(field => field.Key == "Password").IsSet);
        Assert.Null(_mailPassword.Password);
    }

    [Fact]
    public async Task Recovery_profiles_and_security_questions_that_cant_work_are_refused_and_good_ones_apply_at_once()
    {
        var session = await Broker.SignInAsync(_time);

        var profile = await SaveAsync(session, "Recovery", new Dictionary<string, object?>
        {
            ["Profiles"] = new object[] { new Dictionary<string, object?> { ["Name"] = "Admins", ["AllowProtectedAccounts"] = true, ["EmailCode"] = "Off", ["CorrectAnswersRequired"] = 0 } },
        });
        var questions = await SaveAsync(session, "SecurityQuestions", new Dictionary<string, object?> { ["QuestionsToSet"] = 2, ["QuestionsToAsk"] = 3 });
        Assert.Equal(["Profiles[0].CorrectAnswersRequired"], profile.Errors.Select(error => error.Field));
        Assert.Equal(["QuestionsToAsk"], questions.Errors.Select(error => error.Field));

        var methods = await SaveAsync(session, "Recovery", new Dictionary<string, object?>
        {
            ["Profiles"] = new object[] { new Dictionary<string, object?> { ["Name"] = "Admins", ["AllowProtectedAccounts"] = true, ["EmailCode"] = "Off" } },
        });
        Assert.Equal(
            ["Profiles[0].EmailCode", "Profiles[0].PushCode", "Profiles[0].SecurityQuestions", "Profiles[0].Authenticator", "Profiles[0].AllowProtectedAccounts"],
            methods.Errors.Select(error => error.Field));

        var saved = await SaveAsync(session, "Recovery", new Dictionary<string, object?>
        {
            ["Enabled"] = true,
            ["Profiles"] = new object[]
            {
                new Dictionary<string, object?>
                {
                    ["Name"] = "Admins", ["Groups"] = new List<string> { "Domain Admins" }, ["AllowProtectedAccounts"] = true, ["SecurityQuestions"] = "Required",
                },
            },
        });
        Assert.True(saved.Saved);
        var check = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Recovery", RecoveryProfileCheckAction.Key, "jordan.langley")))
            .PayloadAs<SettingsActionResult>()!;
        Assert.Contains("'Everyone else'", check.Message, StringComparison.Ordinal);
        Assert.Contains("a code by email (required)", check.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_recovery_profile_group_that_isnt_in_the_directory_is_refused_and_check_a_user_says_why()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true, "Profiles": [ { "Name": "Staff", "Groups": [ "Domain Userz" ], "SecurityQuestions": "Required" } ] } }""");
        var session = await Broker.SignInAsync(_time);

        var saved = await SaveAsync(session, "Recovery", new Dictionary<string, object?>
        {
            ["Enabled"] = true,
            ["Profiles"] = new object[] { new Dictionary<string, object?> { ["Name"] = "Staff", ["Groups"] = new List<string> { "Domain Users", "Domain Userz" } } },
        });
        var check = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Recovery", RecoveryProfileCheckAction.Key, "jordan.langley")))
            .PayloadAs<SettingsActionResult>()!;

        Assert.False(saved.Saved);
        var error = Assert.Single(saved.Errors);
        Assert.Equal("Profiles[0].Groups", error.Field);
        Assert.Contains("Domain Userz", error.Message, StringComparison.Ordinal);
        Assert.False(check.Succeeded);
        Assert.Contains("the group 'Domain Userz' in the recovery profile 'Staff' wasn't found", check.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_a_user_shows_the_profile_or_why_there_is_none_and_the_answer_key_status()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true, "EmailCode": "Off", "SecurityQuestions": "Required" }, "SecurityQuestions": { "Enabled": true } }""");
        var admin = _directory.Add("1300", "dana.admin", null, adminCount: 1);
        var session = await Broker.SignInAsync(_time);

        async Task<SettingsActionResult> CheckAsync(string section, string key, string? input) =>
            (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, section, key, input))).PayloadAs<SettingsActionResult>()!;

        var jordan = await CheckAsync("Recovery", RecoveryProfileCheckAction.Key, "jordan.langley");
        var protectedAccount = await CheckAsync("Recovery", RecoveryProfileCheckAction.Key, admin.SamAccountName);
        var nobody = await CheckAsync("Recovery", RecoveryProfileCheckAction.Key, "nobody.here");
        var key = await CheckAsync("SecurityQuestions", Ship.Broker.Core.Questions.AnswerPepperAction.Key, null);

        Assert.False(jordan.Succeeded);
        Assert.Contains("security questions", jordan.Message, StringComparison.Ordinal);
        Assert.Contains("No security answers set up", jordan.Message, StringComparison.Ordinal);
        Assert.Contains("can't complete recovery", jordan.Message, StringComparison.Ordinal);
        Assert.Contains("protected (administrative) account", protectedAccount.Message, StringComparison.Ordinal);
        Assert.Equal("There's no user nobody.here.", nobody.Message);
        Assert.Contains("in memory only", key.Message, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6114);
    }

    [Fact]
    public async Task A_section_policy_json_refuses_shows_no_values_cant_be_saved_and_keeps_what_was_written()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true, "AllowedOu": [ "OU=Staff,DC=example,DC=test" ] } }""");
        var session = await Broker.SignInAsync(_time);

        var recovery = await SectionAsync(session, "Recovery");
        var refused = await UpdateAsync(session, "Recovery", new Dictionary<string, object?> { ["Enabled"] = false });
        var profile = await SaveAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });

        Assert.False(recovery.CanSave);
        Assert.Contains("Recovery:AllowedOu", recovery.Problem, StringComparison.Ordinal);
        Assert.All(recovery.Fields, field => Assert.Null(field.Value));
        Assert.Equal(SettingsErrorCodes.Unreadable, refused.ErrorCode);
        Assert.True(profile.Saved);
        var file = File(_file);
        Assert.Equal("OU=Staff,DC=example,DC=test", file["Recovery"]!["AllowedOu"]![0]!.GetValue<string>());
        Assert.True(file["Recovery"]!["Enabled"]!.GetValue<bool>());
        Assert.False(file["Profile"]!["PhotoEnabled"]!.GetValue<bool>());
        Assert.False((await SectionAsync(session, "Recovery")).CanSave);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8002 && record.Message.Contains("Recovery", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_section_that_breaks_its_rules_at_startup_is_not_used_shows_the_problem_and_can_be_reset()
    {
        // Saved by hand while the broker was stopped: an OU that isn't a distinguished name would hide nobody.
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "People": { "Enabled": true, "ExcludeOus": [ "Service Accounts" ] } }""");
        var session = await Broker.SignInAsync(_time);

        var people = await SectionAsync(session, "People");
        var refused = await UpdateAsync(session, "People", new Dictionary<string, object?> { ["Enabled"] = false });
        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(Ship.Channel.PeopleOperations.Search, new PeopleSearchRequest(session, "ann", 0, PeopleSearchRequest.DefaultPageSize)));

        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8007 && record.Message.Contains("People:ExcludeOus", StringComparison.Ordinal));
        Assert.False(people.CanSave);
        Assert.Contains("People:ExcludeOus", people.Problem, StringComparison.Ordinal);
        Assert.All(people.Fields, field => Assert.Null(field.Value));
        Assert.Equal(SettingsErrorCodes.Unreadable, refused.ErrorCode);
        Assert.Equal("Service Accounts", File(_file)["People"]!["ExcludeOus"]![0]!.GetValue<string>());

        var reset = (await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "People", people.Version))).PayloadAs<SettingsUpdateResult>()!;

        Assert.True(reset.Saved);
        Assert.True(reset.Section!.CanSave);
        Assert.False(File(_file).ContainsKey("People"));
    }

    [Fact]
    public async Task Resetting_a_section_policy_json_refuses_removes_it_and_makes_it_editable_again()
    {
        // A password typed into the file and an unknown name both make the section unreadable.
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Mail": { "Host": "mail.example.test", "Password": "oops", "Future": 3 } }""");
        var session = await Broker.SignInAsync(_time);
        var mail = await SectionAsync(session, "Mail");

        var stale = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Mail", "older"));
        var reset = (await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Mail", mail.Version))).PayloadAs<SettingsUpdateResult>()!;

        Assert.False(mail.CanSave);
        Assert.Equal(SettingsErrorCodes.Conflict, stale.ErrorCode);
        Assert.True(reset.Saved);
        Assert.True(reset.Section!.CanSave);
        Assert.False(File(_file).ContainsKey("Mail"));
        Assert.Equal("SHIP Admins", File(_file)["Admin"]!["Group"]!.GetValue<string>());
        Assert.True((await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["FromName"] = "SHIP" })).Saved);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8001 && record.Message.Contains("reset to defaults", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Resetting_the_admin_section_cant_lock_the_admin_out()
    {
        var session = await Broker.SignInAsync(_time);
        var admin = await SectionAsync(session, "Admin");

        var result = (await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Admin", admin.Version))).PayloadAs<SettingsUpdateResult>()!;

        Assert.False(result.Saved);
        Assert.NotEmpty(result.Errors);
        Assert.Equal("SHIP Admins", File(_file)["Admin"]!["Group"]!.GetValue<string>());
    }

    [Fact]
    public async Task Lists_of_groups_are_saved_and_read_back_replacing_the_default()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.Equal("Default", (await SectionAsync(session, TestProfilesPolicy.SectionName)).Fields
            .Single(field => field.Key == "Profiles").Value!.Value[0].GetProperty("Name").GetString());

        var result = await SaveAsync(session, TestProfilesPolicy.SectionName, new Dictionary<string, object?>
        {
            ["Profiles"] = new object[]
            {
                new Dictionary<string, object?> { ["Name"] = "Staff", ["Groups"] = new List<string> { "Staff" }, ["Methods"] = 2 },
                new Dictionary<string, object?> { ["Name"] = "Family" },
            },
        });

        var profiles = result.Section!.Fields.Single(field => field.Key == "Profiles").Value!.Value;
        Assert.Equal(["Staff", "Family"], profiles.EnumerateArray().Select(profile => profile.GetProperty("Name").GetString()));
        Assert.Equal(["Staff"], profiles[0].GetProperty("Groups").EnumerateArray().Select(group => group.GetString()));
        Assert.Equal(2, File(_file)[TestProfilesPolicy.SectionName]!["Profiles"]!.AsArray().Count);

        var emptied = await SaveAsync(session, TestProfilesPolicy.SectionName, new Dictionary<string, object?> { ["Profiles"] = Array.Empty<object>() });
        Assert.Equal(0, emptied.Section!.Fields.Single(field => field.Key == "Profiles").Value!.Value.GetArrayLength());
    }

    [Fact]
    public async Task Admins_cannot_lock_themselves_out()
    {
        var session = await Broker.SignInAsync(_time);

        var other = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "Staff" });
        var none = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = null });

        Assert.Contains("lock you out", Assert.Single(other.Errors).Message, StringComparison.Ordinal);
        Assert.Equal("Group", Assert.Single(none.Errors).Field);
        Assert.Equal("SHIP Admins", File(_file)["Admin"]!["Group"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_rename_racing_a_new_admin_group_is_judged_against_the_new_group()
    {
        _directory.GroupMembers["Staff"] = [FakeDirectory.Jordan.Sid];
        var session = await Broker.SignInAsync(_time);
        Task<BrokerResponse>? rename = null;
        var checks = 0;
        _directory.BeforeMembershipCheck = async () =>
        {
            // While Settings checks Jordan is in Staff, about to make it the admin group, he renames Staff.
            if (Interlocked.Increment(ref checks) == 3)
            {
                rename = SendAsync(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(session, FakeDirectory.StaffGroupId.ToString("D"),
                    [new AdminAttributeEdit("sAMAccountName", ["Staff"], ["Former Staff"])]));
                await Task.Delay(100);
            }
        };

        var saved = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "Staff" });
        var renamed = await rename!;

        Assert.Empty(saved.Errors);
        Assert.Equal(AdminErrorCodes.SelfAction, renamed.ErrorCode);
        Assert.Equal("Staff", _directory.Object(FakeDirectory.StaffGroupId).Text("sAMAccountName"));
    }

    [Fact]
    public async Task Another_admins_rename_racing_a_new_admin_group_is_judged_against_the_new_group()
    {
        // Another admin makes Staff the admin group while Jordan renames Staff.
        var second = new DirectoryAccount("S-1-5-21-100-200-300-1201", "second.admin", "second.admin@example.test", "Second Admin",
            "CN=Second Admin,CN=Users,DC=example,DC=test", true);
        _directory.Replace(second);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Add(second.Sid);
        // Jordan is in Staff too, so he stays an admin once it's the admin group.
        _directory.GroupMembers["Staff"] = [second.Sid, FakeDirectory.Jordan.Sid];
        var jordan = await Broker.SignInAsync(_time);
        var other = await Broker.SignInAsync(_time, "second.admin");
        Task<BrokerResponse>? rename = null;
        var checks = 0;
        _directory.BeforeMembershipCheck = async () =>
        {
            // The second admin's save reads the section, checks they're an admin, then that they're in Staff: then Jordan renames.
            if (Interlocked.Increment(ref checks) == 3)
            {
                rename = SendAsync(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(jordan, FakeDirectory.StaffGroupId.ToString("D"),
                    [new AdminAttributeEdit("sAMAccountName", ["Staff"], ["Former Staff"])]));
                await Task.Delay(100);
            }
        };

        var saved = await SaveAsync(other, "Admin", new Dictionary<string, object?> { ["Group"] = "Staff" });
        var renamed = await rename!;

        Assert.Empty(saved.Errors);
        Assert.Equal(AdminErrorCodes.SelfAction, renamed.ErrorCode);
        Assert.Equal("Staff", _directory.Object(FakeDirectory.StaffGroupId).Text("sAMAccountName"));
    }

    [Fact]
    public async Task A_removal_racing_a_new_admin_group_is_judged_against_the_new_group()
    {
        // Jordan is in Staff directly, and is about to make Staff the admin group.
        _directory.GroupMembers["Staff"] = [FakeDirectory.Jordan.Sid];
        var session = await Broker.SignInAsync(_time);
        var jordan = FakeDirectory.JordanAsTarget.Summary.Id;
        Task<BrokerResponse>? removal = null;
        var checks = 0;
        _directory.BeforeMembershipCheck = async () =>
        {
            // While Settings checks Jordan is in the new group (after reading the section and the save's own admin check), he
            // removes himself from it, judged against the old one.
            if (Interlocked.Increment(ref checks) == 3)
            {
                removal = SendAsync(AdminObjectOperations.ChangeMembership,
                    new AdminMembershipChangeRequest(session, [FakeDirectory.StaffGroupId.ToString("D")], [jordan.ToString("D")], Add: false));
                await Task.Delay(100);
            }
        };

        var saved = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "Staff" });
        var removed = await removal!;

        Assert.Empty(saved.Errors);
        Assert.Equal(AdminErrorCodes.SelfAction, removed.ErrorCode);
        Assert.Contains(FakeDirectory.JordanAsTarget.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
    }

    [Fact]
    public async Task Allowed_networks_must_be_ranges_and_include_the_address_of_the_admin_saving_them()
    {
        var session = await Broker.SignInAsync(_time) with { ClientAddress = "192.168.1.20" };

        var malformed = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "192.168.1.0/24", "192.168.1.5/24" } });
        var shorthand = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "10.1/16" } });
        var octal = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "192.168.1.0/24", "192.168.010.0/24" } });
        var elsewhere = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "10.0.0.0/8", "fd00::/8" } });
        var unknown = await SaveAsync(session with { ClientAddress = null }, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "192.168.1.0/24" } });
        var home = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "192.168.1.0/24", "fd00::/8" } });

        Assert.Equal("AllowedNetworks", Assert.Single(malformed.Errors).Field);
        Assert.Contains("192.168.1.5/24", malformed.Errors[0].Message, StringComparison.Ordinal);
        Assert.Equal("AllowedNetworks", Assert.Single(shorthand.Errors).Field);
        Assert.Contains("192.168.010.0/24", Assert.Single(octal.Errors).Message, StringComparison.Ordinal);
        Assert.Contains("192.168.1.20", Assert.Single(elsewhere.Errors).Message, StringComparison.Ordinal);
        Assert.Equal("AllowedNetworks", Assert.Single(unknown.Errors).Field);
        Assert.Empty(home.Errors);
        Assert.Equal(2, File(_file)["Admin"]!["AllowedNetworks"]!.AsArray().Count);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 7601));
    }

    [Fact]
    public async Task The_admin_group_cant_become_one_that_takes_in_everyone_but_an_old_one_doesnt_block_other_changes()
    {
        _directory.GroupMembers["Domain Users"] = [FakeDirectory.Jordan.Sid];
        var session = await Broker.SignInAsync(_time);

        var broad = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["Group"] = "Domain Users" });
        Assert.Equal("Group", Assert.Single(broad.Errors).Field);
        Assert.Contains("everyone", broad.Errors[0].Message, StringComparison.Ordinal);
        Assert.Equal("SHIP Admins", File(_file)["Admin"]!["Group"]!.GetValue<string>());

        // Written by hand before this rule: other admin settings can still be saved.
        _file.Edit("""{ "Admin": { "Group": "Domain Users" } }""");
        Assert.True((await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowSelfChanges"] = true })).Saved);
    }

    [Fact]
    public async Task A_choice_kept_at_its_default_stays_written_so_the_section_counts_as_set_up()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.False((await SectionAsync(session, "Registration")).IsWritten);
        Assert.Equal(["Group"], (await SectionAsync(session, "Admin")).Written);

        var anywhere = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Admin", (await SectionAsync(session, "Admin")).Version,
            JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["AllowedNetworks"] = Array.Empty<string>() }), KeepWritten: ["AllowedNetworks"]));
        var off = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Registration", (await SectionAsync(session, "Registration")).Version,
            JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["Enabled"] = false }), KeepWritten: []));
        var unknown = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Mail", (await SectionAsync(session, "Mail")).Version,
            JsonSerializer.SerializeToElement(new Dictionary<string, object?>()), KeepWritten: ["Nope"]));

        Assert.True(anywhere.PayloadAs<SettingsUpdateResult>()!.Saved);
        Assert.Empty(File(_file)["Admin"]!["AllowedNetworks"]!.AsArray());
        Assert.True(off.PayloadAs<SettingsUpdateResult>()!.Section!.IsWritten);
        Assert.Empty(File(_file)["Registration"]!.AsObject());
        Assert.Equal("Nope", Assert.Single(unknown.PayloadAs<SettingsUpdateResult>()!.Errors).Field);
        Assert.False(File(_file).ContainsKey("Mail"));

        // Later saves keep what was written, even back at its default, and the section itself.
        await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["ProtectedActionMaxSignInAge"] = "00:10:00" });
        await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["MaxPerHour"] = 5 });
        await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["MaxPerHour"] = 10 });

        Assert.True((await SectionAsync(session, "Admin")).IsSettingWritten("AllowedNetworks"));
        Assert.Equal(10, File(_file)["Registration"]!["MaxPerHour"]!.GetValue<int>());
    }

    [Fact]
    public async Task Sections_written_as_flattened_names_count_as_written_and_save_back_as_one_object()
    {
        _file.Write("""
            {
              "Admin:Group": "SHIP Admins", "Registration:Enabled": false, "registration:MaxPerHour": 5, "Mail": { "Host": "mail.example.test" },
              "Recovery": { "AllowedOus": ["OU=Staff,DC=example,DC=test"] }, "Recovery:AllowedOus:1": "OU=Guests,DC=example,DC=test"
            }
            """);
        var session = await Broker.SignInAsync(_time);

        var registration = await SectionAsync(session, "Registration");
        Assert.True(registration.IsWritten);
        Assert.True(registration.IsSettingWritten("Enabled"));
        Assert.True(registration.IsSettingWritten("MaxPerHour"));
        Assert.Equal(["Group"], (await SectionAsync(session, "Admin")).Written);

        await SaveAsync(session, "Registration", new Dictionary<string, object?> { ["MaxPerHour"] = 7 });
        // A save that changes nothing still writes the list back as one, both its items kept.
        await SaveAsync(session, "Recovery", new Dictionary<string, object?>());

        var file = File(_file);
        Assert.False(file.ContainsKey("Registration:Enabled"));
        Assert.False(file.ContainsKey("registration:MaxPerHour"));
        Assert.False(file["Registration"]!["Enabled"]!.GetValue<bool>());
        Assert.Equal(7, file["Registration"]!["MaxPerHour"]!.GetValue<int>());
        Assert.Equal("SHIP Admins", file["Admin:Group"]!.GetValue<string>());
        Assert.False(file.ContainsKey("Recovery:AllowedOus:1"));
        Assert.Equal(["OU=Staff,DC=example,DC=test", "OU=Guests,DC=example,DC=test"], file["Recovery"]!["AllowedOus"]!.AsArray().Select(ou => ou!.GetValue<string>()));

        file = File(_file);
        file.Remove("Registration");
        file["Registration:MaxPerHour"] = 3;
        _file.Write(file.ToJsonString());
        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Registration", (await SectionAsync(session, "Registration")).Version));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.False(reset.PayloadAs<SettingsUpdateResult>()!.Section!.IsWritten);
        Assert.DoesNotContain(File(_file), entry => entry.Key.StartsWith("Registration", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_reset_removes_flattened_names_even_when_they_dont_read_as_one_section()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Mail:Host": "mail.example.test", "Mail:Host:X": "bad" }""");
        var session = await Broker.SignInAsync(_time);
        var mail = await SectionAsync(session, "Mail");
        Assert.True(mail.IsWritten);

        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Mail", mail.Version));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(["Admin"], File(_file).Select(entry => entry.Key));
    }

    [Fact]
    public async Task Allowed_networks_cant_be_turned_on_while_the_portal_trusts_no_proxy_explicitly()
    {
        var session = await Broker.SignInAsync(_time) with { ClientAddress = "192.168.1.20", NoTrustedProxies = true };

        var refused = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string> { "192.168.1.0/24" } });
        var cleared = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["AllowedNetworks"] = new List<string>() });

        Assert.Contains("Ship__Hosting__TrustedProxyNetworks", Assert.Single(refused.Errors).Message, StringComparison.Ordinal);
        Assert.Empty(cleared.Errors);
        Assert.Null(File(_file)["Admin"]!["AllowedNetworks"]);
    }

    [Fact]
    public async Task A_hand_edit_applies_at_once_and_a_broken_one_keeps_the_last_good_settings()
    {
        var session = await Broker.SignInAsync(_time);

        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": true, "CreateIn": "OU=R,DC=example,DC=test", "UpnSuffix": "example.test" } }""");
        Assert.True((await SendAsync(RegistrationOperations.GetSettings, null!)).PayloadAs<RegistrationSettings>()!.Enabled);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8004);

        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": "yes" } }""");
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": false, """);

        Assert.True((await SendAsync(RegistrationOperations.GetSettings, null!)).PayloadAs<RegistrationSettings>()!.Enabled);
        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 8003));
        var overview = await GetAsync(session);
        Assert.Contains("isn't valid JSON", overview.Problem, StringComparison.Ordinal);

        // Saving or resetting from Settings would throw the broken edit away, so both wait until it's fixed by hand.
        var broken = """{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": false, """;
        var save = await UpdateAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });
        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Profile", (await SectionAsync(session, "Profile")).Version));
        Assert.Equal(SettingsErrorCodes.FilePending, save.ErrorCode);
        Assert.Contains("isn't valid JSON", save.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(SettingsErrorCodes.FilePending, reset.ErrorCode);
        Assert.Equal(broken, _file.Read());

        // Once the file reads again, saving works and keeps the fixed edit.
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": false } }""");
        await SaveAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });
        Assert.False(File(_file)["Registration"]!["Enabled"]!.GetValue<bool>());
        Assert.False(File(_file)["Profile"]!["PhotoEnabled"]!.GetValue<bool>());
        Assert.Null((await GetAsync(session)).Problem);
    }

    [Fact]
    public async Task A_hand_edit_saved_while_a_change_is_checked_is_neither_overwritten_nor_paired_with_a_new_password()
    {
        var session = await Broker.SignInAsync(_time);
        var edit = """{ "Admin": { "Group": "SHIP Admins" }, "Mail": { "Host": "edited.example.test" } }""";
        // Written without the watcher's signal, as a save can land between a change event and the broker reading it.
        _whileChecking = () => _file.Write(edit);

        var response = await UpdateAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.example.test" },
            secrets: [new SettingSecretChange("Password", SecretPassword)]);

        Assert.Equal(SettingsErrorCodes.Conflict, response.ErrorCode);
        Assert.Equal(edit, _file.Read());
        Assert.False(_mailPassword.Exists);
        Assert.Equal("edited.example.test", (await SectionAsync(session, "Mail")).Fields.Single(field => field.Key == "Host").Value!.Value.GetString());
    }

    [Fact]
    public async Task A_broken_hand_edit_saved_while_a_reset_is_checked_stops_the_reset()
    {
        var session = await Broker.SignInAsync(_time);
        var profile = await SaveAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });
        var broken = """{ "Admin": { "Group": "SHIP Admins" }, "Profile": { "PhotoEnabld": true } }""";
        _whileChecking = () => _file.Write(broken);

        var response = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(session, "Profile", profile.Section!.Version));

        Assert.Equal(SettingsErrorCodes.FilePending, response.ErrorCode);
        Assert.Contains("Profile:PhotoEnabld", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(broken, _file.Read());
    }

    [Fact]
    public async Task Undoing_a_broken_hand_edit_lets_Settings_save_again()
    {
        var session = await Broker.SignInAsync(_time);
        var good = _file.Read();

        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Profle": {} }""");
        var refused = await UpdateAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });
        _file.Edit(good);
        var saved = await SaveAsync(session, "Profile", new Dictionary<string, object?> { ["PhotoEnabled"] = false });

        Assert.Equal(SettingsErrorCodes.FilePending, refused.ErrorCode);
        Assert.Contains("Profle", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.True(saved.Saved);
    }

    [Theory]
    [InlineData("[ null ]")]
    [InlineData("null")]
    [InlineData("{}")]
    public async Task A_hand_edit_with_a_null_list_or_item_keeps_the_last_good_list(string list)
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test" ] } }""");
        var session = await Broker.SignInAsync(_time);

        _file.Edit($$"""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "AllowedOus": {{list}} } }""");

        var allowed = (await SectionAsync(session, "Recovery")).Fields.Single(field => field.Key == "AllowedOus").Value!.Value;
        Assert.Equal(["OU=Staff,DC=example,DC=test"], allowed.EnumerateArray().Select(item => item.GetString()));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8003 && record.Message.Contains("Recovery:AllowedOus", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""{ "Recovery": { "AllowedOus": "" } }""", "Recovery:AllowedOus")]
    [InlineData("""{ "Recovery": { "AllowedOus": "[]" } }""", "Recovery:AllowedOus")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test", [] ] } }""", "Recovery:AllowedOus")]
    [InlineData("""{ "Recovery": { "AllowedOus": [ {} ] } }""", "Recovery:AllowedOus")]
    [InlineData("""{ "Recovery": { "AllowedOu": [ "OU=Staff,DC=example,DC=test" ] } }""", "Recovery:AllowedOu ")]
    [InlineData("""{ "Recovery": { "NotifyOnReset": null } }""", "Recovery:NotifyOnReset")]
    [InlineData("""{ "Recovery": { "Enabled": false, "enabled": true } }""", "Recovery:enabled")]
    [InlineData("""{ "Recovery": null }""", "Recovery in")]
    [InlineData("""{ "Recovery": [] }""", "Recovery in")]
    [InlineData("""{ "Recovry": {} }""", "Recovry")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ConsoleEnabled": true } }""", "Admin:ConsoleEnabled")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ProtectedActionMaxSignInAge": "15:00" } }""", "Admin:ProtectedActionMaxSignInAge")]
    [InlineData("""{ "Admin": { "Group": "SHIP Admins", "ProtectedActionMaxSignInAge": "24:00:00" } }""", "Admin:ProtectedActionMaxSignInAge")]
    [InlineData("""{ "Mail": { "Security": "StartTls, None" } }""", "Mail:Security")]
    [InlineData("""{ "Mail": { "Security": 2 } }""", "Mail:Security")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ {} ] } }""", "TestProfiles:Profiles")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ [] ] } }""", "TestProfiles:Profiles")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff", "Groups": [ {} ] } ] } }""", "TestProfiles:Profiles:0:Groups")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff", "Methods": null } ] } }""", "TestProfiles:Profiles:0:Methods")]
    [InlineData("""{ "TestProfiles": { "Profiles": [ { "Name": "Staff", "Nope": 1 } ] } }""", "TestProfiles:Profiles:0:Nope")]
    [InlineData("""{ "TestProfiles": { "Limits": null } }""", "TestProfiles:Limits")]
    [InlineData("""{ "TestProfiles": { "Limits": [] } }""", "TestProfiles:Limits")]
    [InlineData("""{ "TestProfiles": { "Limits": { "Tags": "" } } }""", "TestProfiles:Limits:Tags")]
    public async Task A_hand_edit_that_policy_json_refuses_keeps_the_last_good_settings(string edit, string named)
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test" ] } }""");
        var session = await Broker.SignInAsync(_time);
        var document = File(_file);
        foreach (var (key, value) in JsonNode.Parse(edit)!.AsObject())
        {
            document[key] = value?.DeepClone();
        }

        _file.Edit(document.ToJsonString());

        var overview = await GetAsync(session, "Recovery");
        var allowed = Assert.Single(overview.Details).Fields.Single(field => field.Key == "AllowedOus").Value!.Value;
        Assert.Equal(["OU=Staff,DC=example,DC=test"], allowed.EnumerateArray().Select(item => item.GetString()));
        Assert.Contains(named, overview.Problem, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8003);
    }

    [Fact]
    public async Task A_policy_file_that_cant_be_read_at_startup_makes_features_refuse_until_it_is_fixed()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Profile": { "PhotoEnabled": false, "photoEnabled": true } }""");

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(EntraOperations.GetSettings, null!));
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": true, "CreateIn": "OU=R,DC=example,DC=test", "UpnSuffix": "example.test" } }""");
        var fixedFile = await SendAsync(RegistrationOperations.GetSettings, null!);

        Assert.Contains("couldn't be read", refused.Message, StringComparison.Ordinal);
        Assert.True(fixedFile.PayloadAs<RegistrationSettings>()!.Enabled);
    }

    [Fact]
    public async Task A_policy_file_locked_at_startup_counts_as_unreadable_and_applies_once_it_can_be_read()
    {
        var file = new LockablePolicyFile("""{ "Admin": { "Group": "SHIP Admins" }, "Registration": { "Enabled": true, "CreateIn": "OU=R,DC=example,DC=test", "UpnSuffix": "example.test" } }""");
        var broker = TestBroker.Create(_directory, _time, logs: _logs, policyFile: file);

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => broker.SendAsync(_time, EntraOperations.GetSettings, null!));
        file.Unlock();
        var settings = await broker.SendAsync(_time, RegistrationOperations.GetSettings, null!);

        Assert.Contains("couldn't be read", refused.Message, StringComparison.Ordinal);
        Assert.True(settings.PayloadAs<RegistrationSettings>()!.Enabled);
    }

    [Fact]
    public async Task Deleting_a_policy_file_that_couldnt_be_read_at_startup_applies_the_defaults()
    {
        _file.Write("""{ "Admin": { "Group": "SHIP Admins" }, "Profile": { "PhotoEnabled": false, "photoEnabled": true } }""");
        await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(EntraOperations.GetSettings, null!));

        _file.Edit(null);
        var settings = await SendAsync(RegistrationOperations.GetSettings, null!);

        Assert.True(settings.Success, settings.ErrorMessage);
        Assert.False(settings.PayloadAs<RegistrationSettings>()!.Enabled);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8004);
    }

    [Fact]
    public async Task A_blank_list_entry_is_refused_rather_than_dropped()
    {
        // [" "] matches no one; dropping the blank would save [], which means the whole domain.
        var session = await Broker.SignInAsync(_time);
        var before = _file.Read();

        var result = await SaveAsync(session, "Recovery", new Dictionary<string, object?> { ["Enabled"] = true, ["AllowedOus"] = new List<string> { " " } });

        Assert.Equal("AllowedOus[0]", Assert.Single(result.Errors).Field);
        Assert.Equal(before, _file.Read());
    }

    [Fact]
    public async Task Settings_refuse_a_duration_that_isnt_longer_than_zero()
    {
        var session = await Broker.SignInAsync(_time);

        var zero = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["ProtectedActionMaxSignInAge"] = "00:00:00" });
        var days = await SaveAsync(session, "Admin", new Dictionary<string, object?> { ["ProtectedActionMaxSignInAge"] = "15" });

        Assert.Equal("ProtectedActionMaxSignInAge", Assert.Single(zero.Errors).Field);
        Assert.Equal("ProtectedActionMaxSignInAge", Assert.Single(days.Errors).Field);
        Assert.DoesNotContain("ProtectedActionMaxSignInAge", _file.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_test_email_goes_to_the_address_the_admin_typed_and_reports_the_server_error()
    {
        var session = await Broker.SignInAsync(_time);

        var sent = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, " jane@example.test "))).PayloadAs<SettingsActionResult>()!;
        _mailer.Failure = new InvalidOperationException("5.7.8 Authentication credentials invalid");
        var failed = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "jane@example.test"))).PayloadAs<SettingsActionResult>()!;
        var invalid = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "not an address"))).PayloadAs<SettingsActionResult>()!;
        var unknown = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", "format-disk"));

        Assert.True(sent.Succeeded);
        Assert.Equal("jane@example.test", Assert.Single(_mailer.Sent).To);
        Assert.False(failed.Succeeded);
        Assert.Contains("5.7.8 Authentication credentials invalid", failed.Message, StringComparison.Ordinal);
        Assert.False(invalid.Succeeded);
        Assert.Equal(SettingsErrorCodes.UnknownAction, unknown.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8005);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8006);
    }

    [Fact]
    public async Task A_password_that_fails_to_save_leaves_the_old_server_in_place()
    {
        var session = await Broker.SignInAsync(_time);
        await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.example.test", ["Username"] = "ship" },
            [new SettingSecretChange("Password", SecretPassword)]);
        _mailPassword.FailSaves = true;

        await Assert.ThrowsAnyAsync<IOException>(() => UpdateAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.attacker.test" },
            secrets: [new SettingSecretChange("Password", "New-Secret-2")]));

        Assert.Equal("mail.example.test", File(_file)["Mail"]!["Host"]!.GetValue<string>());
        Assert.Equal(SecretPassword, MailCredentials.PasswordFor(_mailPassword, new MailPolicy { Host = "mail.example.test", Username = "ship" }));
    }

    [Fact]
    public async Task A_policy_write_that_fails_after_the_password_was_saved_only_leaves_a_mismatch()
    {
        var file = new FlakyPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        var store = new FakeMailPasswordStore();
        var broker = TestBroker.Create(_directory, _time, policyFile: file, services: services => services.AddMailPasswordStore(store));
        var session = await broker.SignInAsync(_time);
        async Task<BrokerResponse> SaveMailAsync(string host, string password)
        {
            var version = (await broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, "Mail"))).PayloadAs<SettingsOverview>()!.Details[0].Version;
            return await broker.SendAsync(_time, SettingsOperations.Update, new SettingsUpdateRequest(session, "Mail", version,
                JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["Host"] = host, ["Username"] = "ship" }), [new SettingSecretChange("Password", password)]));
        }

        Assert.True((await SaveMailAsync("mail.example.test", SecretPassword)).Success);
        file.FailWrites = true;
        await Assert.ThrowsAnyAsync<IOException>(() => SaveMailAsync("mail.attacker.test", "New-Secret-2"));

        // The policy still names the old server, and the password now there was saved for the new one: nothing is sent.
        var inForce = new MailPolicy { Host = "mail.example.test", Username = "ship" };
        Assert.Contains("mail.example.test", file.Read(), StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(store, inForce));
    }

    [Fact]
    public async Task Pointing_mail_at_another_server_needs_the_password_again()
    {
        var session = await Broker.SignInAsync(_time);
        await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.example.test", ["Username"] = "ship" },
            [new SettingSecretChange("Password", SecretPassword)]);
        var boundTo = _mailPassword.Endpoint;

        var refused = await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.attacker.test" });
        var port = await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Port"] = 2525 });
        var withPassword = await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail2.example.test" },
            [new SettingSecretChange("Password", "Another-Secret-7")]);
        var unrelated = await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["FromName"] = "SHIP" });

        Assert.Equal("Password", Assert.Single(refused.Errors).Field);
        Assert.Contains("Enter the password again", refused.Errors[0].Message, StringComparison.Ordinal);
        Assert.Equal("Password", Assert.Single(port.Errors).Field);
        Assert.True(withPassword.Saved);
        Assert.True(unrelated.Saved);
        Assert.NotEqual(boundTo, _mailPassword.Endpoint);
        Assert.Equal(MailCredentials.Endpoint(new MailPolicy { Host = "mail2.example.test", Username = "ship" }), _mailPassword.Endpoint);
        Assert.Equal("mail2.example.test", File(_file)["Mail"]!["Host"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_hand_edited_mail_server_never_gets_the_stored_password()
    {
        var session = await Broker.SignInAsync(_time);
        await SaveAsync(session, "Mail", new Dictionary<string, object?> { ["Host"] = "mail.example.test", ["Username"] = "ship" },
            [new SettingSecretChange("Password", SecretPassword)]);
        _mailer.SignIn = () => _services!.GetRequiredService<MailCredentials>()
            .PasswordFor(_services!.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<MailPolicy>>().CurrentValue);
        Assert.True((await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "jane@example.test"))).PayloadAs<SettingsActionResult>()!.Succeeded);

        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Mail": { "Host": "mail.attacker.test", "Username": "ship" } }""");
        var result = (await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "jane@example.test"))).PayloadAs<SettingsActionResult>()!;

        Assert.False(result.Succeeded);
        Assert.Contains("Enter the password again", result.Message, StringComparison.Ordinal);
        Assert.Single(_mailer.Sent);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8008 && record.Message.Contains("mail.attacker.test", StringComparison.Ordinal));
    }

    [Fact]
    public void Set_password_binds_the_password_to_the_server_in_the_policy()
    {
        var store = new FakeMailPasswordStore();
        var mail = new MailPolicy { Host = "mail.example.test", Security = MailSecurity.SslOnConnect, Username = "ship" };

        // What `ship-broker mail set-password` does.
        MailCredentials.Save(store, mail, SecretPassword);

        Assert.Equal(MailCredentials.Endpoint(mail), store.Endpoint);
        Assert.Equal(SecretPassword, MailCredentials.PasswordFor(store, new MailPolicy { Host = "MAIL.example.test ", Security = MailSecurity.SslOnConnect, Port = 465, Username = "ship" }));
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(store, new MailPolicy { Host = "mail.example.test", Username = "ship" }));
        Assert.Throws<InvalidOperationException>(() => MailCredentials.PasswordFor(store, new MailPolicy { Host = "mail.example.test", Security = MailSecurity.SslOnConnect, Username = "other" }));
    }

    [Fact]
    public async Task Actions_need_a_recent_sign_in()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));

        var response = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Mail", MailTestAction.Key, "jane@example.test"));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode);
        Assert.Empty(_mailer.Sent);
    }

    [Fact]
    public async Task Pickers_search_as_the_admin_with_the_text_escaped()
    {
        var session = await Broker.SignInAsync(_time);

        var groups = (await SendAsync(SettingsOperations.SearchDirectory, new SettingsDirectorySearchRequest(session, SettingsDirectoryKind.Group, "staff"))).PayloadAs<SettingsDirectorySearchResult>()!;
        await SendAsync(SettingsOperations.SearchDirectory, new SettingsDirectorySearchRequest(session, SettingsDirectoryKind.Attribute, "*)(cn=*"));

        Assert.Equal("Staff", Assert.Single(groups.Entries).Value);
        Assert.Equal(@"(&(objectClass=attributeSchema)(lDAPDisplayName=*\2a\29\28cn=\2a*))", _directory.LastSettingsSearch!.LdapFilter);
        Assert.All(_directory.AdminCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public void Duration_ranges_are_ready_before_the_settings_are_shared_so_checks_at_the_same_time_agree()
    {
        // A range over durations converts its bounds on first use, and two checks doing that at once could see them half
        // converted and throw. Describing the policy converts them before anything else can see the setting.
        var setting = Assert.Single(SettingsSchema.Describe(typeof(TestDurationPolicy)));
        var range = Assert.IsType<RangeAttribute>(Assert.Single(setting.Validators));
        Assert.Equal<object>(TimeSpan.FromMinutes(1), range.Minimum);
        Assert.Equal<object>(TimeSpan.FromHours(8), range.Maximum);

        var problems = new string?[64];
        Parallel.For(0, problems.Length, i =>
            problems[i] = SettingValidation.Problem("Test", [setting], new TestDurationPolicy { Wait = TimeSpan.FromHours(i % 2 == 0 ? 1 : 9) }));

        Assert.All(problems.Where((_, i) => i % 2 == 0), Assert.Null);
        Assert.All(problems.Where((_, i) => i % 2 == 1), problem => Assert.Equal("Test:Wait: Choose between 1 minute and 8 hours.", problem));
    }

    [Fact]
    public void A_pattern_that_runs_out_of_time_refuses_the_setting_instead_of_failing_the_whole_check()
    {
        var setting = new SettingDescriptor
        {
            Property = typeof(TestPatternPolicy).GetProperty(nameof(TestPatternPolicy.Name))!,
            Label = "Name",
            Kind = SettingKind.Text,
            ValueType = typeof(string),
            Validators = [new RegularExpressionAttribute("^(a+)+$") { MatchTimeoutInMilliseconds = 1 }],
        };

        var problem = SettingValidation.Problem("Test", [setting], new TestPatternPolicy { Name = new string('a', 40) + "!" });

        Assert.Equal("Test:Name: This took too long to check. Try again.", problem);
    }
}

/// <summary>A setting with a range over durations, described only by the test that checks how such ranges are set up.</summary>
internal sealed class TestDurationPolicy
{
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan Wait { get; set; } = TimeSpan.FromMinutes(5);
}

internal sealed class TestPatternPolicy
{
    public string? Name { get; set; }
}

/// <summary>A policy file another program holds open (reads fail) until <see cref="Unlock"/>.</summary>
internal sealed class LockablePolicyFile(string text) : IPolicyFile
{
    private readonly InMemoryPolicyFile _inner = new(text);
    private bool _locked = true;

    public string? Read() => _locked ? throw new IOException("The process cannot access the file because it is being used by another process.") : _inner.Read();

    public void Write(string text) => _inner.Write(text);

    public Microsoft.Extensions.Primitives.IChangeToken Watch() => _inner.Watch();

    /// <summary>The other program lets go of the file, which the watcher notices.</summary>
    public void Unlock()
    {
        _locked = false;
        _inner.Edit(_inner.Read());
    }
}

/// <summary>Runs a callback while a change is being checked, to play something that happens meanwhile.</summary>
internal sealed class CallbackCheck(Action callback) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        callback();
        return Task.FromResult<IReadOnlyList<SettingFieldError>>([]);
    }
}

/// <summary>A policy class shaped like the ones other features add (lists of groups of settings), to prove the schema is generic.</summary>
[SettingsSection("Test profiles", Order = 99)]
internal sealed class TestProfilesPolicy
{
    public const string SectionName = "TestProfiles";

    [Display(Name = "Profiles", Description = "Who gets which methods.")]
    public IReadOnlyList<TestProfile> Profiles { get; set; } = [new TestProfile { Name = "Default" }];

    [Display(Name = "Limits")]
    public TestLimits Limits { get; set; } = new();
}

internal sealed class TestProfile
{
    [Display(Name = "Name", Order = 1)]
    [Required]
    [MaxLength(40)]
    public string Name { get; set; } = string.Empty;

    [Display(Name = "Groups", Order = 2)]
    [SettingEditor(SettingEditor.Group)]
    public IReadOnlyList<string> Groups { get; set; } = [];

    [Display(Name = "Methods", Order = 3)]
    [Range(1, 10)]
    public int Methods { get; set; } = 1;
}

internal sealed class TestLimits
{
    [Range(1, 100)]
    public int PerHour { get; set; } = 5;

    public IReadOnlyList<string> Tags { get; set; } = ["a"];
}

/// <summary>A policy file whose writes can be made to fail, like a full disk.</summary>
internal sealed class FlakyPolicyFile(string text) : IPolicyFile
{
    private readonly InMemoryPolicyFile _inner = new(text);

    public bool FailWrites { get; set; }

    public string? Read() => _inner.Read();

    public void Write(string text)
    {
        if (FailWrites)
        {
            throw new IOException("There is not enough space on the disk.");
        }

        _inner.Write(text);
    }

    public Microsoft.Extensions.Primitives.IChangeToken Watch() => _inner.Watch();

    public void Edit(string text) => _inner.Edit(text);
}
