using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.PwmImport;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PwmImportTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" } }""");
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, logs: _logs, policyFile: _file);

    /// <summary>A made-up configuration shaped like a small family's PWM 2.0 setup (no real hosts or secrets).</summary>
    public static byte[] Sample() => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Broker", "PwmConfiguration.sample.xml"));

    /// <summary>A minimal PWM configuration with these settings (key, syntax, values, profile).</summary>
    private static byte[] Configuration(params (string Key, string Syntax, string[] Values, string? Profile)[] settings)
    {
        var xml = new StringBuilder("""<?xml version="1.0" encoding="UTF-8"?><PwmConfiguration pwmVersion="2.0.8" xmlVersion="5"><settings>""");
        foreach (var (key, syntax, values, profile) in settings)
        {
            xml.Append(System.Globalization.CultureInfo.InvariantCulture, $"""<setting key="{key}" syntax="{syntax}"{(profile is null ? string.Empty : $" profile=\"{profile}\"")}>""");
            foreach (var value in values)
            {
                xml.Append("<value><![CDATA[").Append(value).Append("]]></value>");
            }

            xml.Append("</setting>");
        }

        return Encoding.UTF8.GetBytes(xml.Append("</settings></PwmConfiguration>").ToString());
    }

    private async Task<BrokerResponse> PreviewAsync(byte[] file, SessionRequest? session = null)
    {
        session ??= await Broker.SignInAsync(_time);
        return await Broker.SendAsync(_time, PwmImportOperations.Preview, new PwmImportRequest(session, file));
    }

    private async Task<PwmImportPreview> PreviewOkAsync(byte[] file)
    {
        var response = await PreviewAsync(file);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<PwmImportPreview>()!;
    }

    private static PwmImportChange Change(PwmImportPreview preview, string id) => Assert.Single(preview.Changes, change => change.Id == id);

    [Fact]
    public async Task A_PWM_configuration_maps_to_SHIP_settings_and_says_what_it_cannot_import()
    {
        var before = _file.Read();
        var response = await PreviewAsync(Sample());

        Assert.True(response.Success, response.ErrorMessage);
        var preview = response.PayloadAs<PwmImportPreview>()!;
        Assert.Equal("2.0.6", preview.PwmVersion);

        Assert.Equal(
            ["What was the name of your first pet?", "What street did you grow up on?", "What was the make of your first car?", "In what city did you meet your spouse?",
             "What is your favorite family recipe?", "What was your childhood nickname?"],
            Change(preview, "SecurityQuestions.Questions").Value.EnumerateArray().Select(item => item.GetString()));
        Assert.True(Change(preview, "SecurityQuestions.AllowCustomQuestions").Value.GetBoolean());
        Assert.Equal(3, Change(preview, "SecurityQuestions.QuestionsToSet").Value.GetInt32());
        Assert.Equal(2, Change(preview, "SecurityQuestions.QuestionsToAsk").Value.GetInt32());
        Assert.Equal(4, Change(preview, "SecurityQuestions.MinimumAnswerLength").Value.GetInt32());
        Assert.Equal("pwmResponseSet", Change(preview, "SecurityQuestions.Attribute").Value.GetString());
        Assert.False(Change(preview, "SecurityQuestions.PromptAfterSignIn").Value.GetBoolean());
        Assert.Equal(2, Change(preview, "Recovery.CorrectAnswersRequired").Value.GetInt32());

        Assert.True(Change(preview, "Recovery.Enabled").Recommended);
        Assert.Equal("Optional", Change(preview, "Recovery.EmailCode").Value.GetString());
        Assert.Equal("Optional", Change(preview, "Recovery.SecurityQuestions").Value.GetString());
        Assert.Equal(1, Change(preview, "Recovery.MinimumOptionalMethods").Value.GetInt32());
        Assert.Equal(["OU=People,DC=example,DC=test"], Change(preview, "Recovery.AllowedOus").Value.EnumerateArray().Select(item => item.GetString()));

        Assert.Equal("OU=Registered,OU=People,DC=example,DC=test", Change(preview, "Registration.CreateIn").Value.GetString());
        // PWM emailed new users a code first, and so does SHIP now, so registration can be turned on as it was.
        Assert.True(Change(preview, "Registration.Enabled").Recommended);
        Assert.Null(Change(preview, "Registration.Enabled").Note);
        var verify = Change(preview, "Registration.VerifyRecoveryEmail");
        Assert.Equal("Required", verify.Value.GetString());
        Assert.True(verify.Recommended);
        Assert.DoesNotContain(preview.Changes, change => change.Id == "Profile.VerifyRecoveryEmail");
        var suffix = Change(preview, "Registration.UpnSuffix");
        Assert.Equal("example.test", suffix.Value.GetString());
        Assert.True(suffix.Recommended);
        Assert.Contains(preview.Notes, note => note.PwmSetting == "newUser.form (default): mobile" && note.Kind == PwmImportNoteKind.AlreadyMatches);
        Assert.DoesNotContain(preview.Notes, note => note.PwmSetting == "newUser.email.verification");

        Assert.Equal(["otherMailbox", "mobile"], Change(preview, "Profile.EditableAttributes").Value.EnumerateArray().Select(item => item.GetString()));
        Assert.True(Change(preview, "Profile.PhotoEnabled").Value.GetBoolean());

        Assert.Equal("mail.example", Change(preview, "Mail.Host").Value.GetString());
        Assert.Equal(587, Change(preview, "Mail.Port").Value.GetInt32());
        Assert.Equal("StartTls", Change(preview, "Mail.Security").Value.GetString());
        Assert.Equal("STARTTLS", Change(preview, "Mail.Security").ValueText);
        Assert.Equal("noreply@example.test", Change(preview, "Mail.From").Value.GetString());
        Assert.Equal("Example Family Passwords", Change(preview, "Mail.FromName").Value.GetString());

        Assert.Equal("Example Family Passwords", Change(preview, "Branding.SiteName").Value.GetString());
        Assert.Equal("#1f4e79", Change(preview, "Branding.AccentColor").Value.GetString());
        Assert.Contains(preview.Notes, note => note.PwmSetting == "display.css.customStyle" && note.PwmValue!.Contains("family-logo.png", StringComparison.Ordinal));

        var password = Assert.Single(preview.Notes, note => note.PwmSetting == "email.smtp.userpassword");
        Assert.Equal(PwmImportNoteKind.Secret, password.Kind);
        Assert.Null(password.PwmValue);
        Assert.Contains(preview.Notes, note => note.PwmSetting == "idleTimeoutSeconds" && note.PwmValue == "10 minutes");
        Assert.Contains(preview.Notes, note => note.PwmSetting == "password.policy.minimumLength (default)" && note.PwmValue == "12");
        Assert.Contains(preview.Notes, note => note.PwmSetting == "challenge.randomChallenges (default)" && note.PwmValue == "es");
        Assert.Contains("ldap.serverUrls", preview.Unused);
        Assert.DoesNotContain("pwm.publishStats.enable", preview.Unused);

        // Nothing secret (or any value SHIP doesn't use) comes back, and nothing was saved.
        var json = JsonSerializer.Serialize(preview, ChannelProtocol.JsonOptions);
        foreach (var hidden in new[] { "ENC-PW", "FILLER", "dc01.example.test", "pwm-proxy", "$2a$" })
        {
            Assert.DoesNotContain(hidden, json, StringComparison.Ordinal);
        }

        Assert.Equal(before, _file.Read());
        var log = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 8101);
        Assert.Contains("josh.lovelace", log.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_picked_changes_save_through_Settings_with_its_checks_and_audit()
    {
        var session = await Broker.SignInAsync(_time);
        var preview = (await Broker.SendAsync(_time, PwmImportOperations.Preview, new PwmImportRequest(session, Sample()))).PayloadAs<PwmImportPreview>()!;

        var sections = 0;
        foreach (var section in preview.Changes.Where(change => change.Recommended && change.Section != PwmImportChange.BrandingSection).GroupBy(change => change.Section))
        {
            var current = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, section.Key))).PayloadAs<SettingsOverview>()!.Details[0];
            var values = new JsonObject();
            foreach (var change in section)
            {
                values[change.Setting] = JsonNode.Parse(change.Value.GetRawText());
            }

            var saved = await Broker.SendAsync(_time, SettingsOperations.Update,
                new SettingsUpdateRequest(session, section.Key, current.Version, JsonSerializer.SerializeToElement(values)));

            Assert.True(saved.Success, saved.ErrorMessage);
            var result = saved.PayloadAs<SettingsUpdateResult>()!;
            Assert.True(result.Saved, string.Join(", ", result.Errors.Select(error => $"{error.Field}: {error.Message}")));
            sections++;
        }

        var policy = JsonNode.Parse(_file.Read()!)!;
        Assert.Equal("mail.example", policy["Mail"]!["Host"]!.GetValue<string>());
        Assert.Equal("OU=Registered,OU=People,DC=example,DC=test", policy["Registration"]!["CreateIn"]!.GetValue<string>());
        Assert.Equal("Optional", policy["Recovery"]!["EmailCode"]!.GetValue<string>());
        Assert.Equal(6, policy["SecurityQuestions"]!["Questions"]!.AsArray().Count);
        Assert.Equal(sections, _logs.GetSnapshot().Count(record => record.Id.Id == 8001));
        Assert.True(sections >= 4);

        // Read again, what's now saved shows as unchanged and isn't picked.
        var again = (await Broker.SendAsync(_time, PwmImportOperations.Preview, new PwmImportRequest(session, Sample()))).PayloadAs<PwmImportPreview>()!;
        var host = Change(again, "Mail.Host");
        Assert.True(host.Unchanged);
        Assert.False(host.Recommended);
        Assert.Equal("mail.example", host.CurrentText);
    }

    [Theory]
    [InlineData("""<?xml version="1.0"?><!DOCTYPE PwmConfiguration [<!ENTITY x SYSTEM "file:///C:/Windows/win.ini">]><PwmConfiguration><settings>&x;</settings></PwmConfiguration>""", "DTD")]
    [InlineData("""<?xml version="1.0"?><!DOCTYPE a [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><PwmConfiguration>&b;</PwmConfiguration>""", "DTD")]
    [InlineData("""<settings><setting key="a"/></settings>""", "isn't a PWM configuration")]
    [InlineData("""{ "Admin": { "Group": "Everyone" } }""", "isn't valid XML")]
    public async Task Files_that_are_not_safe_PWM_configurations_are_refused(string file, string reason)
    {
        var response = await PreviewAsync(Encoding.UTF8.GetBytes(file));

        Assert.Equal(PwmImportErrorCodes.NotPwmConfiguration, response.ErrorCode);
        Assert.Contains(reason, response.ErrorMessage, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 8102);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 8101);
    }

    [Fact]
    public async Task Deeply_nested_files_are_refused_before_a_document_is_built()
    {
        // Nesting tens of thousands deep inside a value would make reading its text recurse until the broker died.
        const int depth = 50_000;
        var xml = new StringBuilder("<?xml version=\"1.0\"?><PwmConfiguration><settings><setting key=\"email.smtp.address\" syntax=\"STRING\"><value>");
        xml.Insert(xml.Length, "<a>", depth).Append("mail.example").Insert(xml.Length, "</a>", depth);
        xml.Append("</value></setting></settings></PwmConfiguration>");
        Assert.True(xml.Length < PwmImportRequest.MaxBytes);

        var response = await PreviewAsync(Encoding.UTF8.GetBytes(xml.ToString()));

        Assert.Equal(PwmImportErrorCodes.NotPwmConfiguration, response.ErrorCode);
        Assert.Contains($"more than {PwmConfiguration.MaxDepth} deep", response.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_text_directly_inside_a_value_is_read_and_reading_can_be_cancelled()
    {
        var file = Encoding.UTF8.GetBytes(
            "<?xml version=\"1.0\"?><PwmConfiguration><settings>" +
            "<setting key=\"email.smtp.address\" syntax=\"STRING\"><value>mail.<b>example</b></value></setting>" +
            "<setting key=\"email.smtp.port\" syntax=\"NUMERIC\"><value>587</value></setting>" +
            "</settings></PwmConfiguration>");

        var configuration = PwmConfiguration.Read(file, TestContext.Current.CancellationToken);

        Assert.Empty(Assert.Single(configuration.Settings, setting => setting.Key == "email.smtp.address").Values);
        Assert.Equal("587", Assert.Single(Assert.Single(configuration.Settings, setting => setting.Key == "email.smtp.port").Values).Text);
        Assert.Throws<OperationCanceledException>(() => PwmConfiguration.Read(Sample(), new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task Only_admins_who_signed_in_recently_can_import()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(16));
        var old = await PreviewAsync(Sample(), session);
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        var notAdmin = await PreviewAsync(Sample(), await Broker.SignInAsync(_time));
        var tooLarge = await PreviewAsync(new byte[PwmImportRequest.MaxBytes + 1]);

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, old.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, notAdmin.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, tooLarge.ErrorCode);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 8101);
    }

    [Fact]
    public async Task Anything_that_would_make_SHIP_less_careful_than_PWM_is_left_out_or_not_picked()
    {
        var preview = await PreviewOkAsync(Configuration(
            ("recovery.queryMatch", "USER_PERMISSION", ["""{type:"ldapGroup","ldapBase":"CN=Kids,OU=Groups,DC=example,DC=test"}"""], "default"),
            ("recovery.verificationMethods", "VERIFICATION_METHOD", ["""{"methodSettings":{"TOKEN":{"enabledState":"required"},"ATTRIBUTES":{"enabledState":"required"}},"minOptionalRequired":0}"""], "default"),
            ("email.smtp.type", "SELECT", ["SMTP"], "default"),
            ("email.default.fromAddress", "STRING", ["not an address"], null),
            ("challenge.randomChallenges", "CHALLENGE", ["""{"text":"What is your favorite color?","adminDefined":true}""", """{"text":"broken""", """{"text":"x","text":"y"}"""], "default")));

        Assert.DoesNotContain(preview.Changes, change => change.Id == "Recovery.Enabled");
        Assert.DoesNotContain(preview.Changes, change => change.Id == "Recovery.AllowedOus");
        Assert.Contains(preview.Notes, note => note.PwmSetting == "recovery.enable" && note.Reason.Contains("members of the group CN=Kids", StringComparison.Ordinal));
        var emailCode = Change(preview, "Recovery.EmailCode");
        Assert.Equal("Required", emailCode.Value.GetString());
        Assert.False(emailCode.Recommended);
        Assert.Contains("answers from directory attributes", emailCode.Note, StringComparison.Ordinal);
        Assert.False(Change(preview, "Mail.Security").Recommended);
        Assert.DoesNotContain(preview.Changes, change => change.Id == "Mail.From");
        Assert.Equal(["What is your favorite color?"], Change(preview, "SecurityQuestions.Questions").Value.EnumerateArray().Select(item => item.GetString()));
        Assert.Contains(preview.Notes, note => note.PwmSetting == "challenge.randomChallenges (default)" && note.Reason.StartsWith("2 values couldn't be read", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Recovery_and_profile_editing_are_not_turned_on_for_you_with_fewer_checks_than_PWM_made()
    {
        var preview = await PreviewOkAsync(Configuration(
            ("recovery.verificationMethods", "VERIFICATION_METHOD", ["""{"methodSettings":{"CHALLENGE_RESPONSES":{"enabledState":"required"},"ATTRIBUTES":{"enabledState":"required"}}}"""], "default"),
            ("updateAttributes.enable", "BOOLEAN", ["true"], null),
            ("updateAttributes.queryMatch", "USER_PERMISSION", ["""{type:"ldapGroup","ldapBase":"CN=Parents,OU=Groups,DC=example,DC=test"}"""], "default"),
            ("updateAttributes.form", "FORM", ["""{"name":"mobile","type":"tel"}"""], "default"),
            ("newUser.enable", "BOOLEAN", ["true"], null),
            ("newUser.sms.verification", "BOOLEAN", ["true"], "default"),
            ("challenge.requiredChallenges", "CHALLENGE", ["""{"text":"What is your library card number?","adminDefined":true}"""], "default")));

        var enabled = Change(preview, "Recovery.Enabled");
        Assert.True(enabled.Value.GetBoolean());
        Assert.False(enabled.Recommended);
        Assert.Contains("answers from directory attributes", enabled.Note, StringComparison.Ordinal);
        Assert.False(Change(preview, "Recovery.SecurityQuestions").Recommended);
        Assert.False(Change(preview, "Profile.EditableAttributes").Recommended);
        Assert.Contains("only let some people", Change(preview, "Profile.EditableAttributes").Note, StringComparison.Ordinal);

        // PWM also checked new users' phone numbers, which SHIP can't; their email addresses (PWM's default) it can.
        Assert.False(Change(preview, "Registration.Enabled").Recommended);
        Assert.Contains("checked new accounts' phone numbers", Change(preview, "Registration.Enabled").Note, StringComparison.Ordinal);
        Assert.Equal("Required", Change(preview, "Registration.VerifyRecoveryEmail").Value.GetString());

        // Without its random questions in the file, PWM asked two of its own sample questions on top of the required one.
        var correct = Change(preview, "Recovery.CorrectAnswersRequired");
        Assert.Equal(3, correct.Value.GetInt32());
        Assert.False(correct.Recommended);
        Assert.False(Change(preview, "SecurityQuestions.QuestionsToSet").Recommended);
    }

    [Fact]
    public async Task Email_checks_and_authenticator_apps_carry_over_but_never_their_secrets()
    {
        var preview = await PreviewOkAsync(Configuration(
            ("recovery.verificationMethods", "VERIFICATION_METHOD", ["""{"methodSettings":{"TOKEN":{"enabledState":"optional"},"OTP":{"enabledState":"optional"}},"minOptionalRequired":1}"""], "default"),
            ("updateAttributes.enable", "BOOLEAN", ["true"], null),
            ("updateAttributes.form", "FORM", ["""{"name":"otherMailbox","type":"email"}"""], "default"),
            ("updateAttributes.email.verification", "BOOLEAN", ["true"], "default"),
            ("otp.enabled", "BOOLEAN", ["true"], "default"),
            ("otp.secret.recoveryCodes", "NUMERIC", ["8"], "default"),
            ("otp.secret.ldap.attribute", "STRING", ["pwmOtpSecret"], "default"),
            ("otp.forceSetup", "SELECT", ["FORCE"], "default")));
        var encrypted = await PreviewOkAsync(Configuration(
            ("otp.enabled", "BOOLEAN", ["true"], "default"),
            ("otp.secret.encrypt", "BOOLEAN", ["true"], null)));

        Assert.Equal("Required", Change(preview, "Profile.VerifyRecoveryEmail").Value.GetString());
        Assert.True(Change(preview, "Profile.VerifyRecoveryEmail").Recommended);
        Assert.DoesNotContain(preview.Notes, note => note.PwmSetting.StartsWith("updateAttributes.email", StringComparison.Ordinal));

        Assert.Equal("Optional", Change(preview, "Recovery.Authenticator").Value.GetString());
        Assert.True(Change(preview, "Recovery.Authenticator").Recommended);
        Assert.Contains("authenticator apps turned on", Change(preview, "Recovery.Authenticator").Note, StringComparison.Ordinal);
        Assert.True(Change(preview, "Authenticator.Enabled").Value.GetBoolean());
        Assert.Equal(8, Change(preview, "Authenticator.RecoveryCodes").Value.GetInt32());
        Assert.Contains(preview.Notes, note => note.PwmSetting == "otp.forceSetup");

        // PWM's attribute is offered so its authenticators keep working, but not picked: users may be able to write it.
        var storage = Change(preview, "Authenticator.Storage");
        Assert.Equal("DirectoryAttribute", storage.Value.GetString());
        Assert.False(storage.Recommended);
        Assert.Contains("can't write it themselves", storage.Note, StringComparison.Ordinal);
        Assert.Equal("pwmOtpSecret", Change(preview, "Authenticator.Attribute").Value.GetString());
        Assert.DoesNotContain(preview.Changes, change => change.Id == "Authenticator.PwmFormat");

        // Secrets PWM encrypted with its own key can't be read, so nothing points SHIP at them.
        Assert.DoesNotContain(encrypted.Changes, change => change.Id == "Authenticator.Storage");
        Assert.Contains(encrypted.Notes, note => note.PwmSetting == "otp.secret.encrypt" && note.Reason.Contains("set up their authenticator app again", StringComparison.Ordinal));
        Assert.Equal(5, Change(encrypted, "Authenticator.RecoveryCodes").Value.GetInt32());
    }

    [Fact]
    public async Task Everything_offered_for_email_checks_and_authenticator_apps_passes_the_rules_Settings_and_startup_check()
    {
        var session = await Broker.SignInAsync(_time);
        var preview = (await Broker.SendAsync(_time, PwmImportOperations.Preview, new PwmImportRequest(session, Configuration(
            ("recovery.verificationMethods", "VERIFICATION_METHOD", ["""{"methodSettings":{"TOKEN":{"enabledState":"optional"},"OTP":{"enabledState":"optional"}},"minOptionalRequired":2}"""], "default"),
            ("newUser.enable", "BOOLEAN", ["true"], null),
            ("newUser.createContext", "STRING", ["OU=Registered,DC=example,DC=test"], "default"),
            ("updateAttributes.enable", "BOOLEAN", ["true"], null),
            ("updateAttributes.form", "FORM", ["""{"name":"otherMailbox","type":"email"}"""], "default"),
            ("updateAttributes.email.verification", "BOOLEAN", ["true"], "default"),
            ("otp.enabled", "BOOLEAN", ["true"], "default"),
            ("otp.secret.recoveryCodes", "NUMERIC", ["0"], "default"))))).PayloadAs<PwmImportPreview>()!;

        // Everything offered, picked or not, saves as a whole section: what startup would refuse, Settings refuses too.
        foreach (var section in preview.Changes.Where(change => change.Section != PwmImportChange.BrandingSection).GroupBy(change => change.Section))
        {
            var current = (await Broker.SendAsync(_time, SettingsOperations.Get, new SettingsGetRequest(session, section.Key))).PayloadAs<SettingsOverview>()!.Details[0];
            var values = new JsonObject();
            foreach (var change in section)
            {
                values[change.Setting] = JsonNode.Parse(change.Value.GetRawText());
            }

            var saved = (await Broker.SendAsync(_time, SettingsOperations.Update,
                new SettingsUpdateRequest(session, section.Key, current.Version, JsonSerializer.SerializeToElement(values)))).PayloadAs<SettingsUpdateResult>()!;
            Assert.True(saved.Saved, $"{section.Key}: " + string.Join(", ", saved.Errors.Select(error => $"{error.Field}: {error.Message}")));
        }

        var policy = JsonNode.Parse(_file.Read()!)!;
        Assert.Equal("Optional", policy["Recovery"]!["Authenticator"]!.GetValue<string>());
        Assert.Equal(2, policy["Recovery"]!["MinimumOptionalMethods"]!.GetValue<int>());
        Assert.Equal("Required", policy["Profile"]!["VerifyRecoveryEmail"]!.GetValue<string>());
        Assert.Equal("Required", policy["Registration"]!["VerifyRecoveryEmail"]!.GetValue<string>());
        Assert.Equal("DirectoryAttribute", policy["Authenticator"]!["Storage"]!.GetValue<string>());
    }

    [Fact]
    public async Task Recovery_is_not_picked_when_SHIP_could_ask_fewer_questions_than_PWM_did()
    {
        // Three required questions plus PWM's own sample questions (not in the file): PWM asked five, SHIP can't know which.
        var preview = await PreviewOkAsync(Configuration(
            ("challenge.requiredChallenges", "CHALLENGE", ["""{"text":"One?","adminDefined":true}""", """{"text":"Two?","adminDefined":true}""", """{"text":"Three?","adminDefined":true}"""], "default")));
        var unreadable = await PreviewOkAsync(Configuration(
            ("challenge.randomChallenges", "CHALLENGE", ["""{"text":"Fine?","adminDefined":true}""", """{"text":"Broken?"""], "default")));

        var enabled = Change(preview, "Recovery.Enabled");
        Assert.False(enabled.Recommended);
        Assert.Contains("Check how many questions recovery asks", enabled.Note, StringComparison.Ordinal);
        Assert.Equal("Required", Change(preview, "Recovery.SecurityQuestions").Value.GetString());
        Assert.False(Change(unreadable, "Recovery.Enabled").Recommended);
        Assert.False(Change(unreadable, "SecurityQuestions.QuestionsToAsk").Recommended);
    }

    [Fact]
    public async Task Only_the_first_PWM_profile_is_imported_and_its_missing_settings_are_PWM_defaults()
    {
        var preview = await PreviewOkAsync(Configuration(
            ("recovery.profile.list", "PROFILE", ["default", "helpdesk"], null),
            ("recovery.verificationMethods", "VERIFICATION_METHOD", ["""{"methodSettings":{"TOKEN":{"enabledState":"optional"}}}"""], "helpdesk"),
            ("challenge.allowUnlock", "BOOLEAN", ["false"], "helpdesk")));

        // "default" doesn't set them, so it used PWM's defaults: security questions required, unlock on.
        Assert.Equal("Off", Change(preview, "Recovery.EmailCode").Value.GetString());
        Assert.Equal("Required", Change(preview, "Recovery.SecurityQuestions").Value.GetString());
        Assert.True(Change(preview, "Recovery.UnlockOnReset").Value.GetBoolean());
        var profiles = Assert.Single(preview.Notes, note => note.PwmSetting == "recovery.profile.list");
        Assert.Equal("default, helpdesk", profiles.PwmValue);
        Assert.DoesNotContain("recovery.profile.list", preview.Unused);
    }

    [Fact]
    public async Task A_wider_rule_than_SHIP_has_now_is_offered_but_not_picked()
    {
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "AllowedOus": [ "OU=Staff,DC=example,DC=test" ] }, "Registration": { "UpnSuffix": "family.example" } }""");

        var preview = await PreviewOkAsync(Sample());
        var everyone = await PreviewOkAsync(Configuration(("recovery.enable", "BOOLEAN", ["true"], null)));

        Assert.False(Change(preview, "Registration.UpnSuffix").Recommended);
        Assert.Equal("family.example", Change(preview, "Registration.UpnSuffix").CurrentText);
        var allowed = Change(everyone, "Recovery.AllowedOus");
        Assert.Empty(allowed.Value.EnumerateArray());
        Assert.False(allowed.Recommended);
        Assert.Equal("OU=Staff,DC=example,DC=test", allowed.CurrentText);

        // An untouched PWM asked two of its sample questions and needed both right; SHIP is told so.
        Assert.Equal(2, Change(everyone, "Recovery.CorrectAnswersRequired").Value.GetInt32());
        Assert.Equal(4, Change(everyone, "SecurityQuestions.QuestionsToSet").Value.GetInt32());
        Assert.True(Change(everyone, "Recovery.Enabled").Recommended);
    }

    [Fact]
    public async Task PWMs_address_is_where_emails_and_helpdesk_links_point_while_SHIP_has_none()
    {
        var preview = await PreviewOkAsync(Configuration(("pwm.selfURL", "STRING", ["https://passwordreset.example.test/pwm"], null)));

        var portal = Change(preview, "Notifications.PortalAddress");
        var links = Change(preview, "Helpdesk.SetPasswordLinkAddress");
        Assert.Equal(("https://passwordreset.example.test", "https://passwordreset.example.test"), (portal.Value.GetString(), links.Value.GetString()));
        Assert.True(portal.Recommended);
        Assert.True(links.Recommended);
        Assert.Contains("leaves PWM's path off", portal.Note, StringComparison.Ordinal);
        Assert.DoesNotContain(preview.Notes, note => note.PwmSetting == "pwm.selfURL");

        // Never picked over an address SHIP has, and an http address for another machine is refused by Settings' own check.
        _file.Edit("""{ "Admin": { "Group": "SHIP Admins" }, "Notifications": { "PortalAddress": "https://ship.example.test" } }""");
        _broker = null;
        var again = await PreviewOkAsync(Configuration(("pwm.selfURL", "STRING", ["http://passwordreset.example.test/pwm"], null)));
        Assert.False(Change(again, "Notifications.PortalAddress").Recommended);
        Assert.False(Change(again, "Helpdesk.SetPasswordLinkAddress").Recommended);
    }

    [Fact]
    public async Task A_value_the_save_would_refuse_is_shown_with_the_reason_and_not_picked()
    {
        var preview = await PreviewOkAsync(Configuration(
            ("newUser.enable", "BOOLEAN", ["true"], null),
            ("newUser.createContext", "STRING", ["ou=@LDAP:department@,dc=example,dc=test"], "default")));

        // PWM's creation context is a macro, so there's no OU to propose, and turning registration on without one is refused.
        Assert.DoesNotContain(preview.Changes, change => change.Id == "Registration.CreateIn");
        Assert.Contains(preview.Notes, note => note.PwmSetting == "newUser.createContext");
        var enabled = Change(preview, "Registration.Enabled");
        Assert.False(enabled.Recommended);
        Assert.Contains("Choose the OU new accounts go in", enabled.Note, StringComparison.Ordinal);
    }
    [Fact]
    public void PWM_json_is_read_leniently_but_never_guessed_at()
    {
        Assert.True(PwmJson.TryParse("""{type:"ldapAllUsers",'ldapProfileID':'all',n:-1.5e2,list:[true,null]}""", out var node));
        Assert.Equal("ldapAllUsers", PwmJson.Text(node, "type"));
        Assert.Equal("all", PwmJson.Text(node, "ldapProfileID"));
        Assert.Equal(-150, PwmJson.Number(node, "n"));

        Assert.False(PwmJson.TryParse("""{"a":1,"a":2}""", out _));
        Assert.False(PwmJson.TryParse("""{"a":1} trailing""", out _));
        Assert.False(PwmJson.TryParse("""{"a":yes}""", out _));
        Assert.False(PwmJson.TryParse(new string('[', 40) + new string(']', 40), out _));
    }

    [Fact]
    public void The_mapping_needs_no_broker_for_a_dry_run()
    {
        var plan = PwmImportMapper.Map(PwmConfiguration.Read(Sample(), TestContext.Current.CancellationToken));

        Assert.Contains(plan.Proposals, proposal => proposal is { Section: "Mail", Setting: "Host" });
        Assert.Equal("Optional", PwmImportMapper.Describe(plan.Proposals.Single(proposal => proposal is { Section: "Recovery", Setting: "EmailCode" }).Value));
        Assert.DoesNotContain(plan.Notes, note => note.PwmValue?.Contains("ENC-PW", StringComparison.Ordinal) == true);
    }
}
