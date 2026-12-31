using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Mail;

namespace Ship.Tests.Broker;

public class MailTemplateTests
{
    private const string Section = MailTemplates.SectionName;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true } }""");
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, logs: _logs, policyFile: _file, services: services => services.AddSingleton<IBrokerMailer>(_mailer));

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<SettingsUpdateResult> SaveAsync(SessionRequest session, object values)
    {
        var get = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session, Section));
        Assert.True(get.Success, get.ErrorMessage);
        var version = Assert.Single(get.PayloadAs<SettingsOverview>()!.Details).Version;
        var response = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, Section, version, JsonSerializer.SerializeToElement(values)));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SettingsUpdateResult>()!;
    }

    private async Task<BrokerMail> RecoveryCodeMailAsync()
    {
        Assert.True((await SendAsync(RecoveryOperations.Start, new RecoveryStartRequest("jordan.langley", TestBroker.PortalSession))).Success);
        return await _mailer.NextAsync();
    }

    private static object Template(string mail, string? subject = null, string? body = null) => new { Mail = mail, Subject = subject, Body = body };

    [Theory]
    [InlineData(MailTemplateKind.RecoveryCode, "Hi {Name}", null, "{Name} isn't a placeholder this email can use")]
    [InlineData(MailTemplateKind.RecoveryCode, null, "Hi {DisplayName}, {Code} for {Admin}", "{Admin} isn't a placeholder this email can use")]
    [InlineData(MailTemplateKind.RegistrationCode, null, "Hi {DisplayName}, {Code}", "{DisplayName} isn't a placeholder")]
    [InlineData(MailTemplateKind.RecoveryCode, null, "Your code: {Code} {{Code}}", "Braces are only for placeholders")]
    [InlineData(MailTemplateKind.RecoveryCode, null, "Code: {Code} and {code}", "{code} isn't a placeholder")]
    [InlineData(MailTemplateKind.RecoveryCode, "Your code is {Code}", null, "{Code} can't go in the subject")]
    [InlineData(MailTemplateKind.HelpdeskLink, "Your link: {PasswordLink}", null, "{PasswordLink} can't go in the subject")]
    [InlineData(MailTemplateKind.HelpdeskLink, null, "Hi {DisplayName}, call us.", "This email has to include {PasswordLink}.")]
    [InlineData(MailTemplateKind.RecoveryCode, null, "Hi {DisplayName}, here's nothing useful.", "This email has to include {Code}.")]
    [InlineData(MailTemplateKind.RecoveryEmailCode, null, "Confirm it in My profile.", "This email has to include {Code}.")]
    [InlineData(MailTemplateKind.UsernameReminder, null, "Hi {DisplayName}.", "This email has to include {Username}.")]
    [InlineData(MailTemplateKind.RecoveryCode, "Two\nlines", null, "Use one line")]
    public void Only_each_emails_own_placeholders_are_allowed_and_required_ones_must_be_there(MailTemplateKind kind, string? subject, string? body, string problem)
    {
        var template = MailTemplates.Get(kind);

        var found = MailTemplateText.SubjectProblem(template, subject) ?? MailTemplateText.BodyProblem(template, body);

        Assert.NotNull(found);
        Assert.Contains(problem, found, StringComparison.Ordinal);
    }

    [Fact]
    public void Values_are_encoded_and_filled_in_once_so_nothing_in_them_becomes_markup_or_a_placeholder()
    {
        var template = MailTemplates.Get(MailTemplateKind.RecoveryCode);
        var values = new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = "<img src=x onerror=alert(1)> {Code}",
            [MailTemplates.Code] = "12345678",
            [MailTemplates.Username] = "o'brien\r\nBcc: evil@example.test",
        };

        var mail = MailTemplateText.Render(template, "Reset for {DisplayName} / {Username}", "Hello <b>{DisplayName}</b> & co,\n{Username}\n\n  {Code}  \n\nBye.", values);

        Assert.Equal("Reset for <img src=x onerror=alert(1)> {Code} / o'brien Bcc: evil@example.test", mail.Subject);
        Assert.Equal("Hello <b><img src=x onerror=alert(1)> {Code}</b> & co,\no'brien\r\nBcc: evil@example.test\n\n    12345678\n\nBye.\n", mail.Text);
        Assert.Equal(
            $"<div style=\"{MailTemplateText.Style}\"><p>Hello &lt;b&gt;&lt;img src=x onerror=alert(1)&gt; {{Code}}&lt;/b&gt; &amp; co,<br>o&#39;brien\r\nBcc: evil@example.test</p>" +
            $"<p style=\"{MailTemplateText.HighlightStyle}\">12345678</p><p>Bye.</p></div>",
            mail.Html);
    }

    [Theory]
    [InlineData("https://ship.example.test/forgot", "<p><a href=\"https://ship.example.test/forgot\">https://ship.example.test/forgot</a></p>")]
    [InlineData("javascript:alert(1)", "<p>javascript:alert(1)</p>")]
    [InlineData(null, null)]
    public void Only_web_addresses_become_links_and_empty_paragraphs_are_left_out(string? link, string? html)
    {
        var mail = MailTemplateText.Render(MailTemplates.Get(MailTemplateKind.SecurityNotice), null, null, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = "Jane", [MailTemplates.Event] = "Your password was changed", [MailTemplates.What] = "It changed.",
            [MailTemplates.Advice] = "Tell us.", [MailTemplates.ResetLink] = link,
        });

        Assert.Equal("Your password was changed", mail.Subject);
        Assert.Equal(link is null ? "Hi Jane,\n\nIt changed.\n\nTell us.\n" : $"Hi Jane,\n\nIt changed.\n\nTell us.\n\n{link}\n", mail.Text);
        Assert.Equal(link is null ? 3 : 4, mail.Html.Split("<p>").Length - 1);
        if (html is not null)
        {
            Assert.Contains(html, mail.Html, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SHIPs_own_wording_reads_as_it_always_did()
    {
        var mail = MailTemplateText.Render(MailTemplates.Get(MailTemplateKind.RecoveryCode), null, null, new Dictionary<string, string?>
        {
            [MailTemplates.DisplayName] = "Jordan Langley", [MailTemplates.Username] = "jordan.langley", [MailTemplates.Code] = "12345678", [MailTemplates.ExpiresIn] = "15 minutes",
        });

        Assert.Equal("Your password reset code", mail.Subject);
        Assert.Equal(
            "Hi Jordan Langley,\n\n" +
            "Someone asked to reset the password of the account jordan.langley. If that was you, enter this code on the password reset page:\n\n" +
            "    12345678\n\n" +
            "The code works once and expires in 15 minutes.\n\n" +
            "If you didn't ask for this, you can ignore this email: your password hasn't changed. Never share this code with anyone; nobody from IT will ask for it.\n",
            mail.Text);
    }

    [Fact]
    public async Task Saved_wording_goes_out_with_the_values_and_reset_to_default_brings_back_SHIPs_own()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.Replace(FakeDirectory.Jordan with { DisplayName = "Jordan <b>{Code}</b>" });

        var saved = await SaveAsync(session, new
        {
            PortalAddress = "https://ship.example.test",
            Templates = new[] { Template("RecoveryCode", "Reset code for {DisplayName}", "Hi {DisplayName},\n\n{Code}\n\nIt expires in {ExpiresIn}. Go to {PortalAddress}.") },
        });
        Assert.True(saved.Saved, string.Join(" ", saved.Errors.Select(error => error.Message)));
        var policy = JsonNode.Parse(_file.Read()!)![Section]!;
        Assert.Equal("RecoveryCode", policy["Templates"]![0]!["Mail"]!.GetValue<string>());
        Assert.Contains("{PortalAddress}", policy["Templates"]![0]!["Body"]!.GetValue<string>(), StringComparison.Ordinal);

        var custom = await RecoveryCodeMailAsync();
        var code = FakeMailer.CodeIn(custom);
        Assert.Equal("Reset code for Jordan <b>{Code}</b>", custom.Subject);
        Assert.Equal($"Hi Jordan <b>{{Code}}</b>,\n\n    {code}\n\nIt expires in 15 minutes. Go to https://ship.example.test.\n", custom.TextBody);
        Assert.Contains("<p>Hi Jordan &lt;b&gt;{Code}&lt;/b&gt;,</p>", custom.HtmlBody, StringComparison.Ordinal);
        Assert.DoesNotContain(code, custom.Subject, StringComparison.Ordinal);

        Assert.True((await SaveAsync(session, new { Templates = Array.Empty<object>() })).Saved);
        _time.Advance(TimeSpan.FromMinutes(1));
        var standard = await RecoveryCodeMailAsync();
        Assert.Equal("Your password reset code", standard.Subject);
        Assert.Contains("Someone asked to reset the password of the account jordan.langley.", standard.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_portal_address_comes_from_notifications_and_the_old_emails_setting_only_counts_without_it()
    {
        const string Body = "Hi {DisplayName},\n\n{Code}\n\nGo to {PortalAddress}.";
        _file = new($$"""
            { "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true },
              "Notifications": { "PortalAddress": "https://passwords.example.test" },
              "MailTemplates": { "PortalAddress": "https://old.example.test", "Templates": [ { "Mail": "RecoveryCode", "Body": "{{Body.Replace("\n", "\\n", StringComparison.Ordinal)}}" } ] } }
            """);

        var mail = await RecoveryCodeMailAsync();

        Assert.Contains("Go to https://passwords.example.test.", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("old.example.test", mail.TextBody + mail.HtmlBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Saving_refuses_bad_wording_with_the_field_that_needs_fixing_and_writes_nothing()
    {
        var session = await Broker.SignInAsync(_time);
        var before = _file.Read();

        var result = await SaveAsync(session, new
        {
            Templates = new[]
            {
                Template("RecoveryCode", body: "Hi {DisplayName}, no code today."),
                Template("UsernameReminder", subject: "Hello {Unknown}"),
            },
        });
        var duplicate = await SaveAsync(session, new { Templates = new[] { Template("RegistrationCode", "A"), Template("RegistrationCode", "B") } });
        var address = await SaveAsync(session, new { PortalAddress = "javascript:alert(1)" });
        var unknownMail = await SaveAsync(session, new { Templates = new[] { Template("Nope", "A") } });

        Assert.Contains(result.Errors, error => error.Field == "Templates[0].Body" && error.Message.Contains("{Code}", StringComparison.Ordinal));
        Assert.Contains(result.Errors, error => error.Field == "Templates[1].Subject" && error.Message.Contains("{Unknown}", StringComparison.Ordinal));
        Assert.Contains(duplicate.Errors, error => error.Field == "Templates[1].Mail");
        Assert.Contains(address.Errors, error => error.Field == "PortalAddress");
        Assert.Contains(unknownMail.Errors, error => error.Field == "Templates[0].Mail");
        Assert.All(new[] { result, duplicate, address, unknownMail }, outcome => Assert.False(outcome.Saved));
        Assert.Equal(before, _file.Read());
    }

    [Theory]
    [InlineData("""{ "Templates": "oops" }""")]
    [InlineData("""{ "Templates": [ { "Mail": "RecoveryCode", "Body": "No code here" } ] }""")]
    public async Task An_Emails_section_that_cant_be_used_never_stops_codes_from_going_out(string section)
    {
        _file = new InMemoryPolicyFile($$"""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true }, "MailTemplates": {{section}} }""");

        var mail = await RecoveryCodeMailAsync();

        Assert.Equal("Your password reset code", mail.Subject);
        Assert.Matches(@"\b\d{8}\b", mail.TextBody);
    }

    [Fact]
    public async Task A_refused_Emails_section_is_logged_once_not_with_every_email()
    {
        _file = new InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" }, "Recovery": { "Enabled": true }, "MailTemplates": { "Templates": "oops" } }""");

        await RecoveryCodeMailAsync();
        _time.Advance(TimeSpan.FromMinutes(1));
        await RecoveryCodeMailAsync();

        var logged = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 6312);
        Assert.Contains("the Emails settings can't be used", logged.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Send_me_a_test_sends_the_saved_wording_with_sample_values_to_the_admins_own_address()
    {
        var session = await Broker.SignInAsync(_time);
        Assert.True((await SaveAsync(session, new { Templates = new[] { Template("UsernameReminder", "Your {DisplayName} sign-in name") } })).Saved);

        var sent = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, Section, MailTemplates.TestActionKey, "UsernameReminder"));
        var unknown = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, Section, MailTemplates.TestActionKey, "0"));

        Assert.True(sent.PayloadAs<SettingsActionResult>()!.Succeeded);
        Assert.False(unknown.PayloadAs<SettingsActionResult>()!.Succeeded);
        var mail = Assert.Single(_mailer.Sent);
        Assert.Equal(FakeDirectory.Jordan.UserPrincipalName, mail.To);
        Assert.Equal("[Test] Your Jane Doe sign-in name", mail.Subject);
        Assert.Contains("    jane.doe\n", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6310);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6311);

        _mailer.IsConfigured = false;
        var withoutMail = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, Section, MailTemplates.TestActionKey, "RecoveryCode"));
        Assert.Contains("Mail isn't set up", withoutMail.PayloadAs<SettingsActionResult>()!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_admins_with_a_recent_sign_in_can_send_a_test()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromHours(1));

        var stale = await SendAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, Section, MailTemplates.TestActionKey, "RecoveryCode"));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Empty(_mailer.Sent);
    }
}
