using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Settings;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>
/// Not a test: serves the whole portal against the fake directory on http://127.0.0.1:5400 (or $SHIP_DEV_PORT) for clicking through the UI.
/// Settings (/settings) can be clicked through too: saved changes stay in memory and apply at once.
/// Run it with <c>dotnet test --project tests/Ship.Tests -- --filter-method "*Serve_the_portal_for_manual_testing*" --xunit-info --explicit only</c>
/// and stop it with Ctrl+C. Sign in as josh.lovelace (an admin) or jane.doe with <see cref="FakeDirectory.Password"/>;
/// one-time codes are written to %TEMP%\ship-dev-mail.txt. Security questions are on: set them up in My profile, then try
/// Forgot password with a code, the questions, or (for dana.admin, a protected account) both.
/// </summary>
public class DevHarness
{
    [Fact(Explicit = true)]
    public async Task Serve_the_portal_for_manual_testing()
    {
        var policy = new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["Registration:Enabled"] = "true",
            ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
            ["Registration:UpnSuffix"] = "example.test",
            ["Recovery:Enabled"] = "true",
            ["Recovery:AllowedOus:0"] = "OU=Staff,DC=example,DC=test",
            ["Recovery:AllowedOus:1"] = "CN=Users,DC=example,DC=test",
            ["Recovery:EmailCode"] = "Optional",
            ["Recovery:SecurityQuestions"] = "Optional",
            ["Recovery:Profiles:0:Name"] = "Administrators",
            ["Recovery:Profiles:0:Groups:0"] = "Domain Admins",
            ["Recovery:Profiles:0:AllowProtectedAccounts"] = "true",
            ["Recovery:Profiles:0:EmailCode"] = "Required",
            ["Recovery:Profiles:0:SecurityQuestions"] = "Required",
            ["SecurityQuestions:Enabled"] = "true",
            ["SecurityQuestions:PromptAfterSignIn"] = "true",
            ["SecurityQuestions:AllowCustomQuestions"] = "true",
            ["SecurityQuestions:QuestionsToSet"] = "3",
            ["SecurityQuestions:Questions:0"] = "What street did you grow up on?",
            ["SecurityQuestions:Questions:1"] = "What was the name of your first pet?",
            ["SecurityQuestions:Questions:2"] = "What was the name of your first school?",
            ["SecurityQuestions:Questions:3"] = "In what city were you born?",
            ["SecurityQuestions:Questions:4"] = "What was the make of your first car?",
            // Settings: every section has something to look at; mail "sends" to the file below.
            ["Mail:Host"] = "mail.example.test",
            ["Mail:From"] = "ship@example.test",
            ["Mail:Username"] = "ship@example.test",
            ["Profile:EditableAttributes:0"] = "otherMailbox",
            ["Profile:EditableAttributes:1"] = "mobile",
        };
        // SHIP_DEV_PORT lets several worktrees run a harness at once; the channel uses the next port up.
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"));
        factory.UseKestrel();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: policy,
            brokerServices: services =>
            {
                services.AddSingleton<IBrokerMailer>(new FileMailer());
                services.AddSingleton<ISettingSecret>(new FakeSecret(MailPolicy.SectionName, nameof(MailPolicy.Password)));
            },
            factory: factory);
        portal.Directory.Add("1201", "dana.admin", "dana@personal.example", adminCount: 1, groups: [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);
        await Task.Delay(Timeout.Infinite, TestContext.Current.CancellationToken);
    }

    private sealed class FileMailer : IBrokerMailer
    {
        private static readonly string Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ship-dev-mail.txt");

        public bool IsConfigured => true;

        public Task SendAsync(BrokerMail mail, CancellationToken cancellationToken) =>
            File.AppendAllTextAsync(Path, $"--- {DateTime.Now:T} to {mail.To}: {mail.Subject}\n{mail.TextBody}\n", cancellationToken);
    }
}
