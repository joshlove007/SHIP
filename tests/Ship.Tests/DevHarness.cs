using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>
/// Not a test: serves the whole portal against the fake directory on http://127.0.0.1:5400 (or $SHIP_DEV_PORT) for clicking through the UI.
/// Run it with <c>dotnet test --project tests/Ship.Tests -- --filter-method "*Serve_the_portal_for_manual_testing*" --xunit-info --explicit only</c>
/// and stop it with Ctrl+C. Sign in as josh.lovelace (an admin) or jane.doe with <see cref="FakeDirectory.Password"/>;
/// one-time codes are written to %TEMP%\ship-dev-mail.txt. People search is on, with a small org chart around josh.lovelace.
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
            ["People:Enabled"] = "true",
            ["People:ExcludeGroups:0"] = FakeDirectory.ServiceAccountsGroup,
        };
        // SHIP_DEV_PORT lets several worktrees run a harness at once; the channel uses the next port up.
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"));
        factory.UseKestrel();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: policy, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FileMailer()), factory: factory);
        // A few people have photos; the rest show their initials.
        portal.Directory.PeoplePhotos[FakeDirectory.Ada.Id] = (TestPng.Gradient(96, (124, 58, 237), (236, 72, 153)), TestPng.Gradient(256, (124, 58, 237), (236, 72, 153)));
        portal.Directory.PeoplePhotos[FakeDirectory.Alan.Id] = (TestPng.Gradient(96, (14, 165, 233), (16, 185, 129)), null);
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