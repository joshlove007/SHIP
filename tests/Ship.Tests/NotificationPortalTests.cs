using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Notifications;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public sealed class NotificationPortalTests : IDisposable
{
    private readonly CancellationTokenSource _stop = new();

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
    }

    [Fact]
    public async Task Signing_in_with_a_browser_new_to_the_account_tells_the_owner_once_per_browser()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?> { ["Notifications:NewSignIn"] = "true" },
            brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer),
            brokerBuilt: provider => _ = provider.GetRequiredService<NotificationWorker>().RunAsync(_stop.Token));
        using var browser = portal.CreateBrowser();
        browser.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Gecko/20100101 Firefox/133.0");
        using var other = portal.CreateBrowser();

        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var first = await mailer.NextAsync();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var again = await mailer.CountAfterSettlingAsync();
        (await PortalWithBroker.PostSignInAsync(other, "jordan.langley", FakeDirectory.Password)).Dispose();
        var second = await mailer.NextAsync();

        Assert.Equal((FakeDirectory.JordanRecoveryEmail, "New sign-in to your account"), (first.To, first.Subject));
        Assert.Contains("(Firefox on macOS)", first.TextBody, StringComparison.Ordinal);
        Assert.Equal(1, again);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, second.To);
        Assert.Equal(2, await mailer.CountAfterSettlingAsync(2));
    }

    [Fact]
    public async Task Admins_find_notifications_in_settings_with_the_reminder_actions()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?> { ["Admin:Group"] = FakeDirectory.AdminGroup });
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = System.Net.WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/settings/Notifications", UriKind.Relative), TestContext.Current.CancellationToken));

        foreach (var text in new[] { "Portal address", "Sign-in from a new browser", "Days before expiry", "Subject (old setting)", "Preview reminders", "Send reminders now" })
        {
            Assert.Contains(text, page, StringComparison.Ordinal);
        }
    }
}
