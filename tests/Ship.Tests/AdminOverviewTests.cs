using System.Net;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Components.Pages.Admin;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>The console's Overview: what it lists as a change, its menu entry, and the answers it remembers.</summary>
public class AdminOverviewTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Theory]
    [InlineData("admin", 7010, true)]
    [InlineData("queries", 7350, false)]
    [InlineData("history", 7500, false)]
    [InlineData("hygiene", 7640, false)]
    [InlineData("hygiene", 7657, false)]
    [InlineData("signin", 1001, false)]
    public void Only_changes_are_listed_not_reads_or_sign_ins(string feature, int eventId, bool listed) =>
        Assert.Equal(listed, AdminHome.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, eventId, feature, AdminActivityOutcome.Succeeded, null, "jordan.langley", null, [], "x")));

    [Fact]
    public void Scheduled_work_has_no_actor_and_is_not_listed() =>
        Assert.False(AdminHome.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, 7643, "hygiene", AdminActivityOutcome.Succeeded, null, null, null, [], "x")));

    [Fact]
    public void Both_modes_list_the_overview_first()
    {
        Assert.Equal(AdminShell.OverviewSection, AdminShell.SectionsFor(ShipMode.CompanyAd)[0].Href);
        Assert.Equal(AdminShell.OverviewSection, AdminShell.SectionsFor(ShipMode.Home)[0].Href);
    }

    [Fact]
    public async Task Admin_opens_the_overview_with_its_tiles()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin", UriKind.Relative), TestContext.Current.CancellationToken));

        foreach (var title in new[] { "Locked out", "Passwords expiring", "No authenticator app", "Stale accounts", "Broker and domain controller", "Recent changes" })
        {
            Assert.Contains($">{title}</a>", page, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_remembered_answer_is_the_same_admins_and_failures_are_not_kept()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var cache = new OverviewCache(time);
        var reads = 0;
        Task<OverviewValue> Read() => Task.FromResult(new OverviewValue($"{++reads}", "n"));

        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, Read)).Figure);
        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, Read)).Figure);
        Assert.Equal("2", (await cache.GetAsync("b", "stale", false, Read)).Figure);
        Assert.Equal("3", (await cache.GetAsync("a", "stale", true, Read)).Figure);
        time.Advance(OverviewCache.Lifetime);
        Assert.Equal("4", (await cache.GetAsync("a", "stale", false, Read)).Figure);
        await cache.GetAsync("c", "stale", false, () => Task.FromResult(OverviewValue.Failed("no")));
        Assert.Equal("5", (await cache.GetAsync("c", "stale", false, Read)).Figure);
    }
}
