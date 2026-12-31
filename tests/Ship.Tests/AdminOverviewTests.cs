using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.Auth;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Broker;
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
        Assert.Equal(listed, OverviewReader.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, eventId, feature, AdminActivityOutcome.Succeeded, null, "jordan.langley", null, [], "x")));

    [Fact]
    public void Scheduled_work_has_no_actor_and_is_not_listed() =>
        Assert.False(OverviewReader.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, 7643, "hygiene", AdminActivityOutcome.Succeeded, null, null, null, [], "x")));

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

        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("2", (await cache.GetAsync("b", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("3", (await cache.GetAsync("a", "stale", true, OverviewCache.Lifetime, Read)).Figure);
        time.Advance(OverviewCache.Lifetime);
        Assert.Equal("4", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        await cache.GetAsync("c", "stale", false, OverviewCache.Lifetime, () => Task.FromResult(OverviewValue.Failed("no")));
        Assert.Equal("5", (await cache.GetAsync("c", "stale", false, OverviewCache.Lifetime, Read)).Figure);
    }

    [Fact]
    public async Task A_reload_within_the_window_asks_the_broker_nothing_so_logs_no_new_reads()
    {
        const string Session = "portal-session-overview-0123456";
        var asked = new List<string>();
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register, wrapBroker: inner => new Recording(inner, asked));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));

        async Task<List<OverviewValue>> OpenAsync()
        {
            // A new scope each time, as a reload is a new circuit.
            using var scope = portal.Factory.Services.CreateScope();
            var reader = scope.ServiceProvider.GetRequiredService<OverviewReader>();
            return
            [
                await reader.LockedOutAsync(principal, false), await reader.ExpiringAsync(principal, false), await reader.NoAuthenticatorAsync(principal, false),
                await reader.StaleAsync(principal, false), await reader.RecentAsync(principal, false),
            ];
        }

        var first = await OpenAsync();
        var reads = asked.Count;
        var second = await OpenAsync();

        Assert.All(first, value => Assert.Null(value.Error));
        Assert.Equal(reads, asked.Count);
        Assert.All(second, value => Assert.NotNull(value.AsOf));
        // Names are never remembered for these: figures only.
        Assert.All(second.Take(4), value => Assert.Null(value.Lines));
    }

    private sealed class Recording(IBrokerRequestHandler inner, List<string> asked) : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            lock (asked)
            {
                asked.Add(request.Operation);
            }

            return inner.HandleAsync(request, cancellationToken);
        }
    }
}
