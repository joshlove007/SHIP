using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>A paired portal's frame works from the start, and says hello whatever the session is.</summary>
public class DockStartupTests
{
    private const string Host = "https://homepage.example.com";

    private static readonly string Policy = $$"""
        { "Admin": { "Group": "SHIP Admins" },
          "Dock": { "Hosts": [ { "Origin": "{{Host}}", "Capabilities": [ "surfaces" ], "Surfaces": [ "account.security" ], "AccountPages": true } ] } }
        """;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<(string Page, string Ancestors)> FramedSecurityAsync(HttpClient browser)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/dock/surface/account-security");
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        request.Headers.Add("Sec-Fetch-Site", "same-site");
        using var response = await browser.SendAsync(request, Ct);
        response.EnsureSuccessStatusCode();
        var policy = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        return (await response.Content.ReadAsStringAsync(Ct), policy);
    }

    // What dock-ship.js needs to say dock:hello: the frame is allowed, and the page names the host.
    private static void AssertSaysHello((string Page, string Ancestors) answer)
    {
        Assert.Contains($"frame-ancestors 'self' {Host}", answer.Ancestors, StringComparison.Ordinal);
        Assert.Contains("data-ship-dock-hosts=\"[{&quot;origin&quot;:&quot;" + Host, answer.Page, StringComparison.Ordinal);
        Assert.Contains("data-ship-surface=\"account.security\"", answer.Page, StringComparison.Ordinal);
        Assert.Contains("js/dock-ship", answer.Page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_framed_security_page_says_hello_signed_out_signed_in_and_after_the_session_expires()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await PortalWithBroker.StartAsync(portalTime: time, policyFile: new InMemoryPolicyFile(Policy));
        using var browser = portal.CreateBrowser();

        AssertSaysHello(await FramedSecurityAsync(browser));

        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        AssertSaysHello(await FramedSecurityAsync(browser));

        time.Advance(TimeSpan.FromHours(25));
        using (var me = await browser.GetAsync(new Uri("/me", UriKind.Relative), Ct))
        {
            Assert.Equal(System.Net.HttpStatusCode.Redirect, me.StatusCode);
        }

        var expired = await FramedSecurityAsync(browser);
        AssertSaysHello(expired);
        Assert.Contains("ship-surface-wait", expired.Page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_list_is_read_again_ahead_of_its_bound_without_a_request()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var file = new InMemoryPolicyFile(Policy);
        await using var portal = await PortalWithBroker.StartAsync(portalTime: time, policyFile: file);
        using var browser = portal.CreateBrowser();
        AssertSaysHello(await FramedSecurityAsync(browser));
        var hosts = portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>();

        // An admin unpairs the host by hand on the DC: nothing tells the portal.
        file.Edit("""{ "Admin": { "Group": "SHIP Admins" } }""");
        time.Advance(TimeSpan.FromSeconds(10));
        hosts.KeepFresh();
        Assert.Single(hosts.Current);

        // Read again once it's RefreshAhead old, well inside the Fresh bound, with no framed page asking.
        time.Advance(Ship.Portal.Embedding.DockHosts.RefreshAhead - TimeSpan.FromSeconds(10));
        hosts.KeepFresh();
        var until = DateTime.UtcNow.AddSeconds(10);
        while (hosts.Current.Count > 0 && DateTime.UtcNow < until)
        {
            await Task.Delay(20, Ct);
        }

        Assert.Empty(hosts.Current);
        Assert.True(Ship.Portal.Embedding.DockHosts.RefreshAhead < Ship.Portal.Embedding.DockHosts.Fresh);
    }

    [Fact]
    public async Task A_framed_request_before_the_broker_connects_waits_for_the_list()
    {
        var factory = new PortalFactory();
        var hub = factory.Services.GetRequiredService<Ship.Portal.Broker.BrokerHub>();
        using var browser = factory.CreateClient();
        var asked = FramedSecurityAsync(browser);
        await Task.Delay(300, Ct);
        Assert.False(hub.Status.IsConnected);
        Assert.False(asked.IsCompleted);

        await using var broker = await PortalWithBroker.StartAsync(factory: factory, policyFile: new InMemoryPolicyFile(Policy));

        AssertSaysHello(await asked);
    }
}
